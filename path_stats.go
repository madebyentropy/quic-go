package quic

import (
	"net"

	"github.com/madebyentropy/quic-go/internal/protocol"
)

// Ordinary QUIC reuses one recovery state across migrations. Keep the counters
// from previous turns on this path and subtract the connection totals at the
// start of this turn. Only inspection and path changes take migrationMu.
type migrationPath struct {
	conn     *Conn
	local    net.Addr
	receiver *pathReceiver // connection loop only

	active bool
	start  ConnectionStats
	saved  PathStats
}

func (c *Conn) newMigrationPath(remote net.Addr) *Path {
	return &Path{
		remote:    remote,
		migration: &migrationPath{conn: c, local: c.conn.LocalAddr()},
	}
}

func (c *Conn) currentSendConn() sendConn {
	if p := c.selectedPath.Load(); p != nil && p.writer != nil {
		return p.writer
	}
	c.migrationMu.Lock()
	defer c.migrationMu.Unlock()
	return c.conn
}

func (c *Conn) migrationPath() *Path {
	c.migrationMu.Lock()
	defer c.migrationMu.Unlock()
	return c.migrationPathLocked()
}

func (c *Conn) migrationPathLocked() *Path {
	if c.currentMigration == nil {
		c.currentMigration = c.newMigrationPath(c.conn.RemoteAddr())
		c.currentMigration.migration.active = true
	}
	return c.currentMigration
}

// The shared packet handler counts validation traffic too. Move packets on
// a candidate route out of the active path's totals, without changing the
// connection counters or taking a lock for ordinary data packets.
func (c *Conn) recordMigrationPacket(p *Path, sent, received protocol.ByteCount) {
	c.migrationMu.Lock()
	defer c.migrationMu.Unlock()
	if p == c.migrationPathLocked() {
		return
	}
	start := &c.currentMigration.migration.start
	if sent > 0 {
		start.BytesSent += uint64(sent)
		start.PacketsSent++
		p.migration.saved.BytesSent += uint64(sent)
		p.migration.saved.PacketsSent++
	}
	if received > 0 {
		start.BytesReceived += uint64(received)
		start.PacketsReceived++
		p.migration.saved.BytesReceived += uint64(received)
		p.migration.saved.PacketsReceived++
	}
}

// Freeze the old path before resetting the RTT, MTU and congestion controller.
func (c *Conn) freezeMigrationPath() {
	c.migrationMu.Lock()
	defer c.migrationMu.Unlock()
	m := c.migrationPathLocked().migration
	m.saved = m.stats()
	m.saved.BytesInFlight = 0
	m.active = false
}

func (c *Conn) selectMigrationPath(p *Path, conn sendConn) {
	c.migrationMu.Lock()
	defer c.migrationMu.Unlock()
	c.conn = conn
	c.currentMigration = p
	p.migration.start = ConnectionStats{}
	p.migration.start.addCounters(&c.connStats)
	p.migration.active = true
}

// The caller holds migrationMu. RTT and congestion measurements are gauges;
// packet and byte totals accumulate when switching back to a validated path.
func (m *migrationPath) stats() PathStats {
	s := m.saved
	if !m.active {
		return s
	}
	c := m.conn
	s.setMetrics(c.rttStats, &c.connStats)
	s.BytesInFlight = c.connStats.BytesInFlight.Load()
	s.MTU = uint16(c.maxPayloadSizeEstimate.Load() + maxShortHeaderOverhead)
	s.BytesSent += c.connStats.BytesSent.Load() - m.start.BytesSent
	s.PacketsSent += c.connStats.PacketsSent.Load() - m.start.PacketsSent
	s.BytesReceived += c.connStats.BytesReceived.Load() - m.start.BytesReceived
	s.PacketsReceived += c.connStats.PacketsReceived.Load() - m.start.PacketsReceived
	// Loss corrections can decrease the counters. Migration clears the
	// previous route's lost-packet history before starting this interval.
	s.BytesLost += uint64(max(0, c.connStats.BytesLost.Load()-int64(m.start.BytesLost)))
	s.PacketsLost += uint64(max(0, c.connStats.PacketsLost.Load()-int64(m.start.PacketsLost)))
	return s
}
