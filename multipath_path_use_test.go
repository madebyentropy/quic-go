package quic

import (
	"slices"
	"testing"
	"time"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func reserveMultipathTestPath(t *testing.T, m *multipath) {
	t.Helper()
	m.conn.connIDGenerator.connRunners = nil
	m.conn.connIDGenerator.generator = &protocol.DefaultConnectionIDGenerator{ConnLen: 8}
	m.conn.peerParams.Store(&wire.TransportParameters{ActiveConnectionIDLimit: protocol.MaxActiveConnectionIDs})
	require.NoError(t, m.handleControl(&wire.MaxPathIDFrame{MaxPathID: 1}, protocol.ConnectionID{}, monotime.Now()))
}

func selectMultipathTestPath(m *multipath) {
	p := m.path(1)
	p.route = &sendRoute{remote: m.preferred.route.remote}
	p.mtu = newMTUDiscoverer(p.rtt, 1200, 1400, nil)
	p.validated = true
	m.selectPath(p)
}

func TestMultipathPeriodicCIDRotation(t *testing.T) {
	client, server := testMultipath(t), testMultipath(t)
	server.conn.perspective = protocol.PerspectiveServer
	server.keys = installMultipathTestKeys(t, client)
	peers := []*multipath{client, server}
	for _, m := range peers {
		reserveMultipathTestPath(t, m)
	}
	exchange := func(t *testing.T) {
		t.Helper()
		now := monotime.Now()
		for i, from := range peers {
			to := peers[1-i]
			frames, _ := from.conn.framer.AppendControlFrames(nil, 1200, now, protocol.Version1)
			// The framer pops newest first. Deliver in issuance order to start at sequence zero.
			for _, f := range slices.Backward(frames) {
				require.NoError(t, to.handleControl(f.Frame, from.preferred.dest.activeConnectionID, now))
			}
		}
	}
	exchange(t)
	for _, m := range peers {
		selectMultipathTestPath(m)
		d := m.preferred.dest
		require.NotNil(t, d)
		d.Get() // The first rotation only needs one spare.
		require.Equal(t, uint64(1), d.activeSequenceNumber)
	}
	for _, m := range peers {
		t.Run(m.conn.perspective.String(), func(t *testing.T) {
			d := m.preferred.dest
			for range 2 {
				exchange(t) // retire the previous ID
				exchange(t) // allow the replacement to arrive
				assert.GreaterOrEqual(t, len(d.queue), 2, "periodic rotation needs two spare IDs")
				prev := d.activeSequenceNumber
				for range 2 * protocol.PacketsPerConnectionID {
					d.SentPacket()
				}
				d.Get()
				require.Greater(t, d.activeSequenceNumber, prev)
			}
		})
	}
}

func TestMultipathSelectedPathTimerFloors(t *testing.T) {
	check := func(t *testing.T, m *multipath) {
		t.Helper()
		c := m.conn
		c.config.KeepAlivePeriod = 10 * time.Millisecond
		c.keepAliveInterval = c.config.KeepAlivePeriod
		c.idleTimeout = 2 * c.keepAliveInterval
		c.lastPacketReceivedTime = monotime.Now()
		m.preferred.rtt.UpdateRTT(10*time.Millisecond, 0)
		pto := m.preferred.rtt.PTO(true)
		assert.Equal(t, 3*pto/2, c.nextKeepAliveTime().Sub(c.lastPacketReceivedTime))
		assert.Equal(t, 3*pto, c.nextIdleTimeoutTime().Sub(c.lastPacketReceivedTime))
	}
	t.Run("unmeasured reserved path", func(t *testing.T) {
		m := testMultipath(t)
		installMultipathTestKeys(t, m)
		reserveMultipathTestPath(t, m)
		check(t, m)
	})
	t.Run("slow backup", func(t *testing.T) {
		m := testMultipath(t)
		installMultipathTestKeys(t, m)
		reserveMultipathTestPath(t, m)
		m.preferred.rtt.UpdateRTT(200*time.Millisecond, 0)
		m.preferred.status = &wire.PathStatusFrame{Backup: true}
		selectMultipathTestPath(m)
		check(t, m)
	})
}
