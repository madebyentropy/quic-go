package quic

import (
	"errors"
	"strconv"

	"github.com/madebyentropy/quic-go/internal/ackhandler"
	"github.com/madebyentropy/quic-go/internal/handshake"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/qerr"
	"github.com/madebyentropy/quic-go/internal/udp"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"
)

type pathCryptoSetup struct {
	handshake.CryptoSetup
	keys *handshake.MultipathKeys
	id   protocol.PathID
}

func (s *pathCryptoSetup) Get1RTTSealer() (handshake.ShortHeaderSealer, error) {
	return s.keys.Sealer(s.id)
}

func (s *pathCryptoSetup) Get1RTTOpener() (handshake.ShortHeaderOpener, error) {
	return s.keys.Opener(s.id)
}

func (m *multipath) newUnpacker(id protocol.PathID) *packetUnpacker {
	c := m.conn
	cs := &pathCryptoSetup{CryptoSetup: c.unpacker.(*packetUnpacker).cs, keys: m.keys, id: id}
	return newPacketUnpacker(cs, c.srcConnIDLen)
}

func (m *multipath) preparePackets(p *mpPath, u *packetUnpacker) {
	c := m.conn
	// Streams, flow control and retransmittable information belong to the
	// connection. Packet numbers, duplicate detection and recovery do not.
	p.received = ackhandler.NewReceivedPacketHandler(c.logger)
	p.stats = &utils.ConnectionStats{}
	size := min(c.initialPathPacketSize(), c.maxMTU())
	p.sent = ackhandler.NewSentPacketHandler(0, size, p.rtt, p.stats,
		true, p.writer != nil && p.writer.capabilities().ECN, c.ignorePacketsBelow, c.perspective, c.qlogger, c.logger)
	now := monotime.Now()
	for _, level := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake} {
		p.sent.DropPackets(level, now)
		p.received.DropPackets(level)
	}
	p.unpacker = u
	p.packer = newPacketPacker(p.src.activeSrcConnIDs[0], func() protocol.ConnectionID { return p.dest.Get() },
		c.cryptoStreamManager, p.sent, c.retransmissionQueue, u.cs, c.framer, &pathAckSource{m: m, path: p}, c.datagramQueue, c.perspective, c.qlogger)
	p.packer.SetMaxDatagramFrameSize(c.peerParams.Load().MaxDatagramFrameSize)
	p.mtu = newMTUDiscoverer(p.rtt, size, c.maxMTU(), c.qlogger)
	m.publish()
}

// Acknowledging a packet carrying a PATH_ACK trims the receive history of
// the path named by that frame, even if it was sent on another path.
func (c *Conn) ignorePacketsBelow(id protocol.PathID, pn protocol.PacketNumber) {
	if c.mp == nil {
		c.receivedPacketHandler.IgnorePacketsBelow(pn)
	} else if p := c.mp.path(id); p != nil && p.received != nil {
		p.received.IgnorePathPacketsBelow(pn)
	}
}

type pathAckSource struct {
	m    *multipath
	path *mpPath
}

// Prefer the return path for standalone ACKs. In particular, an idle
// sender with a broken preferred path doesn't get any PTOs to tell it to
// switch. Piggybacked ACKs and ACKs for draining paths can travel elsewhere.
func (s *pathAckSource) GetAckFrame(level protocol.EncryptionLevel, now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	m := s.m
	if level != protocol.Encryption1RTT {
		return m.conn.receivedPacketHandler.GetAckFrame(level, now, onlyIfQueued)
	}
	p := s.path
	if p == m.preferred {
		i := m.ackPath(now, onlyIfQueued)
		if i < 0 {
			return nil
		}
		m.nextAck = i + 1
		p = m.paths[i]
		onlyIfQueued = false // ackPath already checked whether we can send this ACK.
	}
	ack := p.received.GetAckFrame(level, now, onlyIfQueued)
	if ack != nil {
		ack.HasPathID, ack.PathID = true, p.id
	}
	return ack
}

// Scan once in round-robin order, without consuming a turn. Prefer a due
// ACK over one we could piggyback. A draining path can't send its own ACK.
func (m *multipath) ackPath(now monotime.Time, onlyIfQueued bool) int {
	piggyback := -1
	for offset := range m.paths {
		i := (m.nextAck + offset) % len(m.paths)
		p := m.paths[i]
		if p.disabled || p.received == nil || !p.received.AckPending() {
			continue
		}
		if p.draining() || p.received.AckDue(now) {
			return i
		}
		if !onlyIfQueued && piggyback < 0 {
			piggyback = i
		}
	}
	return piggyback
}

func (c *Conn) pathRTT() *utils.RTTStats {
	if c.mp != nil {
		return c.mp.preferred.rtt
	}
	return c.rttStats
}

func (m *multipath) statelessReset(token protocol.StatelessResetToken) bool {
	for _, p := range m.paths {
		if !p.draining() && p.dest != nil && p.dest.IsActiveStatelessResetToken(token) {
			return true
		}
	}
	return false
}

func (m *multipath) close(immediate bool, connClosePacket []byte) {
	expiry := 3 * m.keys.MaxPTO()
	for _, p := range m.paths {
		if p.dest != nil && !p.draining() {
			p.dest.Close()
		}
		if p.src != nil {
			if immediate {
				p.src.RemoveAll()
			} else if p == m.preferred {
				// Only retransmit on the path that encrypted the close.
				p.src.ReplaceWithClosed(connClosePacket, expiry)
			} else {
				p.src.ReplaceWithClosed(nil, expiry)
			}
		}
	}
}

func (m *multipath) deadline(deadline monotime.Time) monotime.Time {
	include := func(t monotime.Time) {
		if !t.IsZero() && t.Before(deadline) {
			deadline = t
		}
	}
	for _, p := range m.paths {
		if !p.disabled && p.received != nil && m.preferred.usable() {
			include(p.received.GetAlarmTimeout())
		}
		if p.draining() {
			include(p.drainUntil)
		} else if !p.disabled && p.sent != nil {
			include(p.sent.GetLossDetectionTimeout())
		}
		if v := p.probe; v != nil {
			include(v.expires)
			if v.sent < len(v.challenges) && p.canProbe(m.conn) {
				include(v.retry)
			}
		}
		if candidate := p.migration; candidate != nil {
			include(candidate.probe.expires)
			if candidate.canChallenge() {
				include(candidate.probe.retry)
			}
		}
	}
	return deadline
}

func (m *multipath) tick(now monotime.Time) error {
	if err := m.expire(now); err != nil {
		return err
	}
	if err := m.handleRequests(now); err != nil {
		return err
	}
	for _, p := range m.paths {
		if p.disabled || p.draining() || p.sent == nil {
			continue
		}
		if p.failure != nil && p.failure.confirmed != nil && p.failure.confirmed.usable() {
			if m.preferred == p {
				m.selectPath(p.failure.confirmed)
			}
			if err := m.abandon(p.id, 0x3e76, now); err != nil {
				return err
			}
			continue
		}
		timeout := p.sent.GetLossDetectionTimeout()
		if timeout.IsZero() || timeout.After(now) {
			continue
		}
		sent, err := p.sent.OnPathLossDetectionTimeout(now)
		if err != nil {
			return err
		}
		if sent.IsZero() {
			continue
		}
		if p.cidBlocked {
			// No probe can leave on the retired tuple. Return the whole
			// flight to the selected path on the first data PTO, rather
			// than backing off once per packet. Keep the path ID and keys.
			p.sent.AbandonPath()
			continue
		}
		// A full send queue can keep both probes pending across timer
		// expirations. Only count a second PTO after another transmission.
		if !p.lastPTOSend.IsZero() && sent.After(p.lastPTOSend) {
			m.checkAlternatives(p, now)
		}
		p.lastPTOSend = sent
	}
	return nil
}

// Service path-specific work before sending data on the preferred path.
func (m *multipath) sendProbesAndAcks(now monotime.Time) error {
	c := m.conn
	for _, p := range m.paths {
		if p.migration != nil {
			if err := m.probeMigration(p, now); err != nil || c.sendQueue.WouldBlock() {
				return err
			}
		}
		if p.probe != nil || len(p.responses) > 0 {
			if err := m.sendValidation(p, now); err != nil || c.sendQueue.WouldBlock() {
				return err
			}
		}
		// When path 0 is preferred, the ordinary sender handles its ACKs and PTOs.
		if !p.usable() || (p == m.preferred && p.id == 0) {
			continue
		}
		if p != m.preferred && p.received.AckDue(now) && p.sent.SendMode(now) != ackhandler.SendNone {
			if err := m.sendAck(p, now); err != nil || c.sendQueue.WouldBlock() {
				return err
			}
		}
		for p.sent.SendMode(now) == ackhandler.SendPTOAppData {
			if err := c.sendProbePacket(ackhandler.SendPTOAppData, now, p); err != nil || c.sendQueue.WouldBlock() {
				return err
			}
		}
	}
	return nil
}

func (m *multipath) sendData(p *mpPath, now monotime.Time) error {
	c := m.conn
	if offset := c.connFlowController.GetWindowUpdate(now); offset > 0 {
		c.framer.QueueControlFrame(&wire.MaxDataFrame{MaximumData: offset})
	}
	for {
		mode := p.sent.SendMode(now)
		switch mode {
		case ackhandler.SendAny:
			if p.mtu.ShouldSendProbe(now) {
				ping, size := p.mtu.GetPing(now)
				packet, buf, err := p.packer.PackMTUProbePacket(ping, size, c.version)
				if err != nil {
					return err
				}
				m.send(p, packet, buf, now)
			} else if p.writer.capabilities().GSO {
				more, err := m.sendGSOBatch(p, now)
				if err != nil || !more {
					return err
				}
			} else {
				return c.sendPacketsWithoutGSO(now, p)
			}
		case ackhandler.SendAck, ackhandler.SendPacingLimited:
			if mode == ackhandler.SendPacingLimited {
				c.resetPacingDeadline(p.sent)
			}
			if m.ackPath(now, true) < 0 {
				return nil
			}
			return m.sendAck(p, now)
		case ackhandler.SendNone:
			return nil
		case ackhandler.SendPTOInitial, ackhandler.SendPTOHandshake, ackhandler.SendPTOAppData:
			return errors.New("unexpected PTO after sending multipath probes")
		}
		if c.sendQueue.WouldBlock() || !c.receivedPackets.Empty() {
			c.pacingDeadline = deadlineSendImmediately
			return nil
		}
	}
}

// A GSO batch belongs to one route and one ECN marking. Check congestion
// and pacing on that path after each packet, just like the original path.
func (m *multipath) sendGSOBatch(p *mpPath, now monotime.Time) (bool, error) {
	p.stats.BytesInFlight.BeginBatch()
	defer p.stats.BytesInFlight.EndBatch()
	buf := udp.GetLargePacketBuffer()
	mtu, ecn := p.mtu.CurrentSize(), p.sent.ECNMode(true)
	for {
		size, err := m.appendPacket(p, buf, mtu, ecn, now)
		if err != nil {
			if err != errNothingToPack {
				buf.Release()
				return false, err
			}
			if buf.Len() == 0 {
				buf.Release()
			} else {
				m.conn.sendQueue.SendOnPath(buf, p.route, uint16(mtu), ecn)
			}
			return false, nil
		}
		mode := p.sent.SendMode(now)
		if mode == ackhandler.SendPacingLimited {
			m.conn.resetPacingDeadline(p.sent)
		}
		if mode != ackhandler.SendAny || size != mtu || buf.Len()+mtu > buf.Cap() || p.sent.ECNMode(true) != ecn {
			m.conn.sendQueue.SendOnPath(buf, p.route, uint16(mtu), ecn)
			return mode == ackhandler.SendAny, nil
		}
	}
}

func (m *multipath) appendPacket(p *mpPath, buf *udp.PacketBuffer, mtu protocol.ByteCount, ecn protocol.ECN, now monotime.Time) (protocol.ByteCount, error) {
	start := buf.Len()
	packet, err := p.packer.AppendPacket(buf, mtu, now, m.conn.version)
	if err != nil {
		return 0, err
	}
	size := buf.Len() - start
	m.register(p, packet, ecn, size, now)
	return size, nil
}

func (m *multipath) sendAck(p *mpPath, now monotime.Time) error {
	packet, buf, err := p.packer.PackAckOnlyPacket(p.mtu.CurrentSize(), now, m.conn.version)
	if err != nil {
		if buf != nil {
			buf.Release()
		}
		if err == errNothingToPack {
			return nil
		}
		return err
	}
	m.send(p, packet, buf, now)
	return nil
}

func (m *multipath) send(p *mpPath, packet shortHeaderPacket, buf *udp.PacketBuffer, now monotime.Time) {
	m.sendOnRoute(p, p.route, packet, buf, now)
}

func (m *multipath) sendOnRoute(p *mpPath, route *sendRoute, packet shortHeaderPacket, buf *udp.PacketBuffer, now monotime.Time) {
	ecn := protocol.ECNUnsupported
	if !packet.IsPathProbePacket && p.writer.capabilities().ECN {
		ecn = p.sent.ECNMode(true)
	}
	m.register(p, packet, ecn, buf.Len(), now)
	m.conn.sendQueue.SendOnPath(buf, route, 0, ecn)
}

func (m *multipath) register(p *mpPath, packet shortHeaderPacket, ecn protocol.ECN, size protocol.ByteCount, now monotime.Time) {
	c := m.conn
	if d := p.dest; d.resetTokenPending && packet.DestConnID == d.activeConnectionID {
		d.addStatelessResetToken(*d.activeStatelessResetToken)
		d.resetTokenPending = false
	}
	if c.qlogger != nil {
		c.logShortHeaderPacketWithDatagramPayloadChecksum(packet, ecn, size, false, 0, strconv.FormatUint(uint64(p.id), 10))
	}
	if packet.IsPathProbePacket {
		packet.Ack = nil
	} else if c.firstAckElicitingPacketAfterIdleSentTime.IsZero() && (len(packet.StreamFrames) > 0 || packet.IsAckEliciting()) {
		c.firstAckElicitingPacketAfterIdleSentTime = now
	}
	p.sent.SentPacket(now, packet.PacketNumber, packet.Ack, packet.StreamFrames, packet.Frames,
		protocol.Encryption1RTT, ecn, packet.Length, packet.IsPathMTUProbePacket, packet.IsPathProbePacket)
	if !packet.IsPathProbePacket {
		p.dest.SentPacket()
	}
}

func (c *Conn) queueOutgoingPacket(buf *udp.PacketBuffer, gsoSize uint16, ecn protocol.ECN) {
	if c.mp == nil {
		c.sendQueue.Send(buf, gsoSize, ecn)
	} else {
		c.sendQueue.SendOnPath(buf, c.mp.path(0).route, gsoSize, ecn)
	}
}

func (m *multipath) sendClose(e error) ([]byte, error) {
	p := m.preferred
	if !p.canProbe(m.conn) || p.route.writeErr.Load() != nil {
		return nil, nil
	}
	var packet *coalescedPacket
	var err error
	if app, ok := errors.AsType[*qerr.ApplicationError](e); ok {
		packet, err = p.packer.PackApplicationClose(app, p.mtu.CurrentSize(), m.conn.version)
	} else {
		te, ok := errors.AsType[*qerr.TransportError](e)
		if !ok {
			te = &qerr.TransportError{ErrorCode: qerr.InternalError, ErrorMessage: e.Error()}
		}
		packet, err = p.packer.PackConnectionClose(te, p.mtu.CurrentSize(), m.conn.version)
	}
	if err != nil {
		return nil, err
	}
	return packet.buffer.Data, p.writer.WriteTo(packet.buffer.Data, p.route.remote, p.route.info)
}
