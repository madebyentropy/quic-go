package quic

import (
	"net"
	"testing"

	"github.com/madebyentropy/quic-go/internal/ackhandler"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/udp"
	"github.com/madebyentropy/quic-go/internal/wire"
	"github.com/madebyentropy/quic-go/qlog"
	"github.com/madebyentropy/quic-go/testutils/events"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func testValidationPeer(t *testing.T, rebinding bool) (*multipath, net.Addr, *events.Recorder) {
	t.Helper()
	m := testMultipath(t)
	m.conn.perspective = protocol.PerspectiveServer
	p := m.preferred
	peer := *p.route.remote.(*net.UDPAddr)
	if rebinding {
		peer.Port++
		require.NoError(t, m.addCID(p.id, &wire.NewConnectionIDFrame{
			SequenceNumber: 1, ConnectionID: protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		}))
	}
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
	tp.packer.pnManager = p.sent
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(ctrl), nil).AnyTimes()
	p.packer = tp.packer
	m.conn.qlogger = tp.Recorder
	sender := NewMockSender(ctrl)
	m.conn.sendQueue = sender
	sender.EXPECT().WouldBlock().Return(false).AnyTimes()
	sender.EXPECT().SendOnPath(gomock.Any(), gomock.Any(), uint16(0), protocol.ECNUnsupported).Do(
		func(b *udp.PacketBuffer, r *sendRoute, _ uint16, _ protocol.ECN) {
			b.Release()
			require.Equal(t, &peer, r.remote)
		}).MinTimes(1)
	return m, &peer, tp.Recorder
}

func receiveValidationPacket(t *testing.T, m *multipath, peer net.Addr, pn protocol.PacketNumber, f wire.Frame, now monotime.Time) {
	t.Helper()
	p := m.paths[0]
	data, err := f.Append(nil, m.conn.version)
	require.NoError(t, err)
	u := NewMockUnpacker(gomock.NewController(t))
	p.unpacker = u
	u.EXPECT().UnpackShortHeader(now, gomock.Any()).Return(pn, protocol.PacketNumberLen2, protocol.KeyPhaseOne, data, nil)
	packet := getShortHeaderPacket(t, peer, p.src.activeSrcConnIDs[0], pn, make([]byte, 1200))
	packet.rcvTime = now
	ok, err := m.conn.handleOnePacket(packet, 0, activePathID)
	require.NoError(t, err)
	require.True(t, ok)
}

func TestMultipathPendingPathResponses(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rebinding bool
	}{{"established", false}, {"NAT rebinding", true}} {
		t.Run(tc.name, func(t *testing.T) {
			m, peer, recorder := testValidationPeer(t, tc.rebinding)
			now := monotime.Now()
			challenges := [][8]byte{{1}, {2}}
			// Receive both challenges before the sender gets a turn.
			for i, data := range challenges {
				receiveValidationPacket(t, m, peer, protocol.PacketNumber(i), &wire.PathChallengeFrame{Data: data}, now)
			}
			for range challenges {
				require.NoError(t, m.sendProbesAndAcks(now))
			}
			var replies [][8]byte
			for _, ev := range recorder.Events(qlog.PacketSent{}) {
				before := len(replies)
				for _, f := range ev.(qlog.PacketSent).Frames {
					if response, ok := f.Frame.(*wire.PathResponseFrame); ok {
						replies = append(replies, response.Data)
					}
				}
				require.LessOrEqual(t, len(replies)-before, 1, "multiple PATH_RESPONSEs in one packet")
			}
			require.ElementsMatch(t, challenges, replies)
		})
	}
}

func TestMultipathMigrationResponseOnPreviousPort(t *testing.T) {
	m, peer, _ := testValidationPeer(t, true)
	now := monotime.Now()
	p := m.preferred
	previous := p.route
	receiveValidationPacket(t, m, peer, 1, &wire.PathChallengeFrame{Data: [8]byte{1}}, now)
	require.NoError(t, m.sendProbesAndAcks(now))
	a := p.migration
	require.NotNil(t, a)
	require.Equal(t, 1, a.probe.sent)

	// RFC 9000 Section 8.2.3: the response validates the challenged address.
	receiveValidationPacket(t, m, previous.remote, 2, &wire.PathResponseFrame{Data: a.probe.challenges[0]}, now)
	require.True(t, a.validated)
	require.Same(t, previous, p.route, "probing alone doesn't migrate the sender")
}

func rebindingCID(seq byte) protocol.ConnectionID {
	return protocol.ParseConnectionID([]byte{42, seq})
}

func testRebindingCIDs(t *testing.T) (*multipath, func(seq, retire byte)) {
	t.Helper()
	m := testMultipath(t)
	m.peerMax = 1
	m.conn.perspective = protocol.PerspectiveServer
	m.conn.frameParser.EnableMultipath(m.localMax, m.peerMax)
	p := m.paths[1]
	p.route = newSendRoute(m.preferred.route.remote, udp.PacketInfo{})
	p.validated = true
	p.rtt = m.preferred.rtt
	var pn protocol.PacketNumber
	offer := func(seq, retire byte) {
		t.Helper()
		pn++
		receiveValidationPacket(t, m, m.paths[0].route.remote, pn, &wire.PathNewConnectionIDFrame{
			PathID: 1, NewConnectionIDFrame: wire.NewConnectionIDFrame{
				SequenceNumber: uint64(seq), RetirePriorTo: uint64(retire),
				ConnectionID: rebindingCID(seq), StatelessResetToken: protocol.StatelessResetToken{seq},
			},
		}, monotime.Now())
	}
	offer(1, 0)
	offer(3, 0)
	peer := *p.route.remote.(*net.UDPAddr)
	peer.Port++
	require.True(t, p.observeAddress(receivedPacket{
		rcvTime: monotime.Now(), remoteAddr: &peer, data: make([]byte, 1200),
	}))
	require.Equal(t, rebindingCID(1), p.dest.Get())
	require.Equal(t, rebindingCID(3), p.dest.pathProbing[migrationCID].ConnectionID)
	return m, offer
}

func TestMultipathRetirePriorToDuringRebinding(t *testing.T) {
	m, offer := testRebindingCIDs(t)
	p := m.paths[1]
	initial := m.preferred.dest.Get()
	// The peer retires CID 1 on path 1. CID 3 is reserved for a new
	// address, but the delayed offer of CID 2 can replace CID 1.
	offer(2, 2)
	require.Equal(t, rebindingCID(2), p.dest.Get())
	require.Equal(t, rebindingCID(3), p.dest.pathProbing[migrationCID].ConnectionID)
	require.Equal(t, initial, m.preferred.dest.Get())
	frames, _ := m.conn.framer.AppendControlFrames(nil, 1200, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.PathRetireConnectionIDFrame{PathID: 1, SequenceNumber: 1}, frames[0].Frame)
}

func testSelectedRebindingPath(t *testing.T) (*multipath, func(seq, retire byte)) {
	t.Helper()
	m, offer := testRebindingCIDs(t)
	p := m.paths[1]
	p.src = &connIDGenerator{}
	m.preparePackets(p, m.newUnpacker(p.id))
	m.paths[0].mtu = newMTUDiscoverer(m.paths[0].rtt, 1200, 1400, nil)
	m.selectPath(p)
	return m, offer
}

func TestMultipathRetirePriorToDuringRebindingWithoutSpare(t *testing.T) {
	m, offer := testSelectedRebindingPath(t)
	p := m.paths[1]
	p.sent.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	next, _ := p.sent.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
	initial, established, candidate := m.paths[0].dest.Get(), p.route, p.migration

	// Repeating the candidate's CID on path 0 retires 1 without offering a spare.
	offer(3, 3)
	frames, _ := m.conn.framer.AppendControlFrames(nil, 1200, monotime.Now(), protocol.Version1)
	retire := ackhandler.Frame{Frame: &wire.PathRetireConnectionIDFrame{PathID: 1, SequenceNumber: 1}}
	require.Contains(t, frames, retire)
	require.False(t, m.statelessReset(protocol.StatelessResetToken{1}))
	require.False(t, p.canProbe(m.conn))
	require.False(t, p.usable())
	require.True(t, established.retired.Load(), "queued packets still use the retired CID")
	require.Same(t, m.paths[0], m.preferred)
	require.False(t, p.draining())
	require.Same(t, candidate, p.migration)
	require.Equal(t, rebindingCID(3), p.dest.pathProbing[migrationCID].ConnectionID)
	require.False(t, m.statelessReset(protocol.StatelessResetToken{3}), "the candidate probe hasn't been sent")
	require.Equal(t, initial, m.paths[0].dest.Get())

	offer(4, 3)
	require.Same(t, p, m.paths[1])
	require.Equal(t, established.remote, p.route.remote)
	require.True(t, established.retired.Load(), "a replacement must not revive queued packets")
	require.False(t, p.route.retired.Load())
	require.True(t, p.usable())
	require.True(t, p.canProbe(m.conn))
	require.Equal(t, rebindingCID(4), p.dest.Get())
	require.Equal(t, rebindingCID(3), p.dest.pathProbing[migrationCID].ConnectionID)
	require.Equal(t, next, p.sent.PopPacketNumber(protocol.PacketNumberSpaceAppData))
	require.Equal(t, initial, m.paths[0].dest.Get())
	frames, _ = m.conn.framer.AppendControlFrames(nil, 1200, monotime.Now(), protocol.Version1)
	require.NotContains(t, frames, retire)
}

func TestMultipathBlockedCIDRecovery(t *testing.T) {
	m, offer := testSelectedRebindingPath(t)
	p := m.paths[1]

	// Retiring the CID invalidates four queued packets. All four stream
	// resets can travel together in one packet on path 0.
	q := m.conn.retransmissionQueue
	now := monotime.Now()
	streams := []protocol.StreamID{1, 5, 9, 13}
	for _, id := range streams {
		pn := p.sent.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		frame := ackhandler.Frame{Frame: &wire.ResetStreamFrame{StreamID: id}, Handler: q.AckHandler(protocol.Encryption1RTT)}
		p.sent.SentPacket(now, pn, nil, nil, []ackhandler.Frame{frame}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	offer(3, 3)
	require.Same(t, m.paths[0], m.preferred)
	require.False(t, p.usable())
	pto := p.sent.GetLossDetectionTimeout()
	require.False(t, pto.IsZero())
	require.NoError(t, m.tick(pto))
	var recovered []protocol.StreamID
	for q.HasData(protocol.Encryption1RTT) {
		f := q.GetFrame(protocol.Encryption1RTT, 1200, protocol.Version1)
		recovered = append(recovered, f.(*wire.ResetStreamFrame).StreamID)
	}
	require.ElementsMatch(t, streams, recovered)
	require.Zero(t, p.stats.BytesInFlight.Load())
	require.True(t, p.sent.GetLossDetectionTimeout().IsZero())

	offer(4, 3)
	require.True(t, p.usable())
	require.NotEqual(t, ackhandler.SendPTOAppData, p.sent.SendMode(pto), "don't flush stale probes on the replacement CID")
}
