package quic

import (
	"testing"

	"github.com/madebyentropy/quic-go/internal/ackhandler"
	"github.com/madebyentropy/quic-go/internal/handshake"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestMultipathDelayedKeyConfirmation(t *testing.T) {
	m := testMultipath(t)
	m.peerMax = 1
	peer := installMultipathTestKeys(t, m)
	p := m.paths[1]
	p.rtt = utils.NewRTTStats()
	require.NoError(t, m.keys.AddPath(p.id, p.rtt))
	require.NoError(t, peer.AddPath(p.id, utils.NewRTTStats()))
	p.mtu = newMTUDiscoverer(p.rtt, 1200, 1400, nil)
	p.sent = ackhandler.NewSentPacketHandler(0, 1200, p.rtt, &utils.ConnectionStats{},
		true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	// Model an ACK delayed past the PTO, followed by the three-PTO holdoff.
	now := monotime.Now().Add(-5 * m.keys.MaxPTO())
	p.sent.DropPackets(protocol.EncryptionInitial, now)
	p.sent.DropPackets(protocol.EncryptionHandshake, now)
	t.Cleanup(handshake.SetKeyUpdateInterval(1))
	initial, err := m.keys.Sealer(0)
	require.NoError(t, err)
	initial.Seal(nil, []byte("first"), 0, nil)
	s, err := m.keys.Sealer(p.id)
	require.NoError(t, err)
	require.Equal(t, protocol.KeyPhaseOne, s.KeyPhase())
	pn := p.sent.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	o, err := peer.Opener(p.id)
	require.NoError(t, err)
	_, err = o.Open(nil, s.Seal(nil, []byte("data"), pn, nil), now, pn, protocol.KeyPhaseOne, nil)
	require.NoError(t, err)
	p.sent.SentPacket(now, pn, nil, nil, []ackhandler.Frame{{Frame: &wire.PingFrame{}}},
		protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	pto := p.sent.GetLossDetectionTimeout()
	sent, err := p.sent.OnPathLossDetectionTimeout(pto)
	require.NoError(t, err)
	require.Equal(t, now, sent)
	require.True(t, p.sent.QueueProbePacket(protocol.PacketNumberSpaceAppData))

	// The peer confirms on path 0, acknowledging the packet sent on path 1.
	reply, err := peer.Sealer(0)
	require.NoError(t, err)
	opener, err := m.keys.Opener(0)
	require.NoError(t, err)
	_, err = opener.Open(nil, reply.Seal(nil, []byte("ack"), 0, nil), pto, 0, protocol.KeyPhaseOne, nil)
	require.NoError(t, err)
	m.receiving = m.paths[0]
	m.conn.lastPacketReceivedTime = pto
	ack := &wire.AckFrame{HasPathID: true, PathID: p.id, AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}
	require.Equal(t, protocol.KeyPhaseOne, s.KeyPhase())
	require.NoError(t, m.conn.handleAckFrame(ack, protocol.Encryption1RTT, pto))
	require.Equal(t, protocol.KeyPhaseZero, s.KeyPhase(), "the next update should be possible after the holdoff")
}
