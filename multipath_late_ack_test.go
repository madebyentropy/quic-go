package quic

import (
	"net"
	"testing"
	"time"

	"github.com/madebyentropy/quic-go/internal/ackhandler"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMultipathLatePathAckCancelsFailureOnce(t *testing.T) {
	m := testMultipath(t)
	m.peerMax = 1
	peer := installMultipathTestKeys(t, m)
	primary, backup := m.paths[0], m.paths[1]
	primary.mtu = newMTUDiscoverer(primary.rtt, 1200, 1400, nil)
	backup.validated, backup.rtt = true, utils.NewRTTStats()
	backup.route = &sendRoute{remote: &net.UDPAddr{Port: 4444}}
	backup.mtu = newMTUDiscoverer(backup.rtt, 1200, 1400, nil)
	require.NoError(t, m.keys.AddPath(backup.id, backup.rtt))
	require.NoError(t, peer.AddPath(backup.id, utils.NewRTTStats()))
	sealer, err := m.keys.Sealer(primary.id)
	require.NoError(t, err)
	reply, err := peer.Sealer(backup.id)
	require.NoError(t, err)
	opener, err := m.keys.Opener(backup.id)
	require.NoError(t, err)

	now := monotime.Now()
	sent := primary.sent
	sent.DropPackets(protocol.EncryptionInitial, now)
	sent.DropPackets(protocol.EncryptionHandshake, now)
	startCheck := func() (protocol.PacketNumber, *wire.PathResponseFrame) {
		t.Helper()
		var pn protocol.PacketNumber
		for range 2 {
			pn = sent.PopPacketNumber(protocol.PacketNumberSpaceAppData)
			sealer.Seal(nil, []byte("ping"), pn, nil)
			sent.SentPacket(now, pn, nil, nil, []ackhandler.Frame{{Frame: &wire.PingFrame{}}},
				protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
			now = sent.GetLossDetectionTimeout()
			require.NoError(t, m.tick(now))
			require.True(t, sent.QueueProbePacket(protocol.PacketNumberSpaceAppData))
		}
		require.NotNil(t, primary.failure)
		frames := backup.probe.frames(nil, now, backup.rtt.PTO(true))
		require.Len(t, frames, 1)
		return pn, &wire.PathResponseFrame{Data: frames[0].Frame.(*wire.PathChallengeFrame).Data}
	}

	// The PATH_ACK arrives on the backup after PTO removed the primary packet.
	pn, delayed := startCheck()
	ack := &wire.AckFrame{HasPathID: true, PathID: primary.id, AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}
	receiveAck := func(carrier protocol.PacketNumber) {
		t.Helper()
		now = now.Add(time.Millisecond)
		_, err := opener.Open(nil, reply.Seal(nil, []byte("ack"), carrier, nil), now, carrier, reply.KeyPhase(), nil)
		require.NoError(t, err)
		m.receiving, m.conn.lastPacketReceivedTime = backup, now
		require.NoError(t, m.conn.handleAckFrame(ack, protocol.Encryption1RTT, now))
	}
	receiveAck(0)
	assert.Zero(t, primary.lastPTOSend)
	assert.Nil(t, primary.failure)
	assert.False(t, m.validate(delayed, now), "ACK progress invalidates the outstanding challenge")
	require.NoError(t, m.tick(now))
	require.False(t, primary.draining(), "the delayed response retired the primary")

	// Repeating the same PATH_ACK in a new packet isn't further progress.
	_, fresh := startCheck()
	receiveAck(1)
	require.NotNil(t, primary.failure)
	require.True(t, m.validate(fresh, now))
	require.NoError(t, m.tick(now))
	require.True(t, primary.draining())
}

func TestMultipathPTOWhileSendQueueBlocked(t *testing.T) {
	m := testMultipath(t)
	sent, backup := m.paths[0].sent, m.paths[1]
	backup.validated, backup.rtt = true, utils.NewRTTStats()
	backup.route = &sendRoute{remote: &net.UDPAddr{Port: 4444}}

	now := monotime.Time(time.Second)
	sent.DropPackets(protocol.EncryptionInitial, now)
	sent.DropPackets(protocol.EncryptionHandshake, now)
	sendPing := func() {
		pn := sent.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		sent.SentPacket(now, pn, nil, nil, []ackhandler.Frame{{Frame: &wire.PingFrame{}}},
			protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	expire := func() {
		t.Helper()
		now = sent.GetLossDetectionTimeout()
		require.NotZero(t, now)
		require.NoError(t, m.tick(now))
	}

	sendPing()
	expire()
	expire() // The shared send queue is still full. Neither PTO probe has left.
	require.Nil(t, backup.probe, "two timeouts for the same flight shouldn't trigger a backup check")

	require.True(t, sent.QueueProbePacket(protocol.PacketNumberSpaceAppData))
	sendPing()
	expire()
	require.NotNil(t, backup.probe, "an unanswered PTO probe should trigger a backup check")
}
