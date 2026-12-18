package ackhandler

import (
	"testing"
	"time"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

func TestMultipathQueuedAckAfterPruning(t *testing.T) {
	now := monotime.Now()
	queued := func(t *testing.T) *ReceivedPacketHandler {
		t.Helper()
		h := NewReceivedPacketHandler(utils.DefaultLogger)
		for _, pn := range []protocol.PacketNumber{1, 3} {
			require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		}
		require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
		// The missing packet arrives before the peer acknowledges our ACK of 1 and 3.
		require.NoError(t, h.ReceivedPacket(2, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		require.True(t, h.AckDue(now))
		return h
	}

	t.Run("all ranges pruned", func(t *testing.T) {
		h := queued(t)
		h.IgnorePathPacketsBelow(4)
		require.False(t, h.AckDue(now))
		require.False(t, h.AckDue(now.Add(MaxAckDelay)))
		require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
		require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, false))

		require.NoError(t, h.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		require.False(t, h.AckDue(now))
		ack := h.GetAckFrame(protocol.Encryption1RTT, now.Add(MaxAckDelay), true)
		require.NotNil(t, ack)
		require.Equal(t, ackRanges(4), ack.AckRanges)
	})

	t.Run("remaining ranges", func(t *testing.T) {
		h := queued(t)
		for _, pn := range []protocol.PacketNumber{4, 6, 7} {
			require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		}
		h.IgnorePathPacketsBelow(4)
		require.True(t, h.AckDue(now))
		ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
		require.NotNil(t, ack)
		require.Equal(t, ackRanges(4, 6, 7), ack.AckRanges)
	})
}

func TestMultipathProbeLossBeforeAppDataPTO(t *testing.T) {
	now := monotime.Now()
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(10*time.Millisecond, 0)
	h := NewSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil,
		protocol.PerspectiveClient, nil, utils.DefaultLogger)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)

	var packets packetTracker
	send := func(at monotime.Time, probe bool) protocol.PacketNumber {
		pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		h.SentPacket(at, pn, nil, nil, []Frame{packets.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, probe)
		return pn
	}
	probe := send(now, true)
	expiry := now.Add(pathProbePacketLossTimeout)
	dataSent := expiry.Add(-time.Millisecond)
	send(dataSent, false)
	pto := dataSent.Add(rtt.PTO(true))
	require.Equal(t, expiry, h.GetLossDetectionTimeout())

	sent, err := h.OnPathLossDetectionTimeout(expiry)
	require.NoError(t, err)
	require.Zero(t, sent)
	require.Equal(t, []protocol.PacketNumber{probe}, packets.Lost)
	require.NotEqual(t, SendPTOAppData, h.SendMode(expiry))
	require.Equal(t, pto, h.GetLossDetectionTimeout())
	sent, err = h.OnPathLossDetectionTimeout(pto)
	require.NoError(t, err)
	require.Equal(t, dataSent, sent)
	require.Equal(t, SendPTOAppData, h.SendMode(pto))
}
