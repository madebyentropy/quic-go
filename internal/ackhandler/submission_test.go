package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestSubmissionRecovery(t *testing.T) {
	h := NewSentPacketHandler(0, 1200, &utils.RTTStats{}, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger).(*sentPacketHandler)
	var tracker packetTracker
	now := monotime.Now()
	var r [3]PacketSubmission
	for i, pn := range []protocol.PacketNumber{7, 9, 10} {
		h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNUnsupported, 1200, false, false)
		h.TrackSubmission(pn, &r[i])
		r[i].Start(PacketPath{Slot: 1, Revision: 2, Epoch: 3}, 2)
	}
	h.hist.SkippedPacket(8)
	r[0].Finish(1000)
	r[0].Finish(200)
	r[1].Finish(1000)
	r[1].Finish(0)
	require.EqualValues(t, 3600, h.bytesInFlight)
	require.Empty(t, tracker.Lost)
	// packet 10 was delivered before the local writer returned. packet 9
	// is below both loss thresholds, but one fragment was never written.
	ack := func(pn protocol.PacketNumber) {
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, now.Add(100*time.Microsecond))
		require.NoError(t, err)
	}
	ack(10)
	require.Equal(t, []protocol.PacketNumber{9}, tracker.Lost)
	require.EqualValues(t, 1200, h.bytesInFlight)
	r[2].Finish(200)
	r[2].Finish(1000)
	ack(7)
	ack(10)
	require.Equal(t, []protocol.PacketNumber{10, 7}, tracker.Acked)
	require.Equal(t, []protocol.PacketNumber{9}, tracker.Lost)
	require.Zero(t, h.bytesInFlight)
	require.Zero(t, h.hist.NumOutstanding())
	require.Zero(t, h.appDataPackets.numOutstanding)
}

func TestSubmissionMigration(t *testing.T) {
	h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	var tracker packetTracker
	now := monotime.Now()
	var pending, rejected PacketSubmission
	h.SentPacket(now, 1, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(1)}, protocol.Encryption1RTT, protocol.ECNUnsupported, 1200, false, false)
	h.TrackSubmission(1, &pending)
	old := PacketPath{Slot: 1, Revision: 3, Epoch: 7}
	pending.Start(old, 2)
	pending.Finish(1000)
	h.MigratedPath(now, 1200)
	require.Zero(t, h.bytesInFlight)
	require.Equal(t, []protocol.PacketNumber{1}, tracker.Lost)

	// a rejected ACK-only packet must not cause another congestion charge.
	h.SentPacket(now, 2, 0, nil, nil, protocol.Encryption1RTT, protocol.ECNUnsupported, 32, false, false)
	h.TrackSubmission(2, &rejected)
	rejected.DiscardUnstarted()
	h.SentPacket(now, 3, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(3)}, protocol.Encryption1RTT, protocol.ECNUnsupported, 1200, false, false)
	pending.Finish(200)
	path, n, at := pending.Result()
	require.Equal(t, old, path)
	require.EqualValues(t, 1200, n)
	require.False(t, at.IsZero())
	require.EqualValues(t, 1200, h.bytesInFlight)
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(3)}, protocol.Encryption1RTT, now.Add(time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, []protocol.PacketNumber{3}, tracker.Acked)
	require.Equal(t, []protocol.PacketNumber{1}, tracker.Lost)
	require.Zero(t, h.bytesInFlight)
	require.Zero(t, h.hist.NumOutstanding())
	require.Zero(t, h.appDataPackets.numOutstanding)
}
