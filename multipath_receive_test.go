package quic

import (
	"testing"

	"github.com/madebyentropy/quic-go/internal/ackhandler"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestMultipathReceiveDoesNotStarveOriginalTransport(t *testing.T) {
	m := testMultipath(t)
	c := m.conn
	original, other := m.paths[0], m.paths[1]
	m.original = &Transport{}
	original.transport, other.transport = m.original, &Transport{}
	other.route = &sendRoute{remote: original.route.remote}
	other.validated = true
	cid := original.src.activeSrcConnIDs[0].Bytes()
	cid[0] ^= 1
	other.src = &connIDGenerator{activeSrcConnIDs: map[uint64]protocol.ConnectionID{0: protocol.ParseConnectionID(cid)}}
	other.received = ackhandler.NewReceivedPacketHandler(c.logger)
	other.sent = ackhandler.NewSentPacketHandler(0, protocol.MinInitialPacketSize, utils.NewRTTStats(), &utils.ConnectionStats{},
		true, false, c.ignorePacketsBelow, c.perspective, nil, c.logger)

	ctrl := gomock.NewController(t)
	defer c.receivedPackets.Clear()
	queue := func(p *mpPath, source *pathReceiver, n int) {
		t.Helper()
		u := NewMockUnpacker(ctrl)
		p.unpacker = u
		calls := make([]any, n)
		for i := range n {
			pn := protocol.PacketNumber(i + 1)
			packet := getShortHeaderPacket(t, p.route.remote, p.src.activeSrcConnIDs[0], pn, make([]byte, 20))
			calls[i] = u.EXPECT().UnpackShortHeader(packet.rcvTime, packet.data).Return(
				pn, protocol.PacketNumberLen2, protocol.KeyPhaseOne, []byte{byte(wire.FrameTypePing)}, nil)
			require.True(t, c.receivedPackets.Push(packet, source))
		}
		gomock.InOrder(calls...) // FIFO within each Transport, regardless of interleaving.
	}
	queue(original, c.receivedPackets.active, 1)
	queue(other, &pathReceiver{Conn: c, id: pathID(other.id)}, maxPacketsToProcess)

	_, err := c.handlePackets()
	require.NoError(t, err)
	now := monotime.Now()
	originalAck := original.received.GetAckFrame(protocol.Encryption1RTT, now, false)
	otherAck := other.received.GetAckFrame(protocol.Encryption1RTT, now, false)

	// Drain the last packet to check both receivers' expectations even on starvation.
	_, err = c.handlePackets()
	require.NoError(t, err)
	require.NotNil(t, originalAck, "a full receive turn skipped the already queued packet on the original Transport")
	require.NotNil(t, otherAck)
	require.Equal(t, protocol.PacketNumber(maxPacketsToProcess-1), otherAck.LargestAcked())
}
