package quic

import (
	"bytes"
	"net"
	"testing"

	"github.com/madebyentropy/quic-go/internal/ackhandler"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/udp"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestMultipathPreferredPathGSOBatch(t *testing.T) {
	const mtu = 1350
	ctrl := gomock.NewController(t)
	m := testMultipath(t)
	p := m.paths[1]
	writer := NewMockSendConn(ctrl)
	writer.EXPECT().capabilities().Return(udp.Capabilities{GSO: true, ECN: true}).AnyTimes()
	writer.EXPECT().LocalAddr().Return(&net.UDPAddr{Port: 4444}).AnyTimes()
	p.writer = writer
	p.route = &sendRoute{writer: writer, remote: m.paths[0].route.remote}
	p.src, p.dest = &connIDGenerator{}, &connIDManager{}
	p.rtt = utils.NewRTTStats()
	m.preparePackets(p, m.newUnpacker(p.id))
	p.mtu = newMTUDiscoverer(p.rtt, mtu, protocol.MaxPacketBufferSize, nil)
	p.validated = true
	m.selectPath(p)

	packer := NewMockPacker(ctrl)
	p.packer = packer
	now := monotime.Now()
	var want []byte
	for i, size := range []int{mtu, mtu, 321} {
		data := bytes.Repeat([]byte{byte(i + 1)}, size)
		want = append(want, data...)
		packer.EXPECT().AppendPacket(gomock.Any(), protocol.ByteCount(mtu), now, m.conn.version).DoAndReturn(
			func(b *udp.PacketBuffer, _ protocol.ByteCount, _ monotime.Time, _ protocol.Version) (shortHeaderPacket, error) {
				b.Data = append(b.Data, data...)
				return shortHeaderPacket{
					PacketNumber: p.sent.PopPacketNumber(protocol.PacketNumberSpaceAppData),
					Length:       protocol.ByteCount(size),
					Frames:       []ackhandler.Frame{{Frame: &wire.PingFrame{}}},
				}, nil
			})
	}
	packer.EXPECT().AppendPacket(gomock.Any(), protocol.ByteCount(mtu), now, m.conn.version).Return(shortHeaderPacket{}, errNothingToPack)

	sender := NewMockSender(ctrl)
	m.conn.sendQueue = sender
	sender.EXPECT().WouldBlock().Return(false).AnyTimes()
	var got []byte
	var gsoSizes []uint16
	sender.EXPECT().SendOnPath(gomock.Any(), gomock.Any(), gomock.Any(), protocol.ECT0).Do(
		func(b *udp.PacketBuffer, route *sendRoute, gsoSize uint16, _ protocol.ECN) {
			defer b.Release()
			require.Same(t, p.route, route)
			got = append(got, b.Data...)
			gsoSizes = append(gsoSizes, gsoSize)
		}).AnyTimes()

	require.NoError(t, m.conn.triggerSending(now))
	require.Zero(t, m.paths[0].stats.PacketsSent.Load())
	require.Zero(t, m.paths[0].dest.packetsSinceLastChange)
	require.Equal(t, uint64(3), p.stats.PacketsSent.Load())
	require.Equal(t, uint32(3), p.dest.packetsSinceLastChange)
	require.Equal(t, uint64(len(want)), p.stats.BytesInFlight.Load())
	require.Equal(t, want, got)
	require.Equal(t, []uint16{mtu}, gsoSizes)
}
