package quic

import (
	"io"
	"net"
	"testing"
	"testing/synctest"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"
	"github.com/quic-go/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestPacketWriterWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newServerTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed())
		pc := NewMockRawConn(gomock.NewController(t))
		pc.EXPECT().LocalAddr()
		pc.EXPECT().Capabilities().AnyTimes()
		ready := make(chan struct{})
		writable := false
		var written int
		writer := &PacketWriter{
			Blocked: func(net.Addr) <-chan struct{} {
				if writable {
					return nil
				}
				return ready
			},
			Submit: func(b []byte, _ net.Addr, stride uint16, rs []PacketSubmission) (int, error) {
				for i := range rs {
					rs[i].Start(PacketPath{Slot: 1}, 1)
					rs[i].Finish(uint16(min(int(stride), len(b)-written)))
					written += int(stride)
				}
				return len(b), nil
			},
		}
		c := tc.conn.Conn
		c.sentPacketHandler.ReceivedBytes(2400, monotime.Now())
		c.conn = newSendConn(&virtualConn{Conn: pc, writer: writer, writeBatch: func([]byte, net.Addr, uint16) (int, error) { panic("untracked write") }}, tc.remoteAddr, udp.PacketInfo{}, utils.DefaultLogger)
		c.sendQueue = newSendQueue(c.conn)
		tc.packer.EXPECT().PackAckOnlyPacket(c.maxPacketSize(), gomock.Any(), gomock.Any()).Return(shortHeaderPacket{}, nil, errNothingToPack).MinTimes(1)
		done := make(chan error, 1)
		go func() { done <- c.run() }()
		c.scheduleSending()
		synctest.Wait()
		require.Zero(t, written)
		require.Equal(t, blockModeCongestionLimited, c.blocked)
		// opening the writer is the only wakeup. preserve a skipped number.
		for _, number := range []protocol.PacketNumber{2, 4} {
			tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(buf *udp.PacketBuffer, size protocol.ByteCount, _ monotime.Time, _ protocol.Version) (shortHeaderPacket, error) {
				buf.Data = append(buf.Data, make([]byte, size)...)
				return shortHeaderPacket{PacketNumber: number, Length: size, Frames: []ackhandler.Frame{}}, nil
			})
		}
		tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(shortHeaderPacket{}, errNothingToPack)
		writable = true
		close(ready)
		synctest.Wait()
		require.EqualValues(t, 2*c.maxPacketSize(), written)
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		c.destroy(nil)
		require.NoError(t, <-done)
	})
}

func TestPacketWriterFailedPrefix(t *testing.T) {
	pc := NewMockRawConn(gomock.NewController(t))
	pc.EXPECT().LocalAddr()
	calls := 0
	w := &PacketWriter{Submit: func(data []byte, _ net.Addr, stride uint16, r []PacketSubmission) (int, error) {
		calls++
		require.Equal(t, len(data), cap(data))
		require.Equal(t, 2, len(r))
		r[0].Start(PacketPath{Slot: 2}, 1)
		return int(stride), nil
	}}
	conn := newSendConn(&virtualConn{Conn: pc, writer: w}, &net.UDPAddr{}, udp.PacketInfo{}, utils.DefaultLogger)
	q := newSendQueue(conn)
	var receipts [4]PacketSubmission
	for i := range 2 {
		buf := getPacketWithContents([]byte("abcdefg"))
		q.SendTracked(buf, 4, protocol.ECNUnsupported, receipts[i*2:i*2+2])
	}
	require.ErrorIs(t, q.Run(), io.ErrShortWrite)
	q.Close()
	require.Equal(t, 1, calls)
	_, _, pending := receipts[0].Result()
	require.True(t, pending.IsZero())
	receipts[0].Finish(4)
	for i := range receipts {
		_, n, at := receipts[i].Result()
		require.False(t, at.IsZero())
		require.EqualValues(t, []int{4, 0, 0, 0}[i], n)
	}
}
