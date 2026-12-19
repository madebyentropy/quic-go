package quic

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/udp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func getPacketWithContents(b []byte) *udp.PacketBuffer {
	buf := udp.GetPacketBuffer()
	buf.Data = buf.Data[:len(b)]
	copy(buf.Data, b)
	return buf
}

func TestSendQueueSkipsRetiredRoutes(t *testing.T) {
	c := NewMockSendConn(gomock.NewController(t))
	q := newSendQueue(c)
	primary := &sendRoute{remote: &net.UDPAddr{Port: 900}}
	old := &sendRoute{remote: &net.UDPAddr{Port: 1000}}
	next := &sendRoute{remote: &net.UDPAddr{Port: 2000}}
	q.SendOnPath(getPacketWithContents([]byte("primary")), primary, 1200, protocol.ECT0)
	q.SendOnPath(getPacketWithContents([]byte("old")), old, 0, protocol.ECNNon)
	q.SendOnPath(getPacketWithContents([]byte("new")), next, 0, protocol.ECNNon)
	primary.retired.Store(true)
	old.retired.Store(true)
	c.EXPECT().WriteOnRoute([]byte("new"), next, uint16(0), protocol.ECNNon)
	go q.Run()
	q.Close()
}

func TestSendQueueIsolatesSocketFailure(t *testing.T) {
	ctrl := gomock.NewController(t)
	one, two := NewMockSendConn(ctrl), NewMockSendConn(ctrl)
	q := newSendQueue(one)
	notified := make(chan struct{}, 1)
	broken := &sendRoute{writer: one, wake: func() { notified <- struct{}{} }}
	healthy := &sendRoute{writer: two}
	cause := errors.New("interface lost")
	one.EXPECT().WriteOnRoute([]byte("one"), broken, uint16(0), protocol.ECNUnsupported).Return(cause)
	two.EXPECT().WriteOnRoute([]byte("two"), healthy, uint16(0), protocol.ECNUnsupported)
	q.SendOnPath(getPacketWithContents([]byte("one")), broken, 0, protocol.ECNUnsupported)
	q.SendOnPath(getPacketWithContents([]byte("skip")), broken, 0, protocol.ECNUnsupported)
	q.SendOnPath(getPacketWithContents([]byte("two")), healthy, 0, protocol.ECNUnsupported)
	done := make(chan error, 1)
	go func() { done <- q.Run() }()
	q.Close()
	require.NoError(t, <-done)
	require.Len(t, notified, 1)
	require.NotNil(t, broken.writeErr.Load())
	require.ErrorIs(t, *broken.writeErr.Load(), cause)
}

func TestSendQueueSendOnePacket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		q := newSendQueue(c)

		written := make(chan struct{})
		c.EXPECT().Write([]byte("foobar"), uint16(10), protocol.ECT1).Do(
			func([]byte, uint16, protocol.ECN) error { close(written); return nil },
		)

		done := make(chan struct{})
		go func() {
			q.Run()
			close(done)
		}()

		q.Send(getPacketWithContents([]byte("foobar")), 10, protocol.ECT1)
		synctest.Wait()

		select {
		case <-written:
		default:
			t.Fatal("write should have returned")
		}

		q.Close()
		synctest.Wait()

		select {
		case <-done:
		default:
			t.Fatal("Run should have returned")
		}
	})
}

func TestSendQueueBlocking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		q := newSendQueue(c)

		blockWrite := make(chan struct{})
		written := make(chan struct{}, 1)
		c.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Do(
			func([]byte, uint16, protocol.ECN) error {
				select {
				case written <- struct{}{}:
				default:
				}
				<-blockWrite
				return nil
			},
		).AnyTimes()

		done := make(chan struct{})
		go func() {
			q.Run()
			close(done)
		}()

		// +1, since one packet will be queued in the Write call
		for i := range sendQueueCapacity + 1 {
			require.False(t, q.WouldBlock())
			q.Send(getPacketWithContents([]byte("foobar")), 10, protocol.ECT1)
			// make sure that the first packet is actually enqueued in the Write call
			if i == 0 {
				select {
				case <-written:
				case <-time.After(time.Second):
					t.Fatal("timeout")
				}
			}
		}
		require.True(t, q.WouldBlock())
		select {
		case <-q.Available():
			t.Fatal("should not be available")
		default:
		}
		require.Panics(t, func() { q.Send(getPacketWithContents([]byte("foobar")), 10, protocol.ECT1) })

		// allow one packet to be sent
		blockWrite <- struct{}{}
		select {
		case <-written:
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}
		select {
		case <-q.Available():
			require.False(t, q.WouldBlock())
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		// when calling Close, all packets are first sent out
		closed := make(chan struct{})
		go func() {
			q.Close()
			close(closed)
		}()

		synctest.Wait()

		select {
		case <-closed:
			t.Fatal("Close should have blocked")
		default:
		}

		for range sendQueueCapacity {
			blockWrite <- struct{}{}
		}
		synctest.Wait()

		select {
		case <-closed:
		default:
			t.Fatal("Close should have returned")
		}
		select {
		case <-done:
		default:
			t.Fatal("Run should have returned")
		}
	})
}

func TestSendQueueWriteError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		q := newSendQueue(c)

		c.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(assert.AnError)
		q.Send(getPacketWithContents([]byte("foobar")), 6, protocol.ECNNon)

		errChan := make(chan error, 1)
		go func() { errChan <- q.Run() }()

		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, assert.AnError)
		default:
			t.Fatal("Run should have returned")
		}

		// further calls to Send should not block
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			for range 2 * sendQueueCapacity {
				q.Send(getPacketWithContents([]byte("raboof")), 6, protocol.ECNNon)
			}
		}()

		synctest.Wait()

		select {
		case <-sent:
		default:
			t.Fatal("Send should have returned")
		}
	})
}

func TestSendQueueSendProbe(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	c := NewMockSendConn(mockCtrl)
	q := newSendQueue(c)

	addr := &net.UDPAddr{IP: net.IPv4(42, 42, 42, 42), Port: 42}
	localAddr := netip.MustParseAddr("43.43.43.43")
	c.EXPECT().WriteTo([]byte("foobar"), addr, udp.PacketInfo{
		Addr: localAddr,
	})
	q.SendProbe(getPacketWithContents([]byte("foobar")), addr, udp.PacketInfo{
		Addr: localAddr,
	})
}
