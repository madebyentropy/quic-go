package quic

import (
	"net"

	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/udp"
)

type sender interface {
	Send(p *udp.PacketBuffer, gsoSize uint16, ecn protocol.ECN)
	SendOnPath(*udp.PacketBuffer, *sendRoute, uint16, protocol.ECN)
	SendProbe(*udp.PacketBuffer, net.Addr, udp.PacketInfo)
	Run() error
	WouldBlock() bool
	Available() <-chan struct{}
	Close()
}

type queueEntry struct {
	buf     *udp.PacketBuffer
	gsoSize uint16
	ecn     protocol.ECN
	route   *sendRoute
}

type sendQueue struct {
	queue       chan queueEntry
	closeCalled chan struct{} // runStopped when Close() is called
	runStopped  chan struct{} // runStopped when the run loop returns
	available   chan struct{}
	conn        sendConn
}

var _ sender = &sendQueue{}

const sendQueueCapacity = 8

func newSendQueue(conn sendConn) sender {
	return &sendQueue{
		conn:        conn,
		runStopped:  make(chan struct{}),
		closeCalled: make(chan struct{}),
		available:   make(chan struct{}, 1),
		queue:       make(chan queueEntry, sendQueueCapacity),
	}
}

// Send sends out a packet. It's guaranteed to not block.
// Callers need to make sure that there's actually space in the send queue by calling WouldBlock.
// Otherwise Send will panic.
func (h *sendQueue) Send(p *udp.PacketBuffer, gsoSize uint16, ecn protocol.ECN) {
	h.enqueue(queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn})
}

func (h *sendQueue) SendOnPath(p *udp.PacketBuffer, route *sendRoute, gsoSize uint16, ecn protocol.ECN) {
	h.enqueue(queueEntry{buf: p, route: route, gsoSize: gsoSize, ecn: ecn})
}

func (h *sendQueue) enqueue(e queueEntry) {
	select {
	case h.queue <- e:
		// clear available channel if we've reached capacity
		if len(h.queue) == sendQueueCapacity {
			select {
			case <-h.available:
			default:
			}
		}
	case <-h.runStopped:
		e.buf.Release()
	default:
		panic("sendQueue.Send would have blocked")
	}
}

func (h *sendQueue) SendProbe(p *udp.PacketBuffer, addr net.Addr, info udp.PacketInfo) {
	h.conn.WriteTo(p.Data, addr, info)
}

func (h *sendQueue) WouldBlock() bool {
	return len(h.queue) == sendQueueCapacity
}

func (h *sendQueue) Available() <-chan struct{} {
	return h.available
}

func (h *sendQueue) Run() error {
	defer close(h.runStopped)
	var shouldClose bool
	for {
		if shouldClose && len(h.queue) == 0 {
			return nil
		}
		select {
		case <-h.closeCalled:
			h.closeCalled = nil // prevent this case from being selected again
			// make sure that all queued packets are actually sent out
			shouldClose = true
		case e := <-h.queue:
			var err error
			switch {
			case e.route == nil:
				err = h.conn.Write(e.buf.Data, e.gsoSize, e.ecn)
			case !e.route.retired.Load() && e.route.writeErr.Load() == nil:
				writer := e.route.writer
				if writer == nil {
					writer = h.conn
				}
				err = writer.WriteOnRoute(e.buf.Data, e.route, e.gsoSize, e.ecn)
			}
			e.buf.Release()
			if err != nil {
				// This additional check enables:
				// 1. Checking for "datagram too large" message from the kernel, as such,
				// 2. Path MTU discovery,and
				// 3. Eventual detection of loss PingFrame.
				if !udp.IsSendMsgSizeErr(err) {
					if e.route == nil || e.route.wake == nil {
						return err
					}
					// Report this route's failure to the connection loop. The
					// queue may still have packets for a healthy socket.
					cause := err
					e.route.writeErr.Store(&cause)
					e.route.wake()
				}
			}
			select {
			case h.available <- struct{}{}:
			default:
			}
		}
	}
}

func (h *sendQueue) Close() {
	close(h.closeCalled)
	// wait until the run loop returned
	<-h.runStopped
}
