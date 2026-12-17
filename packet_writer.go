package quic

import (
	"io"
	"net"

	"github.com/quic-go/quic-go/internal/ackhandler"
)

// PacketWriter extends a virtual batch writer. Both hooks are optional.
// They can run concurrently and must be safe for multiple connections.
type PacketWriter struct {
	// Blocked must not wait. Return nil if writable, or a channel that closes
	// when the connection should check again. This only gates ordinary data
	// packing. It does not grant permission to send or reserve queue space.
	Blocked func(net.Addr) <-chan struct{}

	// Submit replaces WritePacketBatch for ordinary batches, with one
	// receipt per packet in wire order. Before passing a packet to a writer,
	// call Start on its receipt and arrange one Finish per fragment, even on
	// cancellation. Unstarted packets are discarded on return. Neither data
	// nor the slice may be retained, only pointers to started receipts.
	// The same deadline, prefix and no-retry rules as WritePacketBatch apply.
	Submit func(data []byte, addr net.Addr, stride uint16, receipts []PacketSubmission) (int, error)
}

// PacketSubmission records the local result of one ordinary 1-RTT packet.
type PacketSubmission = ackhandler.PacketSubmission

// PacketPath identifies the exact installation used for this submission.
type PacketPath = ackhandler.PacketPath

func (e queueEntry) write(conn sendConn) error {
	if len(e.receipts) == 0 {
		return conn.Write(e.buf.Data, e.gsoSize, e.ecn)
	}
	b := e.buf.Data
	n, err := virtualBatch(conn).writer.Submit(b[:len(b):len(b)], conn.RemoteAddr(), e.gsoSize, e.receipts)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func (e queueEntry) releaseWrite() {
	for i := range e.receipts {
		e.receipts[i].DiscardUnstarted()
	}
	e.buf.Release()
}
