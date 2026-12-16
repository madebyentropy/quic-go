package quic

import (
	"errors"
	"net"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"
	"github.com/quic-go/quic-go/internal/wire"
)

// OwnedPacket transfers exclusive, writable storage for one datagram.
// The transport calls Owner.Release exactly once, possibly on another
// goroutine. Release must not block or call back into the transport.
// RemoteAddr is immutable and must outlive the packet storage.
type OwnedPacket struct {
	Data       []byte
	RemoteAddr net.Addr
	Owner      interface{ Release() }
}

var errOwnedPacket = errors.New("quic: invalid owned packet batch")

func (t *Transport) readOwnedBatch(batch []OwnedPacket) error {
	n, err := t.ReadOwnedPackets(batch)
	if n < 0 || n > len(batch) || n == 0 && err == nil {
		for _, p := range batch {
			if p.Owner != nil {
				p.Owner.Release()
			}
		}
		clear(batch)
		return errOwnedPacket
	}
	for _, p := range batch[:n] {
		if p.Owner == nil || p.RemoteAddr == nil {
			if p.Owner != nil {
				p.Owner.Release()
			}
			err = errOwnedPacket
			continue
		}
		if len(p.Data) == 0 || len(p.Data) > protocol.MaxPacketBufferSize {
			p.Owner.Release()
			continue
		}
		t.handleOwnedPacket(p)
	}
	clear(batch[:n])
	return err
}

func (t *Transport) handleOwnedPacket(packet OwnedPacket) {
	data := packet.Data
	p := receivedPacket{data: data[:len(data):len(data)], remoteAddr: packet.RemoteAddr, rcvTime: monotime.Now(), owner: packet.Owner}
	// only a single short-header packet can move straight to a connection.
	// keep coalescing, listener queues, closed connections, resets and
	// non-QUIC traffic on ordinary QUIC storage.
	if wire.IsPotentialQUICPacket(data[0]) && !wire.IsLongHeaderPacket(data[0]) {
		if id, err := wire.ParseConnectionID(data, t.connIDLen); err == nil {
			handler, _ := (*packetHandlerMap)(t).Get(id)
			switch handler.(type) {
			case *wrappedConn, *pathReceiver:
				handler.handlePacket(p)
				return
			}
		}
	}
	p.copyOwned()
	t.handlePacket(p)
}

func (p *receivedPacket) copyOwned() {
	p.buffer = udp.GetPacketBuffer()
	p.buffer.Data = append(p.buffer.Data, p.data...)
	p.data = p.buffer.Data
	p.owner.Release()
	p.owner = nil
}
