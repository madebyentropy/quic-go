package udp

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// EnableGRO lets Linux deliver consecutive datagrams in one receive buffer.
// Only change sockets we read directly, never a caller's ReadBatch adapter.
// Restore the socket option before returning a borrowed socket to its owner.
func EnableGRO(conn Conn) func() {
	c, ok := conn.(*oobConn)
	if !ok {
		return nil
	}
	if _, ok := c.OOBCapablePacketConn.(*net.UDPConn); !ok {
		return nil
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	disabled, _ := strconv.ParseBool(os.Getenv("QUIC_GO_DISABLE_GRO"))
	var enabled, restore bool
	if err := raw.Control(func(fd uintptr) {
		value, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO)
		if err != nil {
			return
		}
		enabled = value != 0
		if !enabled && !disabled {
			enabled = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) == nil
			restore = enabled
		}
	}); err != nil || !enabled {
		return nil
	}
	b := &groBatch{source: c.batchConn}
	for i := range b.msgs {
		b.msgs[i].Buffers = [][]byte{make([]byte, 1<<16)}
		b.msgs[i].OOB = make([]byte, oobBufferSize)
	}
	c.batchConn = b
	return func() {
		c.batchConn = b.source
		if restore {
			_ = raw.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 0)
			})
		}
	}
}

type groBatch struct {
	source batchConn
	// Reserve at most 256 KiB of aggregate payload storage per socket.
	// Drain every segment before reading into these buffers again.
	msgs   [4]ipv4.Message
	pos, n int
	data   []byte
	stride int
}

// Split before dispatch: even datagrams from the same address can belong to
// different connections. Each needs independently writable packet storage.
func (b *groBatch) ReadBatch(dst []ipv4.Message, flags int) (int, error) {
	for {
		if b.pos == b.n {
			n, err := b.source.ReadBatch(b.msgs[:], flags)
			if err != nil || n == 0 {
				return 0, err
			}
			b.pos, b.n = 0, n
		}
		written := 0
		for b.pos < b.n && written < len(dst) {
			msg := &b.msgs[b.pos]
			if len(b.data) == 0 {
				b.stride = segmentSize(msg)
				if b.stride <= 0 || b.stride > len(dst[written].Buffers[0]) {
					b.pos++
					continue
				}
				b.data = msg.Buffers[0][:msg.N]
			}
			d := &dst[written]
			d.Addr, d.Flags = msg.Addr, msg.Flags
			d.NN = copy(d.OOB, msg.OOB[:msg.NN])
			d.N = copy(d.Buffers[0], b.data[:min(len(b.data), b.stride)])
			written++
			b.data = b.data[d.N:]
			if len(b.data) == 0 {
				b.pos++
			}
		}
		if written != 0 {
			return written, nil
		}
	}
}

func segmentSize(msg *ipv4.Message) int {
	if msg.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return 0
	}
	for oob := msg.OOB[:msg.NN]; len(oob) > 0; {
		hdr, body, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return 0
		}
		if hdr.Level == unix.IPPROTO_UDP && hdr.Type == unix.UDP_GRO {
			// Linux reports the receive stride as an int, unlike the
			// uint16 passed to UDP_SEGMENT on writes.
			if len(body) != 4 {
				return 0
			}
			return int(binary.NativeEndian.Uint32(body))
		}
		oob = rest
	}
	return msg.N
}
