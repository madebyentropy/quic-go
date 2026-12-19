package quic

import (
	"errors"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/udp"
)

// Register the entire set atomically with respect to Transport.Close.
// A client never accepts traffic for an additional path on another socket.
func (m *multipath) bind(p *mpPath, t *Transport) error {
	runner := (*packetHandlerMap)(t)
	receiver := &pathReceiver{Conn: m.conn, id: pathID(p.id)}
	if t == m.original {
		receiver = m.conn.connIDGenerator.connRunners[runner]
	}
	t.mutex.Lock()
	if err := t.closeErr; err != nil {
		t.mutex.Unlock()
		return err
	}
	for _, cid := range p.src.activeSrcConnIDs {
		if _, exists := t.handlers[cid]; exists {
			t.mutex.Unlock()
			return errors.New("connection ID already registered on path transport")
		}
	}
	for _, cid := range p.src.activeSrcConnIDs {
		t.handlers[cid] = receiver
	}
	p.src.connRunners[runner] = receiver
	t.mutex.Unlock()
	p.transport = t
	if t != m.original {
		p.writer = newSendConn(t.conn, p.handle.remote, udp.PacketInfo{}, m.conn.logger)
		// Register the first token on this transport when the probe is sent.
		d := p.dest
		d.addStatelessResetToken = func(token protocol.StatelessResetToken) { runner.AddResetToken(token, receiver) }
		d.removeStatelessResetToken = runner.RemoveResetToken
	}
	return nil
}

func (m *multipath) onTransport(p *mpPath, source pathID) bool {
	if p.transport == m.original {
		return source == activePathID
	}
	return source == pathID(p.id)
}

// A transport can host several paths. Retire the non-selected ones first
// so that a switch never chooses a sibling on the same failed socket.
func (m *multipath) removeTransport(t *Transport, cause error, now monotime.Time) error {
	for _, p := range m.paths {
		if !p.disabled && p.route != nil && p.transport == t && p != m.preferred {
			if err := m.failPath(p, cause, now); err != nil {
				return err
			}
		}
	}
	// Once the application has disabled a path, the client can discard
	// its socket before it has a replacement. The connection still owns
	// the unused IDs and will bind them when Probe picks a new socket.
	if !m.preferred.disabled && m.preferred.transport == t {
		return m.failPath(m.preferred, cause, now)
	}
	return nil
}

// A local I/O failure only ends the connection if there is no other
// usable path. Preserve the original error and don't try to send a
// CONNECTION_CLOSE on the failed socket.
func (m *multipath) failPath(p *mpPath, cause error, now monotime.Time) error {
	p.finishOpen(cause)
	if p == m.preferred && m.alternative(p) == nil {
		m.conn.destroyImpl(cause)
		return cause
	}
	return m.abandon(p.id, 0x3e76, now)
}

func (c *Conn) transportClosed(t *Transport, cause error) {
	select {
	case <-c.handshakeCompleteChan:
		if c.mp != nil && c.perspective == protocol.PerspectiveClient {
			r := &pathRequest{lost: t, cause: cause, result: make(chan error, 1)}
			select {
			case <-c.ctx.Done():
				return
			case c.mp.requests <- r:
				c.scheduleSending()
			}
			select {
			case <-c.ctx.Done():
				return
			case err := <-r.result:
				if err == nil {
					return
				}
			}
		}
	default:
	}
	c.destroy(cause)
}
