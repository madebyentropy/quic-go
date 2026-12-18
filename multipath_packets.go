package quic

import (
	"time"

	"github.com/madebyentropy/quic-go/internal/protocol"
)

// Acknowledging a packet carrying a PATH_ACK trims the receive history of
// the path named by that frame, even if it was sent on another path.
func (c *Conn) ignorePacketsBelow(id protocol.PathID, pn protocol.PacketNumber) {
	if c.mp == nil {
		c.receivedPacketHandler.IgnorePacketsBelow(pn)
	} else if p := c.mp.path(id); p != nil && p.received != nil {
		p.received.IgnorePathPacketsBelow(pn)
	}
}

func (c *Conn) maxPTO() time.Duration {
	if c.mp != nil {
		return c.mp.keys.MaxPTO()
	}
	return c.rttStats.PTO(true)
}

func (m *multipath) statelessReset(token protocol.StatelessResetToken) bool {
	for _, p := range m.paths {
		if !p.draining() && p.dest != nil && p.dest.IsActiveStatelessResetToken(token) {
			return true
		}
	}
	return false
}

func (m *multipath) close(immediate bool) {
	// Suppress stateless resets during draining. A close encrypted for one
	// path cannot be replayed as a response on a different path.
	for _, p := range m.paths {
		if p.dest != nil && !p.draining() {
			p.dest.Close()
		}
		if p.src != nil {
			if immediate {
				p.src.RemoveAll()
			} else {
				p.src.ReplaceWithClosed(nil, 3*m.keys.MaxPTO())
			}
		}
	}
}
