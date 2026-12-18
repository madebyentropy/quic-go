package quic

import (
	"context"
	"errors"
	"net"
	"slices"

	"github.com/madebyentropy/quic-go/internal/protocol"
)

var (
	ErrMultipathNotNegotiated = errors.New("multipath was not negotiated")
	ErrLastPath               = errors.New("cannot close the last validated path")
	ErrPathLimitReached       = errors.New("path limit reached")
	ErrPathValidationFailed   = errors.New("path validation failed")
)

// PathID identifies a multipath packet number space for this connection.
// The handshake path is 0. IDs are never reused within a connection.
type PathID int64

// InvalidPathID indicates that a path has no multipath identity.
const InvalidPathID PathID = -1

// PathStatus is a preference for the peer's outgoing traffic.
type PathStatus uint8

const (
	PathStatusUnknown PathStatus = iota
	PathAvailable
	PathBackup
)

// PathStats uses the same units as ConnectionStats, scoped to a single path.
// RTT samples can include an acknowledgment returned over another path.
type PathStats struct {
	ConnectionStats
	BytesInFlight uint64
	MTU           uint16 // Current maximum QUIC packet size, in bytes.
}

// Only the connection loop changes path state. Publish addresses and status
// together, alongside the fixed references to the path's atomic counters.
type pathInfo struct {
	path          *mpPath
	local, remote net.Addr
	mtu           uint16
	peer          PathStatus
}

func (p *mpPath) updateInfo() {
	if p.handle == nil {
		return
	}
	i := &pathInfo{path: p, local: p.handle.mp.conn.conn.LocalAddr(), remote: p.route.remote}
	if p.mtu != nil {
		i.mtu = uint16(p.mtu.CurrentSize())
	}
	if p.status != nil {
		i.peer = PathAvailable
		if p.backup() {
			i.peer = PathBackup
		}
	}
	p.handle.info.Store(i)
}

// ID returns InvalidPathID for ordinary migration and before Probe obtains
// connection IDs for this path.
func (p *Path) ID() PathID {
	if i := p.info.Load(); i != nil {
		return PathID(i.path.id)
	}
	return InvalidPathID
}

// LocalAddr returns the path's local network address.
func (p *Path) LocalAddr() net.Addr {
	if i := p.info.Load(); i != nil {
		return i.local
	}
	if p.tr != nil {
		return p.tr.Conn.LocalAddr()
	}
	return p.mp.conn.conn.LocalAddr()
}

// RemoteAddr returns the path's peer address.
func (p *Path) RemoteAddr() net.Addr {
	if i := p.info.Load(); i != nil {
		return i.remote
	}
	return p.remote
}

// Stats reports the latest multipath measurements, including after retirement.
// It returns zero values if this path has no multipath identity.
func (p *Path) Stats() PathStats {
	i := p.info.Load()
	if i == nil {
		return PathStats{}
	}
	s := i.path
	return PathStats{ConnectionStats: readStats(s.rtt, s.stats), BytesInFlight: s.stats.BytesInFlight.Load(), MTU: i.mtu}
}

// PeerStatus returns the latest preference received from the peer.
func (p *Path) PeerStatus() PathStatus {
	if i := p.info.Load(); i != nil {
		return i.peer
	}
	return PathStatusUnknown
}

// AdvertiseStatus asks the peer to treat this path as available or backup.
// The peer can ignore the request. It doesn't change local sending.
func (p *Path) AdvertiseStatus(status PathStatus) error {
	if p.mp == nil {
		return ErrMultipathNotNegotiated
	}
	switch status {
	case PathBackup:
		return p.request(context.Background(), advertiseBackup)
	case PathAvailable:
		return p.request(context.Background(), advertiseAvailable)
	case PathStatusUnknown:
	}
	return errors.New("invalid path status")
}

// Paths returns a snapshot of validated multipath paths, ordered by ID.
// Each handle continues to reflect changes to that path.
func (c *Conn) Paths() []*Path {
	if s := c.selectedPath.Load(); s != nil && c.ctx.Err() == nil {
		return slices.Clone(s.paths)
	}
	return nil
}

// CurrentPath returns the path selected for outgoing data, or nil if
// multipath wasn't negotiated or the connection has closed.
func (c *Conn) CurrentPath() *Path {
	if s := c.selectedPath.Load(); s != nil && c.ctx.Err() == nil {
		return s.current
	}
	return nil
}

// AddPathTo creates a client path to another address of the same peer.
// A nil transport uses the original socket. No packets are sent on the
// new path until Probe is called.
func (c *Conn) AddPathTo(t *Transport, remote net.Addr) (*Path, error) {
	select {
	case <-c.handshakeCompleteChan:
	default:
		return nil, errors.New("cannot add path before handshake completion")
	}
	if c.mp == nil {
		return nil, ErrMultipathNotNegotiated
	}
	if err := context.Cause(c.ctx); err != nil {
		return nil, err
	}
	if c.perspective != protocol.PerspectiveClient || remote == nil {
		return nil, errors.New("opening a path requires a client and a peer address")
	}
	if t != nil {
		if _, ok := c.connIDGenerator.connRunners[(*packetHandlerMap)(t)]; !ok {
			return nil, errors.New("expected the original transport")
		}
	}
	if addr, ok := remote.(*net.UDPAddr); ok {
		if addr == nil || addr.Port <= 0 || addr.Port > 65535 || addr.IP.To16() == nil {
			return nil, errors.New("invalid UDP path address")
		}
		remote = &net.UDPAddr{IP: slices.Clone(addr.IP), Port: addr.Port, Zone: addr.Zone}
	} else if _, ok := c.conn.RemoteAddr().(*net.UDPAddr); ok {
		return nil, errors.New("expected a UDP path address")
	}
	if c.peerParams.Load().DisableActiveMigration && addrsEqual(remote, c.conn.RemoteAddr()) {
		return nil, errors.New("peer disabled new paths to its handshake address")
	}
	return &Path{mp: c.mp, tr: t, remote: remote}, nil
}
