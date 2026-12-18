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
	i := &pathInfo{path: p, local: localAddrForRoute(p.writer.LocalAddr(), p.route.info), remote: p.route.remote}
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
	if p.migration != nil {
		return p.migration.local
	}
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

// Stats reports the latest path measurements, including after retirement.
// Ordinary migration paths share recovery state. RTT and congestion
// estimates are available once the path has carried application traffic.
func (p *Path) Stats() PathStats {
	if m := p.migration; m != nil {
		m.conn.migrationMu.Lock()
		defer m.conn.migrationMu.Unlock()
		return m.stats()
	}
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

// Disable stops using this multipath path locally, even when it is the last
// usable path. It drops incoming packets and pending sends on this path.
// A write already in progress can still complete. Disable doesn't notify
// the peer. Reliable data is retransmitted on a usable path.
//
// The connection can wait for a fresh path within its normal idle timeout.
// Recovery without a working path needs unused path IDs and connection IDs
// already exchanged by both peers. A disabled path can't be used again.
// The client can close the old Transport and use [Conn.AddPathTo] with
// a new one. Once a replacement is available, call [Path.Close] to retire
// the disabled ID.
func (p *Path) Disable() error {
	if p.mp == nil {
		return ErrMultipathNotNegotiated
	}
	return p.request(context.Background(), disablePath)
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

// Paths returns a snapshot of usable, validated paths. Multipath paths are
// ordered by ID. With ordinary QUIC, the client also sees migration paths
// it can switch to without probing again.
func (c *Conn) Paths() []*Path {
	if !c.pathsReady() {
		return nil
	}
	if s := c.selectedPath.Load(); s != nil {
		return slices.Clone(s.paths)
	}
	p := c.migrationPath()
	if pm := c.pathManagerOutgoing.Load(); pm != nil {
		return pm.validatedPaths(p)
	}
	return []*Path{p}
}

// CurrentPath returns the path selected for outgoing data. It returns nil
// before handshake completion, when no usable path remains, or after close.
// Without multipath, only paths created by AddPath or AddPathTo can be
// probed or selected. The original path and server paths are read-only.
func (c *Conn) CurrentPath() *Path {
	if !c.pathsReady() {
		return nil
	}
	if s := c.selectedPath.Load(); s != nil {
		return s.current
	}
	return c.migrationPath()
}

func (c *Conn) pathsReady() bool {
	select {
	case <-c.handshakeCompleteChan:
		return c.ctx.Err() == nil
	default:
		return false
	}
}

// AddPathTo creates a client path to the same peer. Without multipath,
// it requires a transport and the current peer address, like AddPath.
// With multipath a nil transport uses the original socket. No packets
// are sent on the new path until Probe is called. A different transport
// must use the same connection ID length. The caller owns its socket.
func (c *Conn) AddPathTo(t *Transport, remote net.Addr) (*Path, error) {
	select {
	case <-c.handshakeCompleteChan:
	default:
		return nil, errors.New("cannot add path before handshake completion")
	}
	if c.mp == nil {
		if t != nil && samePeerAddress(remote, c.RemoteAddr()) {
			return c.AddPath(t)
		}
		return nil, ErrMultipathNotNegotiated
	}
	if err := context.Cause(c.ctx); err != nil {
		return nil, err
	}
	if c.perspective != protocol.PerspectiveClient || remote == nil {
		return nil, errors.New("opening a path requires a client and a peer address")
	}
	if t == nil {
		t = c.mp.original
	}
	if t == nil || t.Conn == nil {
		return nil, errors.New("missing path socket")
	}
	if addr, ok := remote.(*net.UDPAddr); ok {
		if addr == nil || addr.Port <= 0 || addr.Port > 65535 || addr.IP.To16() == nil {
			return nil, errors.New("invalid UDP path address")
		}
		remote = &net.UDPAddr{IP: slices.Clone(addr.IP), Port: addr.Port, Zone: addr.Zone}
		if pref := c.peerParams.Load().PreferredAddress; pref != nil &&
			(t == c.mp.original || addrsEqual(c.conn.LocalAddr(), t.Conn.LocalAddr())) {
			// Section 2.2: on the same local address this would be a
			// migration of path 0, not a new path. Decline that migration.
			a := addr.AddrPort()
			if a == pref.IPv6 || (a.Addr().Unmap() == pref.IPv4.Addr() && a.Port() == pref.IPv4.Port()) {
				return nil, errors.New("server preferred address requires path 0 migration")
			}
		}
	} else if _, ok := c.conn.RemoteAddr().(*net.UDPAddr); ok {
		return nil, errors.New("expected a UDP path address")
	}
	if c.peerParams.Load().DisableActiveMigration && addrsEqual(remote, c.conn.RemoteAddr()) {
		return nil, errors.New("peer disabled new paths to its handshake address")
	}
	if err := t.init(false); err != nil {
		return nil, err
	}
	if t.connIDLen != c.srcConnIDLen {
		return nil, errors.New("path transports must use the same connection ID length")
	}
	return &Path{mp: c.mp, tr: t, remote: remote}, nil
}

func samePeerAddress(a, b net.Addr) bool {
	u, udp := a.(*net.UDPAddr)
	v, peerUDP := b.(*net.UDPAddr)
	if udp || peerUDP {
		return u != nil && v != nil && u.Zone == v.Zone && addrsEqual(u, v)
	}
	return a != nil && b != nil && a.Network() == b.Network() && addrsEqual(a, b)
}
