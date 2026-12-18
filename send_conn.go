package quic

import (
	"net"
	"sync/atomic"

	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/udp"
	"github.com/madebyentropy/quic-go/internal/utils"
)

// A sendConn allows sending using a simple Write() on a non-connected packet conn.
type sendConn interface {
	Write(b []byte, gsoSize uint16, ecn protocol.ECN) error
	WriteOnRoute(b []byte, route *sendRoute, gsoSize uint16, ecn protocol.ECN) error
	currentRoute() *sendRoute
	WriteTo([]byte, net.Addr, udp.PacketInfo) error
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	ChangeRemoteAddr(addr net.Addr, info udp.PacketInfo)

	capabilities() udp.Capabilities
}

// A queued packet keeps the address and source interface it was built for,
// even if migration completes while the writer is handing it to the socket.
type sendRoute struct {
	writer   sendConn
	wake     func()
	writeErr atomic.Pointer[error]
	remote   net.Addr
	info     udp.PacketInfo
	oob      []byte
	retired  atomic.Bool
}

func newSendRoute(remote net.Addr, info udp.PacketInfo) *sendRoute {
	oob := info.OOB()
	// The single writer appends UDP_SEGMENT and ECN control messages.
	oob = append(oob, make([]byte, 64)...)[:len(oob)]
	return &sendRoute{remote: remote, info: info, oob: oob}
}

type sconn struct {
	udp.Conn

	localAddr net.Addr

	route atomic.Pointer[sendRoute]

	logger utils.Logger

	// If GSO enabled, and we receive a GSO error for this remote address, GSO is disabled.
	gotGSOError atomic.Bool
	// Used to catch the error sometimes returned by the first sendmsg call on Linux,
	// see https://github.com/golang/go/issues/63322.
	wroteFirstPacket bool
}

var _ sendConn = &sconn{}

func localAddrForRoute(localAddr net.Addr, info udp.PacketInfo) net.Addr {
	if info.Addr.IsValid() {
		if udpAddr, ok := localAddr.(*net.UDPAddr); ok {
			addrCopy := *udpAddr
			addrCopy.IP = info.Addr.AsSlice()
			return &addrCopy
		}
	}
	return localAddr
}

func newSendConn(c udp.Conn, remote net.Addr, info udp.PacketInfo, logger utils.Logger) *sconn {
	sc := &sconn{
		Conn:      c,
		localAddr: localAddrForRoute(c.LocalAddr(), info),
		logger:    logger,
	}
	sc.route.Store(newSendRoute(remote, info))
	return sc
}

func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
	return c.WriteOnRoute(p, c.currentRoute(), gsoSize, ecn)
}

func (c *sconn) WriteOnRoute(p []byte, route *sendRoute, gsoSize uint16, ecn protocol.ECN) error {
	err := c.writePacket(p, route.remote, route.oob, gsoSize, ecn)
	if err != nil && gsoSize != 0 && udp.IsGSOError(err) {
		// disable GSO for future calls
		c.gotGSOError.Store(true)
		if c.logger.Debug() {
			c.logger.Debugf("GSO failed when sending to %s", route.remote)
		}
		// send out the packets one by one
		for len(p) > 0 && !route.retired.Load() {
			l := min(len(p), int(gsoSize))
			if err := c.writePacket(p[:l], route.remote, route.oob, 0, ecn); err != nil {
				return err
			}
			p = p[l:]
		}
		return nil
	}
	return err
}

func (c *sconn) writePacket(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) error {
	_, err := c.WritePacket(p, addr, oob, gsoSize, ecn)
	if err != nil && !c.wroteFirstPacket && udp.IsPermissionError(err) {
		_, err = c.WritePacket(p, addr, oob, gsoSize, ecn)
	}
	c.wroteFirstPacket = true
	return err
}

func (c *sconn) WriteTo(b []byte, addr net.Addr, info udp.PacketInfo) error {
	_, err := c.WritePacket(b, addr, info.OOB(), 0, protocol.ECNUnsupported)
	return err
}

func (c *sconn) capabilities() udp.Capabilities {
	capabilities := c.Capabilities()
	if capabilities.GSO {
		capabilities.GSO = !c.gotGSOError.Load()
	}
	return capabilities
}

func (c *sconn) ChangeRemoteAddr(addr net.Addr, info udp.PacketInfo) {
	c.route.Store(newSendRoute(addr, info))
}

func (c *sconn) currentRoute() *sendRoute { return c.route.Load() }
func (c *sconn) RemoteAddr() net.Addr     { return c.currentRoute().remote }
func (c *sconn) LocalAddr() net.Addr      { return c.localAddr }
