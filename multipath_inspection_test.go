package quic

import (
	"net"
	"net/netip"
	"testing"

	"github.com/madebyentropy/quic-go/internal/handshake"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/udp"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func validateInspectionPath(t *testing.T, m *multipath, writer sendConn, info udp.PacketInfo) *mpPath {
	t.Helper()
	p := m.paths[1]
	p.writer, p.rtt = writer, utils.NewRTTStats()
	p.mtu = newMTUDiscoverer(p.rtt, 1200, 1400, nil)
	now := monotime.Now()
	p.startValidation(m.paths[0].route.remote, info, now)
	p.probe.frames(nil, now, p.rtt.PTO(true))
	m.receiving = p
	require.True(t, m.validate(&wire.PathResponseFrame{Data: p.probe.challenges[0]}, now))
	m.receiving = nil
	return p
}

func TestMultipathConnectionStateGSOFollowsSelectedWriter(t *testing.T) {
	m := testMultipath(t)
	writer := NewMockSendConn(gomock.NewController(t))
	writer.EXPECT().LocalAddr().Return(&net.UDPAddr{Port: 4444}).AnyTimes()
	caps := udp.Capabilities{GSO: true}
	writer.EXPECT().capabilities().DoAndReturn(func() udp.Capabilities { return caps }).AnyTimes()
	p := validateInspectionPath(t, m, writer, udp.PacketInfo{})

	require.True(t, m.conn.ConnectionState().Multipath)
	require.False(t, m.conn.ConnectionState().GSO)
	m.selectPath(p)
	require.Same(t, p.handle, m.conn.CurrentPath())
	assert.True(t, m.conn.ConnectionState().GSO)
	caps.GSO = false // The writer can disable GSO after a send error.
	assert.False(t, m.conn.ConnectionState().GSO)
}

func TestMultipathServerLocalAddrOnWildcardSocket(t *testing.T) {
	ctrl := gomock.NewController(t)
	tc := newServerTestConnection(t, ctrl, nil, false, connectionOptHandshakeConfirmed())
	socket := NewMockRawConn(ctrl)
	socket.EXPECT().LocalAddr().Return(&net.UDPAddr{IP: net.IPv4zero, Port: 443}).AnyTimes()
	socket.EXPECT().Capabilities().Return(udp.Capabilities{}).AnyTimes()
	c := tc.conn.Conn
	c.conn = newSendConn(socket, tc.remoteAddr, udp.PacketInfo{Addr: netip.MustParseAddr("192.0.2.1")}, c.logger)
	c.mp = newMultipath(c, &handshake.MultipathKeys{}, 1, 1)
	initial := c.CurrentPath()
	p := validateInspectionPath(t, c.mp, c.conn, udp.PacketInfo{Addr: netip.MustParseAddr("192.0.2.2")})

	require.Equal(t, "192.0.2.1:443", c.LocalAddr().String())
	assert.Equal(t, "192.0.2.2:443", p.handle.LocalAddr().String())
	c.mp.selectPath(p)
	require.Same(t, p.handle, c.CurrentPath())
	assert.Equal(t, "192.0.2.2:443", c.LocalAddr().String())
	assert.Equal(t, "192.0.2.1:443", initial.LocalAddr().String())
}
