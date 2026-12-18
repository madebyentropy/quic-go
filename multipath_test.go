package quic

import (
	"context"
	"math"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/madebyentropy/quic-go/internal/ackhandler"
	"github.com/madebyentropy/quic-go/internal/handshake"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/qerr"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func testMultipath(t *testing.T) *multipath {
	t.Helper()
	tc := newClientTestConnection(t, nil, nil, false)
	c := tc.conn.Conn
	tc.sendConn.EXPECT().currentRoute().Return(&sendRoute{remote: c.RemoteAddr()})
	c.handshakeComplete, c.handshakeConfirmed = true, true
	c.peerParams.Store(&wire.TransportParameters{ActiveConnectionIDLimit: 2})
	c.connIDManager.addStatelessResetToken = func(protocol.StatelessResetToken) {}
	c.connIDManager.removeStatelessResetToken = func(protocol.StatelessResetToken) {}
	c.mp = newMultipath(c, &handshake.MultipathKeys{}, 2, 0)
	close(c.handshakeCompleteChan)
	return c.mp
}

func TestMultipathReorderedControl(t *testing.T) {
	m := testMultipath(t)
	now := monotime.Now()
	handle := func(f wire.Frame) error { return m.handleControl(f, protocol.ConnectionID{}, now) }
	for _, seq := range []uint64{3, 1, 2} {
		require.NoError(t, handle(&wire.PathStatusFrame{PathID: 2, SequenceNumber: seq, Backup: seq == 3}))
	}
	p := m.paths[2]
	require.True(t, p.backup())
	require.False(t, p.usable())
	// A CID offer can overtake MAX_PATH_ID, and sequence 1 can overtake 0.
	cid := func(id protocol.PathID, seq uint64, b byte) error {
		return handle(&wire.PathNewConnectionIDFrame{PathID: id, NewConnectionIDFrame: wire.NewConnectionIDFrame{
			SequenceNumber: seq, ConnectionID: protocol.ParseConnectionID([]byte{b}), StatelessResetToken: protocol.StatelessResetToken{b},
		}})
	}
	require.NoError(t, cid(2, 1, 11))
	require.NoError(t, cid(2, 0, 10))
	require.NoError(t, cid(2, 1, 11))
	require.Equal(t, uint64(1), p.dest.activeSequenceNumber)
	require.Empty(t, p.dest.queue)
	require.NoError(t, cid(2, 2, 12))
	var te *qerr.TransportError
	for _, err := range []error{
		cid(2, 1, 13), cid(2, 2, 13), cid(1, 1, 11), cid(1, 3, 12),
		handle(&wire.PathCIDsBlockedFrame{PathID: 1, NextSequenceNumber: 1}),
		handle(&wire.PathRetireConnectionIDFrame{PathID: 1, SequenceNumber: 0}),
	} {
		require.ErrorAs(t, err, &te)
		require.Equal(t, qerr.ProtocolViolation, te.ErrorCode)
	}
	_, ok := p.dest.GetConnIDForPath(migrationCID)
	require.True(t, ok)
	require.Error(t, cid(1, 0, 12), "a probing CID is still in use")
	require.NoError(t, handle(&wire.PathAbandonFrame{PathID: 2}))
	require.True(t, p.draining())
	require.True(t, p.dest.closed)
	require.NoError(t, handle(&wire.PathStatusFrame{PathID: 2, SequenceNumber: 4}))
	require.NoError(t, cid(2, 3, 14))
	require.True(t, p.backup())
	require.Empty(t, p.dest.queue)
	deadline := p.drainUntil
	now = now.Add(time.Second)
	require.NoError(t, handle(&wire.PathAbandonFrame{PathID: 2}))
	require.Equal(t, deadline, p.drainUntil)
	require.NoError(t, m.expire(now))
	require.Nil(t, m.path(2))
	require.Equal(t, protocol.PathID(3), m.localMax)
	require.NoError(t, cid(2, 4, 15))
	require.Nil(t, m.path(2))
}

func TestMultipathCreditBounded(t *testing.T) {
	m := testMultipath(t)
	next, err := m.nextPath()
	require.NoError(t, err)
	require.Nil(t, next)
	require.NotNil(t, m.blocked)
	for range 100 {
		require.NoError(t, m.grant())
	}
	require.Len(t, m.paths, 9)
	require.Equal(t, protocol.PathID(8), m.localMax)
	m.localMax = math.MaxUint32
	m.issued = m.localMax
	m.paths = m.paths[:len(m.paths)-1]
	require.NoError(t, m.grant())
	require.Equal(t, protocol.PathID(math.MaxUint32), m.localMax)
}

func TestMultipathPendingProbesBounded(t *testing.T) {
	m := testMultipath(t)
	m.conn.config.MaxPaths = 32
	probe := func() (bool, error) {
		return m.request(&pathRequest{op: probePath, handle: &Path{mp: m}, ctx: t.Context()}, monotime.Now())
	}
	for range 31 {
		pending, err := probe()
		require.NoError(t, err)
		require.True(t, pending)
	}
	pending, err := probe()
	require.ErrorIs(t, err, ErrPathLimitReached)
	require.False(t, pending)
}

func TestMultipathConfiguration(t *testing.T) {
	require.Nil(t, (&Config{}).initialMaxPathID())
	require.Error(t, validateConfig(&Config{InitialMaxPaths: 2}))
	require.Error(t, validateConfig(&Config{MaxPaths: 32}))
	require.Error(t, validateConfig(&Config{EnableMultipath: true, InitialMaxPaths: 10}))
	require.Error(t, validateConfig(&Config{EnableMultipath: true, InitialMaxPaths: 3, MaxPaths: 2}))
	require.Error(t, validateConfig(&Config{EnableMultipath: true, InitialMaxPaths: 4097, MaxPaths: math.MaxUint32}))
	for _, tc := range []struct {
		initial, max uint32
		want         protocol.PathID
	}{
		{0, 0, 1},
		{1, 0, 0},
		{3, 0, 2},
		{9, 0, 8},
		{0, 1, 0},
		{0, 32, 1},
		{3, 32, 2},
		{32, 32, 31},
		{4096, math.MaxUint32, 4095},
	} {
		c := &Config{EnableMultipath: true, InitialMaxPaths: tc.initial, MaxPaths: tc.max}
		require.NoError(t, validateConfig(c))
		require.Equal(t, tc.want, *populateConfig(c).initialMaxPathID())
	}
}

func TestMultipathCancellationWinsBeforeResponse(t *testing.T) {
	m := testMultipath(t)
	now := monotime.Now()
	ctx, cancel := context.WithCancel(t.Context())
	p := m.paths[1]
	p.rtt = utils.NewRTTStats()
	p.probe = &pathValidation{expires: now.Add(time.Second)}
	p.opened = &pathRequest{ctx: ctx, result: make(chan error, 1)}
	result := p.opened.result
	m.receiving = p
	frames := p.probe.frames(nil, now, time.Millisecond)
	cancel()
	require.False(t, m.validate(&wire.PathResponseFrame{Data: frames[0].Frame.(*wire.PathChallengeFrame).Data}, now))
	require.NoError(t, m.handleRequests(now))
	require.ErrorIs(t, <-result, context.Canceled)
	require.True(t, p.draining())
	require.False(t, p.validated)
}

func TestMultipathIndependentPreferences(t *testing.T) {
	m := testMultipath(t)
	p := m.paths[0]
	require.True(t, m.incoming(p.src.activeSrcConnIDs[0]) == p)
	require.NoError(t, m.advertise(p, true))
	first := p.advertised
	require.True(t, first.Backup)
	require.NoError(t, m.advertise(p, true))
	require.Same(t, first, p.advertised)
	require.False(t, p.backup(), "advertising a preference does not change the peer's preference")
	require.NoError(t, m.advertise(p, false))
	require.Greater(t, p.advertised.SequenceNumber, first.SequenceNumber)
	require.False(t, p.advertised.Backup)
	require.True(t, first.Backup)
	require.False(t, m.statelessReset(protocol.StatelessResetToken{77}))
}

func TestMultipathRetainsExpiredCounters(t *testing.T) {
	m := testMultipath(t)
	p := m.paths[1]
	p.src = &connIDGenerator{}
	p.rtt = utils.NewRTTStats()
	m.preparePackets(p)
	now := monotime.Now()
	m.paths[0].sent.ReceivedBytes(1700, now)
	p.sent.ReceivedBytes(1200, now)
	require.Equal(t, uint64(1200), p.stats.BytesReceived.Load())
	require.Equal(t, uint64(2900), m.conn.ConnectionStats().BytesReceived)
	require.NoError(t, m.abandon(1, 0, now))
	require.NoError(t, m.expire(p.drainUntil))
	require.Nil(t, m.path(1))
	require.Equal(t, uint64(2900), m.conn.ConnectionStats().BytesReceived)
}

func TestMultipathAckRouting(t *testing.T) {
	m := testMultipath(t)
	now := monotime.Now()
	zero, one := m.paths[0], m.paths[1]
	one.received = ackhandler.NewReceivedPacketHandler(utils.DefaultLogger)
	for _, p := range []*mpPath{zero, one} {
		require.NoError(t, p.received.ReceivedPacket(7, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	}
	// Neither delayed ACK warrants packing a standalone packet yet.
	require.NoError(t, m.conn.maybeSendAckOnlyPacket(now))
	now = now.Add(time.Second)
	for _, p := range []*mpPath{one, zero} {
		source := &pathAckSource{m: m, path: p}
		ack := source.GetAckFrame(protocol.Encryption1RTT, now, true)
		require.NotNil(t, ack)
		require.True(t, ack.HasPathID)
		require.Equal(t, p.id, ack.PathID)
		require.Equal(t, protocol.PacketNumber(7), ack.LargestAcked())
	}
	one.drainUntil = now.Add(time.Second)
	require.NoError(t, one.received.ReceivedPacket(8, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.Equal(t, 1, m.ackPath(now, true))
	ack := (&pathAckSource{m: m, path: zero}).GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.Equal(t, protocol.PathID(1), ack.PathID)
	require.Equal(t, protocol.PacketNumber(8), ack.LargestAcked())
}

func TestMultipathAckTurnsAcrossRetirement(t *testing.T) {
	m := testMultipath(t)
	now := monotime.Now()
	for _, p := range m.paths[1:] {
		p.received = ackhandler.NewReceivedPacketHandler(utils.DefaultLogger)
	}
	source := &pathAckSource{m: m, path: m.preferred}
	for n, want := range []protocol.PathID{0, 1, 2, 0, 2} {
		// Keep every path busy. Removing 1 must neither skip path 2
		// nor let the newly granted slot inherit an ACK for path 1.
		if n == 2 {
			require.NoError(t, m.abandon(1, 0, now))
			now = m.path(1).drainUntil
			require.NoError(t, m.expire(now))
		}
		for _, p := range m.paths {
			if p.received != nil {
				require.NoError(t, p.received.ReceivedPacket(protocol.PacketNumber(n), protocol.ECNCE, protocol.Encryption1RTT, now, true))
			}
		}
		ack := source.GetAckFrame(protocol.Encryption1RTT, now, false)
		require.NotNil(t, ack)
		require.Equal(t, want, ack.PathID)
	}
}

func TestMultipathPeerAddressPolicy(t *testing.T) {
	m := testMultipath(t)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer socket.Close()
	m.original = &Transport{Conn: socket}
	pref := &wire.PreferredAddress{IPv4: netip.MustParseAddrPort("192.0.2.2:443"), IPv6: netip.MustParseAddrPort("[2001:db8::1]:443")}
	m.conn.peerParams.Store(&wire.TransportParameters{PreferredAddress: pref, DisableActiveMigration: true})
	for _, addr := range []netip.AddrPort{pref.IPv4, pref.IPv6} {
		_, err := m.conn.AddPathTo(nil, net.UDPAddrFromAddrPort(addr))
		require.ErrorContains(t, err, "path 0 migration")
	}
	_, err = m.conn.AddPath(nil)
	require.ErrorContains(t, err, "handshake address")
}
