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
	"github.com/madebyentropy/quic-go/internal/udp"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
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

func TestMultipathUnusedPathRecoveryState(t *testing.T) {
	m := testMultipath(t)
	m.conn.perspective = protocol.PerspectiveServer
	p := m.paths[1]
	cid := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6})
	p.src = &connIDGenerator{activeSrcConnIDs: map[uint64]protocol.ConnectionID{0: cid}}
	// A correctly addressed packet without valid keys doesn't start
	// recovery. Abandonment can then overtake the first valid packet.
	receive := func() {
		rp := receivedPacket{buffer: udp.GetPacketBuffer(), data: append([]byte{0x40}, cid.Bytes()...), rcvTime: monotime.Now()}
		ok, err := m.conn.handleOnePacket(rp, 0, activePathID)
		require.NoError(t, err)
		require.False(t, ok)
		require.Nil(t, p.sent)
		require.Nil(t, p.received)
		require.Nil(t, p.route)
	}
	receive()
	require.NoError(t, m.abandon(p.id, 0, monotime.Now()))
	receive()
}

func TestMultipathAbandonDoesNotExtendValidation(t *testing.T) {
	m := testMultipath(t)
	m.conn.perspective = protocol.PerspectiveServer
	now := monotime.Now()
	p := m.paths[1]
	p.rtt = utils.NewRTTStats()
	p.mtu = newMTUDiscoverer(p.rtt, 1200, 1400, nil)
	p.startValidation(m.preferred.route.remote, udp.PacketInfo{}, now)
	deadline := p.probe.expires
	m.receiving = p
	require.NoError(t, m.handleControl(&wire.PathAbandonFrame{PathID: 0}, protocol.ConnectionID{}, deadline.Add(-time.Millisecond)))
	m.receiving = nil
	require.True(t, m.paths[0].draining())
	require.False(t, p.usable())
	require.Equal(t, deadline, p.probe.expires)
	var te *qerr.TransportError
	require.ErrorAs(t, m.handleRequests(deadline), &te)
	require.Equal(t, qerr.NoViablePathError, te.ErrorCode)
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

func TestMultipathSupersededControlLoss(t *testing.T) {
	m := testMultipath(t)
	p := m.preferred
	q := m.conn.retransmissionQueue
	lost := q.AckHandler(protocol.Encryption1RTT).OnLost
	require.NoError(t, m.advertise(p, true))
	first := p.advertised
	require.NoError(t, m.grant())
	frames, _ := m.conn.framer.AppendControlFrames(nil, 1200, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 2)
	for _, f := range frames {
		lost(f.Frame)
	}
	require.NoError(t, m.advertise(p, false))
	require.NoError(t, m.grant())
	require.NotSame(t, first, p.advertised)
	frames, _ = m.conn.framer.AppendControlFrames(nil, 1200, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 2)
	for _, f := range frames {
		lost(f.Frame)
	}
	abandon := &wire.PathAbandonFrame{PathID: 42}
	lost(abandon)
	var retry []wire.Frame
	for q.HasData(protocol.Encryption1RTT) {
		f := q.GetFrame(protocol.Encryption1RTT, 1200, protocol.Version1)
		require.NotNil(t, f)
		retry = append(retry, f)
	}
	require.ElementsMatch(t, []wire.Frame{p.advertised, &wire.MaxPathIDFrame{MaxPathID: m.localMax}, abandon}, retry)
}

func TestMultipathRetainsExpiredCounters(t *testing.T) {
	m := testMultipath(t)
	p := m.paths[1]
	p.src = &connIDGenerator{}
	p.rtt = utils.NewRTTStats()
	m.preparePackets(p, m.newUnpacker(p.id))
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

func TestMultipathRebindingBudget(t *testing.T) {
	m := testMultipath(t)
	p := m.paths[0]
	now := monotime.Now()
	active := p.route
	packet := receivedPacket{rcvTime: now, remoteAddr: &net.UDPAddr{Port: 4444}, data: make([]byte, 50)}
	require.False(t, p.observeAddress(packet), "no spare CID")
	require.NoError(t, m.addCID(0, &wire.NewConnectionIDFrame{
		SequenceNumber: 1, ConnectionID: protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
	}))
	require.True(t, p.observeAddress(packet))
	a := p.migration
	require.NotNil(t, a)
	require.False(t, p.observeAddress(receivedPacket{remoteAddr: &net.UDPAddr{Port: 3333}, data: make([]byte, 1200)}))
	require.Equal(t, protocol.ByteCount(150), a.budget)
	ctrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
	p.packer = tp.packer
	tp.packer.pnManager = p.sent
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(ctrl), nil).Times(2)
	sender := NewMockSender(ctrl)
	m.conn.sendQueue = sender
	var sizes []int
	sender.EXPECT().SendOnPath(gomock.Any(), a.route, uint16(0), protocol.ECNUnsupported).Do(
		func(b *udp.PacketBuffer, _ *sendRoute, _ uint16, _ protocol.ECN) {
			sizes = append(sizes, len(b.Data))
			b.Release()
		}).Times(2)
	require.NoError(t, m.probeMigration(p, now))
	require.Zero(t, a.budget)
	now = a.probe.retry
	require.NoError(t, m.probeMigration(p, now))
	require.Equal(t, []int{150}, sizes)
	small := &wire.PathResponseFrame{Data: a.probe.challenges[0]}
	m.receiving = p
	require.True(t, m.validate(small, now), "a matching response on the old tuple validates the challenged address")
	require.False(t, a.validated)
	m.rebinding = true
	require.Same(t, active, p.route)
	require.NoError(t, m.probeMigration(p, now))
	require.Equal(t, []int{150, 1200}, sizes)
	require.False(t, m.validate(small, now), "old response can't establish the MTU")
	require.True(t, m.validate(&wire.PathResponseFrame{Data: a.probe.challenges[0]}, now))
	require.True(t, a.validated)
	require.NoError(t, m.finishReceive(p, 5, false, nil, now))
	require.Same(t, active, p.route, "probing alone doesn't migrate the sender")
	// Even a validated candidate can't use a CID retired by the peer.
	require.NoError(t, m.addCID(0, &wire.NewConnectionIDFrame{
		SequenceNumber: 2, RetirePriorTo: 2, ConnectionID: protocol.ParseConnectionID([]byte{5, 6, 7, 8}),
	}))
	require.True(t, a.route.retired.Load())
	require.Nil(t, p.migration)
	require.NoError(t, m.finishReceive(p, 6, true, &wire.PathChallengeFrame{}, now))
	require.True(t, active.retired.Load())
	require.Equal(t, active.remote, p.route.remote)
	require.False(t, p.route.retired.Load())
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

func TestMultipathRecoveryNeedsFreshRoundTrip(t *testing.T) {
	m := testMultipath(t)
	now := monotime.Now()
	primary, backup := m.paths[0], m.paths[1]
	backup.validated, backup.rtt = true, utils.NewRTTStats()
	backup.route = &sendRoute{remote: &net.UDPAddr{Port: 4444}}
	backup.mtu = newMTUDiscoverer(backup.rtt, 1200, 1400, nil)
	challenge := func() *wire.PathResponseFrame {
		m.checkAlternatives(primary, now)
		frames := backup.probe.frames(nil, now, time.Millisecond)
		return &wire.PathResponseFrame{Data: frames[0].Frame.(*wire.PathChallengeFrame).Data}
	}
	old := challenge()
	m.receiving = primary
	require.False(t, m.validate(old, now), "wrong path")
	m.receiving = backup
	m.clearFailure(primary) // intervening progress cancels the outstanding check
	require.False(t, m.validate(old, now))
	late := challenge()
	now = backup.probe.expires
	require.False(t, m.validate(late, now))
	require.NoError(t, m.handleRequests(now))
	require.True(t, backup.usable())
	require.Nil(t, primary.failure.confirmed)
	fresh := challenge()
	require.False(t, m.validate(late, now))
	require.True(t, m.validate(fresh, now))
	require.False(t, m.validate(fresh, now))
	require.NoError(t, m.tick(now))
	require.Same(t, backup, m.preferred)
	require.True(t, primary.draining())
	require.True(t, primary.route.retired.Load())
	require.True(t, backup.usable())
}
