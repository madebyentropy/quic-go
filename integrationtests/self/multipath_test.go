package self_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/quic-go"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func multipathPair(t *testing.T, local, remote *net.UDPConn, dest net.Addr) (context.Context, *quic.Conn, *quic.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(cancel)
	conf := getQuicConfig(&quic.Config{Versions: []quic.Version{version}, EnableMultipath: true, InitialMaxPaths: 3})
	l, err := quic.Listen(remote, getTLSConfig(), conf)
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	client, err := quic.Dial(ctx, local, dest, getTLSClientConfig(), conf)
	require.NoError(t, err)
	t.Cleanup(func() { client.CloseWithError(0, "") })
	server, err := l.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { server.CloseWithError(0, "") })
	require.Equal(t, version, client.ConnectionState().Version)
	require.Equal(t, version, server.ConnectionState().Version)
	require.True(t, client.ConnectionState().Multipath)
	require.True(t, server.ConnectionState().Multipath)
	return ctx, client, server
}

func TestMultipathOneSidedOffer(t *testing.T) {
	config := func(enable bool) *quic.Config {
		return getQuicConfig(&quic.Config{EnableMultipath: enable, Versions: []quic.Version{version}})
	}
	for _, tc := range []struct {
		name           string
		client, server bool
	}{
		{"disabled", false, false},
		{"client only", true, false},
		{"server only", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			l, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), config(tc.server))
			require.NoError(t, err)
			defer l.Close()
			// A server can only offer multipath with non-empty connection IDs.
			tr := &quic.Transport{Conn: newUDPConnLocalhost(t)}
			defer tr.Close()
			c, err := tr.Dial(ctx, l.Addr(), getTLSClientConfig(), config(tc.client))
			require.NoError(t, err)
			defer c.CloseWithError(0, "")
			s, err := l.Accept(ctx)
			require.NoError(t, err)
			defer s.CloseWithError(0, "")

			for _, conn := range []*quic.Conn{c, s} {
				require.False(t, conn.ConnectionState().Multipath)
				require.Equal(t, version, conn.ConnectionState().Version)
				_, err := conn.AddPathTo(nil, conn.RemoteAddr())
				require.ErrorIs(t, err, quic.ErrMultipathNotNegotiated)
				p := conn.CurrentPath()
				require.NotNil(t, p)
				require.Equal(t, quic.InvalidPathID, p.ID())
				require.Equal(t, conn.LocalAddr(), p.LocalAddr())
				require.Equal(t, conn.RemoteAddr(), p.RemoteAddr())
				require.Equal(t, quic.PathStatusUnknown, p.PeerStatus())
				require.ErrorIs(t, p.AdvertiseStatus(quic.PathBackup), quic.ErrMultipathNotNegotiated)
				require.Error(t, p.Probe(ctx))
				require.Error(t, p.Switch())
				require.Error(t, p.Close())

				paths := conn.Paths()
				require.Len(t, paths, 1)
				require.Same(t, p, paths[0])
				paths[0] = nil
				require.Same(t, p, conn.Paths()[0])
				require.Same(t, p, conn.CurrentPath())
			}

			out, err := c.OpenUniStreamSync(ctx)
			require.NoError(t, err)
			_, err = out.Write([]byte("ordinary QUIC"))
			require.NoError(t, err)
			require.NoError(t, out.Close())
			in, err := s.AcceptUniStream(ctx)
			require.NoError(t, err)
			d, _ := ctx.Deadline()
			require.NoError(t, in.SetReadDeadline(d))
			b, err := io.ReadAll(in)
			require.NoError(t, err)
			require.Equal(t, "ordinary QUIC", string(b))
			require.NoError(t, c.CloseWithError(0, ""))
			require.Nil(t, c.CurrentPath())
			require.Empty(t, c.Paths())
		})
	}
}

func TestMultipathSwitchWhileStreaming(t *testing.T) {
	socket := newUDPConnLocalhost(t)
	ctx, client, server := multipathPair(t, newUDPConnLocalhost(t), socket, socket.LocalAddr())
	original := client.CurrentPath()
	require.Equal(t, quic.PathID(0), original.ID())
	require.ErrorIs(t, original.Close(), quic.ErrLastPath)
	_, err := server.AddPathTo(nil, server.RemoteAddr())
	require.Error(t, err)
	other, err := client.AddPathTo(nil, client.RemoteAddr())
	require.NoError(t, err)
	require.Equal(t, quic.InvalidPathID, other.ID())
	require.ErrorIs(t, other.Switch(), quic.ErrPathNotValidated)
	out, err := client.OpenStreamSync(ctx)
	require.NoError(t, err)
	deadline, _ := ctx.Deadline()
	require.NoError(t, out.SetDeadline(deadline))
	_, err = out.Write([]byte("before"))
	require.NoError(t, err)
	in, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, in.SetDeadline(deadline))
	prefix := make([]byte, 6)
	_, err = io.ReadFull(in, prefix)
	require.NoError(t, err)
	require.Equal(t, "before", string(prefix))
	require.NoError(t, other.Probe(ctx))
	require.NoError(t, other.Probe(ctx))
	require.Same(t, original, client.CurrentPath())
	require.Equal(t, quic.PathID(1), other.ID())
	require.Eventually(t, func() bool { return len(server.Paths()) == 2 }, time.Second, time.Millisecond)
	peer := server.Paths()[1]
	require.NoError(t, other.AdvertiseStatus(quic.PathBackup))
	require.Eventually(t, func() bool { return peer.PeerStatus() == quic.PathBackup }, time.Second, time.Millisecond)
	require.NoError(t, other.Switch())
	require.Same(t, other, client.CurrentPath())
	require.Equal(t, quic.PathID(0), server.CurrentPath().ID())
	before := other.Stats()
	_, err = out.Write([]byte("after"))
	require.NoError(t, err)
	require.NoError(t, out.Close())
	body, err := io.ReadAll(in)
	require.NoError(t, err)
	require.Equal(t, "after", string(body))
	require.Greater(t, other.Stats().BytesSent, before.BytesSent)
	require.GreaterOrEqual(t, other.Stats().MTU, uint16(1200))
	require.NoError(t, other.Close())
	require.NoError(t, other.Close())
	require.Same(t, original, client.CurrentPath())
	require.ErrorIs(t, other.Switch(), quic.ErrPathClosed)
	require.Len(t, client.Paths(), 1)
	require.Greater(t, other.Stats().BytesSent, before.BytesSent)
}

func TestMultipathCancelAndReplaceOnSameTuple(t *testing.T) {
	socket := newUDPConnLocalhost(t)
	ctx, client, server := multipathPair(t, newUDPConnLocalhost(t), socket, socket.LocalAddr())
	blackhole := newUDPConnLocalhost(t)
	deadline, _ := ctx.Deadline()
	require.NoError(t, blackhole.SetReadDeadline(deadline))
	bad, err := client.AddPathTo(nil, blackhole.LocalAddr())
	require.NoError(t, err)
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- bad.Probe(probeCtx) }()
	n, _, err := blackhole.ReadFromUDP(make([]byte, 1500))
	require.NoError(t, err)
	require.Equal(t, 1200, n)
	cancel()
	require.ErrorIs(t, <-result, context.Canceled)
	require.ErrorIs(t, bad.Probe(ctx), quic.ErrPathClosed)
	original := client.CurrentPath()
	second, err := client.AddPath(nil)
	require.NoError(t, err)
	require.NoError(t, second.Probe(ctx))
	require.Equal(t, quic.PathID(2), second.ID())
	require.Eventually(t, func() bool { return len(server.Paths()) == 2 }, time.Second, time.Millisecond)
	require.NoError(t, server.Paths()[1].Switch())
	require.NoError(t, original.Close())
	third, err := client.AddPath(nil)
	require.NoError(t, err)
	require.NoError(t, third.Probe(ctx))
	require.Equal(t, quic.PathID(3), third.ID())
	require.NoError(t, third.Switch())
	require.Eventually(t, func() bool {
		paths := server.Paths()
		return len(paths) > 0 && paths[len(paths)-1].ID() == third.ID()
	}, time.Second, time.Millisecond)
	require.NoError(t, second.Close())
	out, err := client.OpenUniStreamSync(ctx)
	require.NoError(t, err)
	_, err = out.Write([]byte("replacement"))
	require.NoError(t, err)
	require.NoError(t, out.Close())
	in, err := server.AcceptUniStream(ctx)
	require.NoError(t, err)
	require.NoError(t, in.SetReadDeadline(deadline))
	data, err := io.ReadAll(in)
	require.NoError(t, err)
	require.Equal(t, "replacement", string(data))
}

// The client always sees the same address. The server sees a port change
// and can only deliver its reply after validating the new address.
func TestMultipathRebinding(t *testing.T) {
	t.Run("initial path", func(t *testing.T) { testMultipathRebinding(t, true, false) })
	t.Run("before confirmation", func(t *testing.T) { testMultipathRebinding(t, true, true) })
	t.Run("additional path", func(t *testing.T) { testMultipathRebinding(t, false, false) })
}

func testMultipathRebinding(t *testing.T, initial, loseHandshakeDone bool) {
	local, remote := newUDPConnLocalhost(t), newUDPConnLocalhost(t)
	front, before, after := newUDPConnLocalhost(t), newUDPConnLocalhost(t), newUDPConnLocalhost(t)
	var current atomic.Pointer[net.UDPConn]
	current.Store(before)
	var wg sync.WaitGroup
	var returned atomic.Int64
	for _, socket := range []*net.UDPConn{front, before, after} {
		wg.Go(func() {
			b := make([]byte, 65535)
			for {
				n, _, err := socket.ReadFromUDP(b)
				if err != nil {
					return
				}
				if socket == front {
					_, err = current.Load().WriteTo(b[:n], remote.LocalAddr())
				} else if socket == current.Load() {
					// The NAT mapping can expire after the client sends
					// Finished, before it receives HANDSHAKE_DONE.
					if loseHandshakeDone && socket == before && !wire.IsLongHeaderPacket(b[0]) {
						continue
					}
					if socket == after {
						returned.Add(int64(n))
					}
					_, err = front.WriteTo(b[:n], local.LocalAddr())
				}
				if err != nil {
					return
				}
			}
		})
	}
	t.Cleanup(func() {
		front.Close()
		before.Close()
		after.Close()
		wg.Wait()
	})
	dest := remote.LocalAddr()
	if initial {
		dest = front.LocalAddr()
	}
	ctx, client, server := multipathPair(t, local, remote, dest)
	if !initial {
		primary := client.CurrentPath()
		path, err := client.AddPathTo(nil, front.LocalAddr())
		require.NoError(t, err)
		require.NoError(t, path.Probe(ctx))
		require.NoError(t, path.Switch())
		require.Eventually(t, func() bool { return len(server.Paths()) == 2 }, time.Second, time.Millisecond)
		require.NoError(t, server.Paths()[1].Switch())
		require.NoError(t, primary.Close())
	}
	selected := server.CurrentPath()
	out, err := client.OpenStreamSync(ctx)
	require.NoError(t, err)
	deadline, _ := ctx.Deadline()
	require.NoError(t, out.SetDeadline(deadline))
	_, err = out.Write([]byte("first"))
	require.NoError(t, err)
	in, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, in.SetDeadline(deadline))
	var prefix [5]byte
	_, err = io.ReadFull(in, prefix[:])
	require.NoError(t, err)
	require.Equal(t, "first", string(prefix[:]))
	current.Store(after)
	_, err = out.Write([]byte("more"))
	require.NoError(t, err)
	require.NoError(t, out.Close())
	data, err := io.ReadAll(in)
	require.NoError(t, err)
	require.Equal(t, "more", string(data))
	reply := make([]byte, 32<<10)
	rand.Read(reply)
	_, err = in.Write(reply)
	require.NoError(t, err)
	require.NoError(t, in.Close())
	got, err := io.ReadAll(out)
	require.NoError(t, err)
	require.Equal(t, reply, got)
	require.Greater(t, returned.Load(), int64(len(reply)))
	require.Same(t, selected, server.CurrentPath())
	require.Equal(t, after.LocalAddr().String(), selected.RemoteAddr().String())
	require.Equal(t, after.LocalAddr().String(), server.RemoteAddr().String())
	require.Equal(t, front.LocalAddr().String(), client.RemoteAddr().String())
	require.NotZero(t, server.ConnectionStats().CongestionWindow)
}

func TestMultipathTransportClose(t *testing.T) {
	for _, original := range []bool{true, false} {
		name := "additional"
		if original {
			name = "original"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			cfg := getQuicConfig(&quic.Config{EnableMultipath: true, Versions: []quic.Version{version}})
			l, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), cfg)
			require.NoError(t, err)
			defer l.Close()
			one := &quic.Transport{Conn: newUDPConnLocalhost(t)}
			defer one.Close()
			// The second transport doesn't support OOB or ECN.
			two := &quic.Transport{Conn: struct{ net.PacketConn }{newUDPConnLocalhost(t)}}
			defer two.Close()
			client, err := one.Dial(ctx, l.Addr(), getTLSClientConfig(), cfg)
			require.NoError(t, err)
			defer client.CloseWithError(0, "")
			server, err := l.Accept(ctx)
			require.NoError(t, err)
			defer server.CloseWithError(0, "")
			first := client.CurrentPath()
			second, err := client.AddPath(two)
			require.NoError(t, err)
			require.NoError(t, second.Probe(ctx))
			require.Eventually(t, func() bool { return len(server.Paths()) == 2 }, time.Second, time.Millisecond)
			require.Equal(t, two.Conn.LocalAddr().String(), server.Paths()[1].RemoteAddr().String())
			require.Equal(t, two.Conn.LocalAddr().String(), second.LocalAddr().String())
			lost, survivor := two, first
			if original {
				lost, survivor = one, second
			} else {
				require.NoError(t, second.Switch())
			}
			out, err := client.OpenStreamSync(ctx)
			require.NoError(t, err)
			d, _ := ctx.Deadline()
			require.NoError(t, out.SetDeadline(d))
			_, err = out.Write([]byte("a"))
			require.NoError(t, err)
			in, err := server.AcceptStream(ctx)
			require.NoError(t, err)
			require.NoError(t, in.SetDeadline(d))
			var firstByte [1]byte
			_, err = io.ReadFull(in, firstByte[:])
			require.NoError(t, err)
			require.Equal(t, "a", string(firstByte[:]))
			require.NoError(t, lost.Close())
			require.Same(t, survivor, client.CurrentPath())
			require.Equal(t, survivor.LocalAddr().String(), client.LocalAddr().String())
			require.Len(t, client.Paths(), 1)
			_, err = out.Write([]byte("b"))
			require.NoError(t, err)
			require.NoError(t, out.Close())
			b, err := io.ReadAll(in)
			require.NoError(t, err)
			require.Equal(t, "b", string(b))
			require.Eventually(t, func() bool { return len(server.Paths()) == 1 }, time.Second, time.Millisecond)
			_, err = in.Write([]byte("ab"))
			require.NoError(t, err)
			require.NoError(t, in.Close())
			reply, err := io.ReadAll(out)
			require.NoError(t, err)
			require.Equal(t, "ab", string(reply))
			// The caller still owns the socket, and a closed transport
			// cannot be reattached to this connection.
			require.NoError(t, lost.Conn.SetDeadline(time.Time{}))
			path, err := client.AddPath(lost)
			require.NoError(t, err)
			require.ErrorIs(t, path.Probe(ctx), quic.ErrTransportClosed)
			require.Same(t, survivor, client.CurrentPath())
		})
	}
}

// Forward packets on a distinct UDP tuple. Once cut, the socket
// remains open so neither endpoint gets an ICMP error or a local hint.
func forwardingPath(t *testing.T, server *net.UDPAddr, returnOnly bool) (net.Addr, *atomic.Bool, <-chan struct{}) {
	t.Helper()
	socket := newUDPConnLocalhost(t)
	cut := new(atomic.Bool)
	dropped, done := make(chan struct{}, 1), make(chan struct{})
	go func() {
		defer close(done)
		var client *net.UDPAddr
		buf := make([]byte, 65535)
		for {
			n, from, err := socket.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if cut.Load() && (!returnOnly || from.AddrPort() == server.AddrPort()) {
				select {
				case dropped <- struct{}{}:
				default:
				}
				continue
			}
			dest := server
			if from.AddrPort() == server.AddrPort() {
				dest = client
			} else {
				client = from
			}
			if dest != nil {
				if _, err := socket.WriteToUDP(buf[:n], dest); err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(func() {
		socket.Close()
		<-done
	})
	return socket.LocalAddr(), cut, dropped
}

func TestMultipathStreamSurvivesPathLoss(t *testing.T) {
	for _, tc := range []struct {
		name       string
		credit     uint32
		returnOnly bool
	}{
		{"zero credit", 0, false},
		{"spare CIDs", 2, false},
		{"lost return traffic", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			conf := getQuicConfig(&quic.Config{
				Versions: []quic.Version{version}, EnableMultipath: true, InitialMaxPaths: tc.credit + 1, MaxIdleTimeout: 6 * time.Second,
			})
			socket := newUDPConnLocalhost(t)
			var serverConn, clientConn net.PacketConn = socket, newUDPConnLocalhost(t)
			if tc.credit == 0 {
				// Exercise the portable PacketConn path, with no ECN or GSO.
				serverConn = struct{ net.PacketConn }{serverConn}
				clientConn = struct{ net.PacketConn }{clientConn}
			}
			listener, err := quic.Listen(serverConn, getTLSConfig(), conf)
			require.NoError(t, err)
			defer listener.Close()
			primary, cut, dropped := forwardingPath(t, socket.LocalAddr().(*net.UDPAddr), tc.returnOnly)
			client, err := quic.Dial(ctx, clientConn, primary, getTLSClientConfig(), conf)
			require.NoError(t, err)
			defer client.CloseWithError(0, "")
			server, err := listener.Accept(ctx)
			require.NoError(t, err)
			defer server.CloseWithError(0, "")
			require.True(t, client.ConnectionState().Multipath)
			require.True(t, server.ConnectionState().Multipath)
			require.Equal(t, version, client.ConnectionState().Version)
			require.Equal(t, version, server.ConnectionState().Version)

			out, err := client.OpenStreamSync(ctx)
			require.NoError(t, err)
			deadline, _ := ctx.Deadline()
			require.NoError(t, out.SetDeadline(deadline))
			_, err = out.Write([]byte("before"))
			require.NoError(t, err)
			in, err := server.AcceptStream(ctx)
			require.NoError(t, err)
			require.NoError(t, in.SetDeadline(deadline))
			prefix := make([]byte, 6)
			_, err = io.ReadFull(in, prefix)
			require.NoError(t, err)
			require.Equal(t, "before", string(prefix))
			original := client.CurrentPath()
			backup, err := client.AddPathTo(nil, socket.LocalAddr())
			require.NoError(t, err)
			require.NoError(t, backup.Probe(ctx))
			require.NoError(t, backup.Switch())
			_, err = out.Write([]byte("across"))
			require.NoError(t, err)
			_, err = io.ReadFull(in, prefix)
			require.NoError(t, err)
			require.Equal(t, "across", string(prefix))
			_, err = in.Write([]byte("ok"))
			require.NoError(t, err)
			_, err = io.ReadFull(out, prefix[:2])
			require.NoError(t, err)
			require.Equal(t, "ok", string(prefix[:2]))
			require.NoError(t, original.Switch())
			cut.Store(true)
			data := make([]byte, 512<<10)
			rand.Read(data)
			wrote := make(chan error, 1)
			go func() {
				_, err := io.Copy(out, bytes.NewReader(data))
				if err == nil {
					err = out.Close()
				}
				wrote <- err
			}()
			select {
			case <-dropped:
			case <-ctx.Done():
				t.Fatal("the original path never carried another packet")
			}
			got, err := io.ReadAll(in)
			require.NoError(t, err)
			require.NoError(t, <-wrote)
			require.True(t, bytes.Equal(data, got), "received %d bytes, expected %d", len(got), len(data))
			_, err = in.Write([]byte("after EOF"))
			require.NoError(t, err)
			require.NoError(t, in.Close())
			reply, err := io.ReadAll(out)
			require.NoError(t, err)
			require.Equal(t, "after EOF", string(reply))
			require.ErrorIs(t, original.Switch(), quic.ErrPathClosed)
			require.Same(t, backup, client.CurrentPath())
			require.Equal(t, backup.ID(), server.CurrentPath().ID())
			require.ErrorIs(t, backup.Close(), quic.ErrLastPath)
		})
	}
}

// Hold the client's first PATH_RESPONSE so that PATH_ABANDON can overtake
// it. The new socket carries only validation packets until Probe returns.
type reorderedValidationConn struct {
	net.PacketConn
	probes   int
	response chan []byte
}

func (c *reorderedValidationConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) == 1200 {
		c.probes++
		if c.probes == 2 {
			c.response <- bytes.Clone(b)
			return len(b), nil
		}
	}
	return c.PacketConn.WriteTo(b, addr)
}

func TestMultipathAbandonBeforeValidationResponse(t *testing.T) {
	socket := newUDPConnLocalhost(t)
	ctx, client, server := multipathPair(t, newUDPConnLocalhost(t), socket, socket.LocalAddr())
	original := client.CurrentPath()
	conn := &reorderedValidationConn{PacketConn: newUDPConnLocalhost(t), response: make(chan []byte, 1)}
	tr := &quic.Transport{Conn: conn}
	defer tr.Close()
	next, err := client.AddPath(tr)
	require.NoError(t, err)
	require.NoError(t, next.Probe(ctx))
	require.NoError(t, original.Close())
	require.Same(t, next, client.CurrentPath())
	var response []byte
	select {
	case response = <-conn.response:
	case <-ctx.Done():
		t.Fatal("missing validation response")
	}
	// The client has validated the server. The server must wait for its
	// own challenge to be answered before sending data in return.
	require.Eventually(t, func() bool { return len(server.Paths()) == 0 }, time.Second, time.Millisecond)
	require.NoError(t, context.Cause(server.Context()))
	require.Nil(t, server.CurrentPath())
	_, err = conn.PacketConn.WriteTo(response, socket.LocalAddr())
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		p := server.CurrentPath()
		return p != nil && p.ID() == next.ID()
	}, time.Second, time.Millisecond)
	out, err := server.OpenUniStreamSync(ctx)
	require.NoError(t, err)
	_, err = out.Write([]byte("after validation"))
	require.NoError(t, err)
	require.NoError(t, out.Close())
	in, err := client.AcceptUniStream(ctx)
	require.NoError(t, err)
	end, _ := ctx.Deadline()
	require.NoError(t, in.SetReadDeadline(end))
	got, err := io.ReadAll(in)
	require.NoError(t, err)
	require.Equal(t, "after validation", string(got))
}

func TestMultipathThreePathsAndReplacement(t *testing.T) {
	socket := newUDPConnLocalhost(t)
	addr := socket.LocalAddr().(*net.UDPAddr)
	primary, cutFirst, firstDrop := forwardingPath(t, addr, false)
	stale, cutSecond, secondDrop := forwardingPath(t, addr, false)
	working, cutThird, thirdDrop := forwardingPath(t, addr, false)
	ctx, client, server := multipathPair(t, newUDPConnLocalhost(t), socket, primary)
	first := client.CurrentPath()
	add := func(tr *quic.Transport, remote net.Addr) *quic.Path {
		t.Helper()
		p, err := client.AddPathTo(tr, remote)
		require.NoError(t, err)
		require.NoError(t, p.Probe(ctx))
		require.Eventually(t, func() bool {
			for _, peer := range server.Paths() {
				if peer.ID() == p.ID() {
					return true
				}
			}
			return false
		}, time.Second, time.Millisecond)
		return p
	}
	second := add(nil, stale)
	tr := &quic.Transport{Conn: newUDPConnLocalhost(t)}
	defer tr.Close()
	third := add(tr, working)
	require.Len(t, client.Paths(), 3)
	require.Len(t, server.Paths(), 3)
	require.Same(t, first, client.CurrentPath())
	// Keep the server sending on a known good path until it, too, fails.
	require.NoError(t, server.Paths()[2].Switch())
	stream, err := client.OpenStreamSync(ctx)
	require.NoError(t, err)
	d, _ := ctx.Deadline()
	require.NoError(t, stream.SetDeadline(d))
	_, err = stream.Write([]byte("start"))
	require.NoError(t, err)
	peer, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, peer.SetDeadline(d))
	read := func(from io.Reader, want []byte) {
		t.Helper()
		got := make([]byte, len(want))
		_, err := io.ReadFull(from, got)
		require.NoError(t, err)
		require.True(t, bytes.Equal(want, got))
	}
	read(peer, []byte("start"))
	transfer := func(from io.Writer, to io.Reader) {
		t.Helper()
		data := make([]byte, 128<<10)
		rand.Read(data)
		done := make(chan error, 1)
		go func() {
			_, err := io.Copy(from, bytes.NewReader(data))
			done <- err
		}()
		read(to, data)
		require.NoError(t, <-done)
	}
	// Past validation of path 1 isn't sufficient: the fresh check on
	// that path is now lost, but path 2 can still answer.
	cutSecond.Store(true)
	cutFirst.Store(true)
	transfer(stream, peer)
	require.Len(t, firstDrop, 1)
	require.Len(t, secondDrop, 1)
	require.Same(t, third, client.CurrentPath())
	require.ErrorIs(t, first.Switch(), quic.ErrPathClosed)
	require.NoError(t, second.Close())
	replacement := add(nil, addr)
	require.Greater(t, replacement.ID(), third.ID())
	require.Eventually(t, func() bool { return len(server.Paths()) == 2 }, time.Second, time.Millisecond)
	// Fail the selected non-zero path during the reply. The original
	// stream must still work in both directions on the replacement.
	cutThird.Store(true)
	transfer(peer, stream)
	require.Len(t, thirdDrop, 1)
	require.Equal(t, replacement.ID(), server.CurrentPath().ID())
	require.Same(t, replacement, client.CurrentPath())
	require.NoError(t, stream.Close())
	end, err := io.ReadAll(peer)
	require.NoError(t, err)
	require.Empty(t, end)
	_, err = peer.Write([]byte("finished"))
	require.NoError(t, err)
	require.NoError(t, peer.Close())
	end, err = io.ReadAll(stream)
	require.NoError(t, err)
	require.Equal(t, "finished", string(end))
}
