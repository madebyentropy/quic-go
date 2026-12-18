package self_test

import (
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
