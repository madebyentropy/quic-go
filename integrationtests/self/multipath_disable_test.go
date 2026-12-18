package self_test

import (
	"context"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/quic-go"
	"github.com/madebyentropy/quic-go/internal/handshake"
	"github.com/madebyentropy/quic-go/qlog"
	"github.com/madebyentropy/quic-go/testutils/events"
	"github.com/madebyentropy/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

const disableIdleTimeout = 10 * time.Second

func dialMultipathDisable(t *testing.T, local, remote *simnet.SimConn, initialPaths uint32) (context.Context, *quic.Conn, *quic.Conn, *events.Recorder) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*disableIdleTimeout)
	t.Cleanup(cancel)
	rec := &events.Recorder{}
	cfg := getQuicConfig(&quic.Config{
		Versions:                []quic.Version{version},
		EnableMultipath:         true,
		InitialMaxPaths:         initialPaths,
		MaxIdleTimeout:          disableIdleTimeout,
		KeepAlivePeriod:         time.Second,
		DisablePathMTUDiscovery: true,
		Tracer:                  newTracer(rec),
	})
	l, err := quic.Listen(remote, getTLSConfig(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	client, err := quic.Dial(ctx, local, l.Addr(), getTLSClientConfig(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { client.CloseWithError(0, "") })
	server, err := l.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { server.CloseWithError(0, "") })
	for _, c := range []*quic.Conn{client, server} {
		require.True(t, c.ConnectionState().Multipath)
		require.Equal(t, version, c.ConnectionState().Version)
	}
	return ctx, client, server, rec
}

func requireMultipathPaused(t *testing.T, client, server *quic.Conn) {
	t.Helper()
	for _, c := range []*quic.Conn{client, server} {
		require.NoError(t, context.Cause(c.Context()))
		require.Nil(t, c.CurrentPath())
		require.Empty(t, c.Paths())
	}
}

func TestMultipathDisableAndReplace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetworkWithSettings(t, simnet.NodeBiDiLinkSettings{Latency: 5 * time.Millisecond})
		remote := n.NewConn()
		sockets := [3]*simnet.SimConn{n.NewConn(), n.NewConn(), n.NewConn()}
		// IDs 0-2 carry the connection. IDs 3 and 4 must already have CIDs
		// in both directions when the last working path is disabled.
		ctx, client, server, rec := dialMultipathDisable(t, sockets[0], remote, 5)
		for _, socket := range sockets[1:] {
			tr := &quic.Transport{Conn: socket}
			defer tr.Close()
			p, err := client.AddPath(tr)
			require.NoError(t, err)
			require.NoError(t, p.Probe(ctx))
		}

		deadline, _ := ctx.Deadline()
		out, err := client.OpenStreamSync(ctx)
		require.NoError(t, err)
		require.NoError(t, out.SetDeadline(deadline))
		_, err = out.Write([]byte("before"))
		require.NoError(t, err)
		in, err := server.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, in.SetDeadline(deadline))
		var prefix [6]byte
		_, err = io.ReadFull(in, prefix[:])
		require.NoError(t, err)
		require.Equal(t, "before", string(prefix[:]))

		// Let validation and delayed ACKs finish before disabling paths.
		time.Sleep(100 * time.Millisecond)
		cp, sp := client.Paths(), server.Paths()
		require.Len(t, cp, 3)
		require.Len(t, sp, 3)
		// Disable is local. Until the server disables its path, it can still
		// send packets (e.g. replacement CIDs) to the client's UDP socket.
		// The client must neither process those packets nor send any more.
		var clientSent [3]int
		var clientReceived, serverSent [3]uint64
		disableClient := func(i int) {
			t.Helper()
			clientSent[i] = sockets[i].Stats().PacketsSent
			clientReceived[i] = cp[i].Stats().PacketsReceived
			require.NoError(t, cp[i].Disable())
		}
		disableServer := func(i int) {
			t.Helper()
			serverSent[i] = sp[i].Stats().PacketsSent
			require.NoError(t, sp[i].Disable())
		}
		for i := range 2 {
			disableClient(i)
			// Give a PATH_ABANDON on a surviving path time to reach the peer.
			time.Sleep(50 * time.Millisecond)
			require.Len(t, server.Paths(), 3-i)
			disableServer(i)
			// Let the server retransmit outstanding frames on the next path
			// before sampling its socket or disabling that path too.
			synctest.Wait()
		}
		require.Same(t, cp[2], client.CurrentPath())
		require.Same(t, sp[2], server.CurrentPath())

		// Freeze time with STREAM data on the wire, before the server sees it.
		before := sockets[2].Stats()
		serverBefore := remote.Stats()
		_, err = out.Write([]byte("in flight/"))
		require.NoError(t, err)
		synctest.Wait()
		require.Greater(t, sockets[2].Stats().PacketsSent, before.PacketsSent)
		require.Positive(t, cp[2].Stats().BytesInFlight)
		require.Equal(t, serverBefore, remote.Stats())
		disableClient(2)
		disableServer(2)
		requireMultipathPaused(t, client, server)
		_, err = out.Write([]byte("queued/"))
		require.NoError(t, err)

		checkSilent := func() {
			t.Helper()
			for i, socket := range sockets {
				require.Equal(t, clientSent[i], socket.Stats().PacketsSent, "client sent on disabled path %d", i)
				require.Equal(t, clientReceived[i], cp[i].Stats().PacketsReceived, "client processed a packet on disabled path %d", i)
				require.Equal(t, serverSent[i], sp[i].Stats().PacketsSent, "server sent on disabled path %d", i)
			}
		}
		// The late packet reaches the socket, but must not deliver data or
		// trigger an ACK. Wait through several keepalive periods and PTOs.
		require.NoError(t, in.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err = in.Read(prefix[:])
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.NoError(t, in.SetReadDeadline(deadline))
		require.Greater(t, remote.Stats().PacketsRcvd, serverBefore.PacketsRcvd)
		require.Equal(t, serverBefore.PacketsSent, remote.Stats().PacketsSent)
		checkSilent()
		requireMultipathPaused(t, client, server)

		tr := &quic.Transport{Conn: n.NewConn()}
		defer tr.Close()
		blackhole := n.NewConn()
		failed, err := client.AddPathTo(tr, blackhole.LocalAddr())
		require.NoError(t, err)
		require.ErrorIs(t, failed.Probe(ctx), quic.ErrPathValidationFailed)
		require.Positive(t, blackhole.Stats().PacketsRcvd)
		require.Equal(t, quic.PathID(3), failed.ID())
		require.ErrorIs(t, failed.Probe(ctx), quic.ErrPathClosed)
		requireMultipathPaused(t, client, server)
		checkSilent()

		fresh, err := client.AddPathTo(tr, remote.LocalAddr())
		require.NoError(t, err)
		require.NoError(t, fresh.Probe(ctx))
		require.Equal(t, quic.PathID(4), fresh.ID())
		require.Same(t, fresh, client.CurrentPath())
		_, err = out.Write([]byte("after"))
		require.NoError(t, err)
		require.NoError(t, out.Close())
		got, err := io.ReadAll(in)
		require.NoError(t, err)
		require.Equal(t, "in flight/queued/after", string(got))
		_, err = in.Write([]byte("reply"))
		require.NoError(t, err)
		require.NoError(t, in.Close())
		got, err = io.ReadAll(out)
		require.NoError(t, err)
		require.Equal(t, "reply", string(got))

		for _, paths := range [][]*quic.Path{cp, sp} {
			for _, p := range paths {
				require.Error(t, p.Switch())
				require.Error(t, p.Probe(ctx))
			}
		}
		time.Sleep(2 * time.Second)
		checkSilent()
		for _, c := range []*quic.Conn{client, server} {
			require.Len(t, c.Paths(), 1)
			require.Same(t, c.Paths()[0], c.CurrentPath())
			require.Equal(t, fresh.ID(), c.CurrentPath().ID())
		}
		require.Equal(t, tr.Conn.LocalAddr(), server.CurrentPath().RemoteAddr())
		// Check both endpoints, including frames deferred until recovery.
		// Only the failed validation could legitimately abandon a path.
		for _, ev := range rec.Events(qlog.PacketSent{}) {
			for _, f := range ev.(qlog.PacketSent).Frames {
				if abandon, ok := f.Frame.(*qlog.PathAbandonFrame); ok {
					require.Equal(t, failed.ID(), quic.PathID(abandon.PathID))
				}
			}
		}
	})
}

func TestMultipathDisableWithoutCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetwork(t)
		local, remote, replacement := n.NewConn(), n.NewConn(), n.NewConn()
		ctx, client, server, _ := dialMultipathDisable(t, local, remote, 1)
		time.Sleep(100 * time.Millisecond)
		before, peerBefore := local.Stats(), remote.Stats()
		require.NoError(t, client.CurrentPath().Disable())
		require.NoError(t, server.CurrentPath().Disable())
		requireMultipathPaused(t, client, server)

		// There's no route over which to ask for another path ID or CIDs.
		tr := &quic.Transport{Conn: replacement}
		defer tr.Close()
		p, err := client.AddPathTo(tr, remote.LocalAddr())
		require.NoError(t, err)
		probeCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		require.Error(t, p.Probe(probeCtx))
		require.Equal(t, quic.InvalidPathID, p.ID())
		time.Sleep(disableIdleTimeout / 2)
		requireMultipathPaused(t, client, server)
		time.Sleep(disableIdleTimeout)
		requireIdleTimeoutError(t, context.Cause(client.Context()))
		requireIdleTimeoutError(t, context.Cause(server.Context()))
		require.Equal(t, before, local.Stats())
		require.Equal(t, peerBefore, remote.Stats())
		require.Zero(t, replacement.Stats())
	})
}

func TestMultipathRepeatedDisableAcrossKeyUpdates(t *testing.T) {
	t.Cleanup(handshake.SetKeyUpdateInterval(1))
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetworkWithSettings(t, simnet.NodeBiDiLinkSettings{Latency: time.Millisecond})
		ctx, client, server, rec := dialMultipathDisable(t, n.NewConn(), n.NewConn(), 2)
		finish := startMultipathStream(t, ctx, client, server)
		tr := &quic.Transport{Conn: n.NewConn()}
		defer tr.Close()
		// Cycle through more IDs than the local path limit. Each round
		// needs the credit issued when the previous path finished draining.
		for id := quic.PathID(1); id <= 12; id++ {
			time.Sleep(time.Second)
			old, peer := client.CurrentPath(), server.CurrentPath()
			require.NotNil(t, old)
			require.NotNil(t, peer)
			require.Equal(t, id-1, peer.ID())
			require.NoError(t, old.Disable())
			require.NoError(t, peer.Disable())
			requireMultipathPaused(t, client, server)
			require.ErrorIs(t, old.Close(), quic.ErrLastPath)
			next, err := client.AddPath(tr)
			require.NoError(t, err)
			require.NoError(t, next.Probe(ctx))
			require.Equal(t, id, next.ID())
			require.NoError(t, old.Close())
		}
		finish()
		require.Greater(t, len(rec.Events(qlog.KeyUpdated{})), 4)
	})
}
