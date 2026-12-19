package self_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/quic-go"
	"github.com/madebyentropy/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

func dialMultipathTransport(t *testing.T, n *testNetwork, initialPaths uint32) (context.Context, *quic.Transport, *quic.Conn, *quic.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	cfg := getQuicConfig(&quic.Config{Versions: []quic.Version{version}, EnableMultipath: true, InitialMaxPaths: initialPaths})
	l, err := quic.Listen(n.NewConn(), getTLSConfig(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	tr := &quic.Transport{Conn: n.NewConn()}
	t.Cleanup(func() { tr.Close() })
	client, err := tr.Dial(ctx, l.Addr(), getTLSClientConfig(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { client.CloseWithError(0, "") })
	server, err := l.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { server.CloseWithError(0, "") })
	require.True(t, client.ConnectionState().Multipath)
	require.True(t, server.ConnectionState().Multipath)
	return ctx, tr, client, server
}

// Start a stream on the selected path. The caller finishes it in both
// directions after closing a transport.
func startMultipathStream(t *testing.T, ctx context.Context, client, server *quic.Conn) func() {
	t.Helper()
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

	return func() {
		t.Helper()
		_, err := out.Write([]byte("after"))
		require.NoError(t, err)
		require.NoError(t, out.Close())
		got, err := io.ReadAll(in)
		require.NoError(t, err)
		require.Equal(t, "after", string(got))
		_, err = in.Write([]byte("reply"))
		require.NoError(t, err)
		require.NoError(t, in.Close())
		got, err = io.ReadAll(out)
		require.NoError(t, err)
		require.Equal(t, "reply", string(got))
	}
}

func TestMultipathCloseSoleTransport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, tr, client, _ := dialMultipathTransport(t, newTestNetwork(t), 1)
		require.NoError(t, tr.Close())
		cause := context.Cause(client.Context())
		require.True(t, errors.Is(cause, quic.ErrTransportClosed), "expected ErrTransportClosed, got %v", cause)
		_, err := client.OpenStream()
		require.ErrorIs(t, err, quic.ErrTransportClosed)
	})
}

func TestMultipathCloseTransportWhileWaitingForCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetworkWithSettings(t, simnet.NodeBiDiLinkSettings{Latency: 5 * time.Millisecond})
		ctx, _, client, server := dialMultipathTransport(t, n, 1)
		original := client.CurrentPath()
		finish := startMultipathStream(t, ctx, client, server)
		tr := &quic.Transport{Conn: n.NewConn()}
		defer tr.Close()
		path, err := client.AddPath(tr)
		require.NoError(t, err)
		result := make(chan error, 1)
		go func() { result <- path.Probe(ctx) }()
		// Only path 0 has credit. Keep time frozen so the peer's MAX_PATH_ID
		// can't arrive before Close wakes the unbound probe.
		synctest.Wait()
		require.Empty(t, result)
		require.Equal(t, quic.InvalidPathID, path.ID())
		require.NoError(t, tr.Close())
		synctest.Wait()
		select {
		case err := <-result:
			require.ErrorIs(t, err, quic.ErrTransportClosed)
		default:
			t.Fatal("Probe still waiting for path credit after Transport.Close")
		}
		require.Equal(t, quic.InvalidPathID, path.ID())
		require.Same(t, original, client.CurrentPath())
		finish()
	})
}

func TestMultipathCloseTransportWithTwoValidatedPaths(t *testing.T) {
	for _, name := range []string{"original", "additional"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newTestNetwork(t)
				ctx, original, client, server := dialMultipathTransport(t, n, 3)
				additional := &quic.Transport{Conn: n.NewConn()}
				defer additional.Close()
				add := func(tr *quic.Transport) *quic.Path {
					t.Helper()
					p, err := client.AddPath(tr)
					require.NoError(t, err)
					require.NoError(t, p.Probe(ctx))
					return p
				}
				var lost *quic.Transport
				var first, second, survivor *quic.Path
				if name == "original" {
					lost = original
					first, second, survivor = client.CurrentPath(), add(original), add(additional)
				} else {
					lost = additional
					first, second, survivor = add(additional), add(additional), client.CurrentPath()
				}
				synctest.Wait()
				require.Len(t, client.Paths(), 3)
				require.Len(t, server.Paths(), 3)
				require.NoError(t, first.Switch())
				finishFirst := startMultipathStream(t, ctx, client, server)
				require.NoError(t, second.Switch())
				finishSecond := startMultipathStream(t, ctx, client, server)

				require.NoError(t, lost.Close())
				require.Same(t, survivor, client.CurrentPath())
				require.Len(t, client.Paths(), 1)
				require.ErrorIs(t, first.Switch(), quic.ErrPathClosed)
				require.ErrorIs(t, second.Switch(), quic.ErrPathClosed)
				finishFirst()
				finishSecond()
				require.Len(t, server.Paths(), 1)
				require.Equal(t, survivor.ID(), server.CurrentPath().ID())
			})
		})
	}
}
