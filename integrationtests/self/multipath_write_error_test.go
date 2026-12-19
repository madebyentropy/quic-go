package self_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/quic-go"

	"github.com/stretchr/testify/require"
)

type multipathWriteErrorConn struct {
	net.PacketConn
	writeErr     atomic.Pointer[error]
	failedWrites atomic.Int32
}

func (c *multipathWriteErrorConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if err := c.writeErr.Load(); err != nil {
		c.failedWrites.Add(1)
		return 0, *err
	}
	return c.PacketConn.WriteTo(b, addr)
}

func TestMultipathSolePathWriteError(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"sentinel", errors.New("local write failure")},
		{"net.ErrClosed", net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				n := newTestNetwork(t)
				cfg := getQuicConfig(&quic.Config{Versions: []quic.Version{version}, EnableMultipath: true, InitialMaxPaths: 1})
				l, err := quic.Listen(n.NewConn(), getTLSConfig(), cfg)
				require.NoError(t, err)
				defer l.Close()
				socket := &multipathWriteErrorConn{PacketConn: n.NewConn()}
				client, err := quic.Dial(ctx, socket, l.Addr(), getTLSClientConfig(), cfg)
				require.NoError(t, err)
				defer client.CloseWithError(0, "")
				server, err := l.Accept(ctx)
				require.NoError(t, err)
				defer server.CloseWithError(0, "")
				synctest.Wait()
				require.True(t, client.ConnectionState().Multipath)
				require.Len(t, client.Paths(), 1)
				require.Equal(t, quic.PathID(0), client.CurrentPath().ID())

				stream, err := client.OpenUniStream()
				require.NoError(t, err)
				// Fail only writes, leaving the transport's read loop running.
				socket.writeErr.Store(&tc.err)
				_, err = stream.Write([]byte("data"))
				require.NoError(t, err)
				select {
				case <-client.Context().Done():
				case <-ctx.Done():
					t.Fatal("connection still open after write failure")
				}
				// Transport errors also match net.ErrClosed via errors.Is.
				if cause := context.Cause(client.Context()); cause != tc.err {
					t.Errorf("connection cause = %v, want original write error %v", cause, tc.err)
				}
				require.Equal(t, int32(1), socket.failedWrites.Load(), "must not send CONNECTION_CLOSE on the failed writer")
			})
		})
	}
}

func TestMultipathWriteErrorFailover(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetwork(t)
		ctx, _, client, server := dialMultipathTransport(t, n, 2)
		original := client.CurrentPath()
		socket := &multipathWriteErrorConn{PacketConn: n.NewConn()}
		tr := &quic.Transport{Conn: socket}
		defer tr.Close()
		path, err := client.AddPath(tr)
		require.NoError(t, err)
		require.NoError(t, path.Probe(ctx))
		require.NoError(t, path.Switch())
		finish := startMultipathStream(t, ctx, client, server)
		synctest.Wait()
		require.Same(t, path, client.CurrentPath())

		// The stream's remaining bytes and FIN must arrive over path 0.
		writeErr := errors.New("local write failure")
		socket.writeErr.Store(&writeErr)
		finish()
		synctest.Wait()
		require.Same(t, original, client.CurrentPath())
		require.Len(t, client.Paths(), 1)
		require.Equal(t, int32(1), socket.failedWrites.Load())
	})
}
