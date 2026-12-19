package self_test

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/quic-go"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMultipathMaxPaths(t *testing.T) {
	t.Run("grow beyond the default", func(t *testing.T) { testMultipathMaxPaths(t, 32, 32) })
	t.Run("smaller local limit", func(t *testing.T) { testMultipathMaxPaths(t, 3, 32) })
	t.Run("smaller peer limit", func(t *testing.T) { testMultipathMaxPaths(t, 32, 3) })
}

func testMultipathMaxPaths(t *testing.T, clientMax, serverMax uint32) {
	synctest.Test(t, func(t *testing.T) {
		limit := int(min(clientMax, serverMax))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		n := newTestNetwork(t)
		conf := getQuicConfig(&quic.Config{
			Versions:        []quic.Version{version},
			EnableMultipath: true,
			InitialMaxPaths: 3,
			MaxPaths:        clientMax,
		})
		serverConf := conf.Clone()
		serverConf.MaxPaths = serverMax
		ln, err := quic.Listen(n.NewConn(), getTLSConfig(), &quic.Config{
			GetConfigForClient: func(*quic.ClientInfo) (*quic.Config, error) { return serverConf, nil },
		})
		require.NoError(t, err)
		defer ln.Close()
		client, err := quic.Dial(ctx, n.NewConn(), ln.Addr(), getTLSClientConfig(), conf)
		require.NoError(t, err)
		defer client.CloseWithError(0, "")
		server, err := ln.Accept(ctx)
		require.NoError(t, err)
		defer server.CloseWithError(0, "")
		for _, conn := range []*quic.Conn{client, server} {
			require.Equal(t, version, conn.ConnectionState().Version)
			require.True(t, conn.ConnectionState().Multipath)
			require.Len(t, conn.Paths(), 1)
		}

		for i := 1; i < limit; i++ {
			path, err := client.AddPath(nil)
			require.NoError(t, err)
			require.NoError(t, path.Probe(ctx), "path %d", i)
			require.Equal(t, quic.PathID(i), path.ID())
		}
		synctest.Wait()
		require.Len(t, client.Paths(), limit)
		require.Len(t, server.Paths(), limit)
		next, err := client.AddPath(nil)
		require.NoError(t, err)
		if clientMax <= serverMax {
			require.ErrorIs(t, next.Probe(ctx), quic.ErrPathLimitReached)
		} else {
			// The peer only advertises its current allowance, so Probe
			// must wait for credit rather than assume a permanent limit.
			probeCtx, cancelProbe := context.WithTimeout(ctx, 100*time.Millisecond)
			defer cancelProbe()
			require.ErrorIs(t, next.Probe(probeCtx), context.DeadlineExceeded)
		}
		require.Equal(t, quic.InvalidPathID, next.ID())

		// The slot becomes available after draining, but its ID isn't reused.
		require.NoError(t, client.Paths()[1].Close())
		require.NoError(t, next.Probe(ctx))
		require.Equal(t, quic.PathID(limit), next.ID())
		require.NoError(t, next.Switch())
		out, err := client.OpenUniStreamSync(ctx)
		require.NoError(t, err)
		_, err = out.Write([]byte("replacement"))
		require.NoError(t, err)
		require.NoError(t, out.Close())
		in, err := server.AcceptUniStream(ctx)
		require.NoError(t, err)
		deadline, _ := ctx.Deadline()
		require.NoError(t, in.SetReadDeadline(deadline))
		data, err := io.ReadAll(in)
		require.NoError(t, err)
		require.Equal(t, "replacement", string(data))
		require.Len(t, client.Paths(), limit)
		require.Len(t, server.Paths(), limit)
	})
}

func TestGetConfigForClientRejectsExcessiveInitialMaxPaths(t *testing.T) {
	t.Run("default limit", func(t *testing.T) {
		testRejectedPathConfig(t, &quic.Config{EnableMultipath: true, InitialMaxPaths: 10})
	})
	t.Run("configured limit", func(t *testing.T) {
		testRejectedPathConfig(t, &quic.Config{EnableMultipath: true, InitialMaxPaths: 3, MaxPaths: 2})
	})
	t.Run("multipath disabled", func(t *testing.T) {
		testRejectedPathConfig(t, &quic.Config{MaxPaths: 32})
	})
}

func testRejectedPathConfig(t *testing.T, config *quic.Config) {
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetwork(t)
		ln, err := quic.Listen(n.NewConn(), getTLSConfig(), getQuicConfig(&quic.Config{
			GetConfigForClient: func(*quic.ClientInfo) (*quic.Config, error) {
				return config, nil
			},
		}))
		require.NoError(t, err)
		defer ln.Close()

		conf := getQuicConfig(&quic.Config{EnableMultipath: true})
		client, err := quic.Dial(t.Context(), n.NewConn(), ln.Addr(), getTLSClientConfig(), conf)
		if err == nil {
			defer client.CloseWithError(0, "")
			t.Fatalf("server accepted invalid path limits (multipath negotiated: %t)", client.ConnectionState().Multipath)
		}
		var terr *quic.TransportError
		require.ErrorAs(t, err, &terr)
		require.Equal(t, quic.ConnectionRefused, terr.ErrorCode)
	})
}

func TestInitialPacketSizeAfterPathSwitch(t *testing.T) {
	t.Run("migration", func(t *testing.T) { testInitialPacketSizeAfterPathSwitch(t, false) })
	t.Run("multipath", func(t *testing.T) { testInitialPacketSizeAfterPathSwitch(t, true) })
}

func testInitialPacketSizeAfterPathSwitch(t *testing.T, multipath bool) {
	synctest.Test(t, func(t *testing.T) {
		const size = 1350
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		n := newTestNetwork(t)
		conf := getQuicConfig(&quic.Config{
			EnableMultipath:         multipath,
			EnableDatagrams:         true,
			InitialPacketSize:       size,
			DisablePathMTUDiscovery: true,
		})
		ln, err := quic.Listen(n.NewConn(), getTLSConfig(), conf)
		require.NoError(t, err)
		defer ln.Close()
		tr := &quic.Transport{Conn: n.NewConn()}
		defer tr.Close()
		var next *quic.Transport
		if !multipath {
			next = &quic.Transport{Conn: n.NewConn()}
			defer next.Close()
		}
		client, err := tr.Dial(ctx, ln.Addr(), getTLSClientConfig(), conf)
		require.NoError(t, err)
		defer client.CloseWithError(0, "")
		server, err := ln.Accept(ctx)
		require.NoError(t, err)
		defer server.CloseWithError(0, "")
		require.Equal(t, multipath, client.ConnectionState().Multipath)

		path, err := client.AddPath(next)
		require.NoError(t, err)
		require.NoError(t, path.Probe(ctx))
		require.NoError(t, path.Switch())

		// Ordinary migration applies the switch on the next send.
		require.NoError(t, client.SendDatagram([]byte{1}))
		_, err = server.ReceiveDatagram(ctx)
		require.NoError(t, err)
		require.Same(t, path, client.CurrentPath())
		assert.Equal(t, size, int(path.Stats().MTU))
		require.NoError(t, client.SendDatagram(make([]byte, 1300)))
		data, err := server.ReceiveDatagram(ctx)
		require.NoError(t, err)
		require.Len(t, data, 1300)
	})
}
