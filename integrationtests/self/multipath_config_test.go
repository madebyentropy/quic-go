package self_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/quic-go"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetConfigForClientRejectsExcessiveInitialMaxPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetwork(t)
		ln, err := quic.Listen(n.NewConn(), getTLSConfig(), getQuicConfig(&quic.Config{
			GetConfigForClient: func(*quic.ClientInfo) (*quic.Config, error) {
				return &quic.Config{EnableMultipath: true, InitialMaxPaths: 10}, nil
			},
		}))
		require.NoError(t, err)
		defer ln.Close()

		conf := getQuicConfig(&quic.Config{EnableMultipath: true})
		client, err := quic.Dial(t.Context(), n.NewConn(), ln.Addr(), getTLSClientConfig(), conf)
		if err == nil {
			defer client.CloseWithError(0, "")
			t.Fatalf("server accepted InitialMaxPaths=10 (multipath negotiated: %t)", client.ConnectionState().Multipath)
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
