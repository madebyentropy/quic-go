package self_test

import (
	"context"
	"crypto/tls"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/quic-go"
	"github.com/madebyentropy/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

func TestMultipathSessionResumption(t *testing.T) {
	// Count the original path: 0 disables the offer, 1 sends initial_max_path_id=0.
	for _, tc := range []struct {
		name                    string
		initial, client, server uint32
	}{
		{"server disables multipath", 2, 2, 0},
		{"client disables multipath", 2, 0, 2},
		{"enable multipath with maximum zero", 0, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testMultipathSessionResumption(t, tc.initial, tc.client, tc.server)
			})
		})
	}
}

func testMultipathSessionResumption(t *testing.T, initial, clientPaths, serverPaths uint32) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	n := newTestNetworkWithSettings(t, simnet.NodeBiDiLinkSettings{Latency: 5 * time.Millisecond})
	config := func(paths uint32) *quic.Config {
		return getQuicConfig(&quic.Config{
			Versions: []quic.Version{version}, Allow0RTT: true,
			EnableMultipath: paths > 0, InitialMaxPaths: paths,
		})
	}
	// Keep the listener and its TLS ticket keys while changing the server's offer.
	first := n.NewConn()
	conf := config(initial)
	conf.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		if info.RemoteAddr.String() == first.LocalAddr().String() {
			return config(initial), nil
		}
		return config(serverPaths), nil
	}
	ln, err := quic.ListenEarly(n.NewConn(), getTLSConfig(), conf)
	require.NoError(t, err)
	defer ln.Close()

	puts := make(chan string, 2)
	tlsConf := getTLSClientConfig()
	tlsConf.ClientSessionCache = newClientSessionCache(tls.NewLRUClientSessionCache(1), nil, puts)
	c, err := quic.Dial(ctx, first, ln.Addr(), tlsConf, config(initial))
	require.NoError(t, err)
	s, err := ln.Accept(ctx)
	require.NoError(t, err)
	select {
	case <-puts:
	case <-ctx.Done():
		t.Fatal("timeout waiting for session ticket")
	}
	for _, conn := range []*quic.Conn{c, s} {
		require.False(t, conn.ConnectionState().TLS.DidResume)
		require.Equal(t, initial > 0, conn.ConnectionState().Multipath)
	}
	require.NoError(t, c.CloseWithError(0, ""))
	require.NoError(t, s.CloseWithError(0, ""))

	tr := &quic.Transport{Conn: n.NewConn()}
	defer tr.Close()
	other := &quic.Transport{Conn: n.NewConn()}
	defer other.Close()
	client, err := tr.DialEarly(ctx, ln.Addr(), tlsConf, config(clientPaths))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	require.Nil(t, client.CurrentPath(), "the ticket must not restore multipath")
	require.Empty(t, client.Paths())
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")
	finish := startMultipathStream(t, ctx, client, server)

	multipath := clientPaths > 0 && serverPaths > 0
	for _, conn := range []*quic.Conn{client, server} {
		select {
		case <-conn.HandshakeComplete():
		case <-ctx.Done():
			t.Fatal("timeout waiting for resumed handshake")
		}
		state := conn.ConnectionState()
		require.True(t, state.TLS.DidResume)
		require.True(t, state.Used0RTT)
		require.Equal(t, multipath, state.Multipath)
		p := conn.CurrentPath()
		require.NotNil(t, p)
		require.Len(t, conn.Paths(), 1)
		require.Same(t, p, conn.Paths()[0])
		if multipath {
			require.Equal(t, quic.PathID(0), p.ID())
		} else {
			require.Equal(t, quic.InvalidPathID, p.ID())
			_, err := conn.AddPathTo(nil, conn.RemoteAddr())
			require.ErrorIs(t, err, quic.ErrMultipathNotNegotiated)
		}
	}

	path, err := client.AddPath(other)
	require.NoError(t, err)
	require.NoError(t, path.Probe(ctx))
	require.NoError(t, path.Switch())
	finish()
	require.Same(t, path, client.CurrentPath())
	require.Equal(t, other.Conn.LocalAddr(), client.LocalAddr())
	if multipath {
		require.Equal(t, quic.PathID(1), path.ID())
	} else {
		require.Equal(t, quic.InvalidPathID, path.ID())
		require.Equal(t, other.Conn.LocalAddr(), server.RemoteAddr())
	}
}
