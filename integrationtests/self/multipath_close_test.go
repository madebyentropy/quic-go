package self_test

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/quic-go"
	"github.com/madebyentropy/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

func TestMultipathConnectionCloseRetransmission(t *testing.T) {
	for id, name := range []string{"initial", "additional"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testMultipathConnectionCloseRetransmission(t, id)
			})
		})
	}
}

func testMultipathConnectionCloseRetransmission(t *testing.T, id int) {
	var hold atomic.Bool
	packets := make(chan simnet.Packet, 4)
	router := &droppingRouter{Drop: func(p simnet.Packet) bool {
		if !hold.Load() {
			return false
		}
		packets <- p
		return true
	}}
	local, remote, closeFn := newSimnetLinkWithRouter(t, 10*time.Millisecond, router)
	defer closeFn(t)
	conf := getQuicConfig(&quic.Config{EnableMultipath: true, EnableDatagrams: true, DisablePathMTUDiscovery: true})
	l, err := quic.Listen(remote, getTLSConfig(), conf)
	require.NoError(t, err)
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	tr := &quic.Transport{Conn: local} // keep listening after the remote close
	defer tr.Close()
	client, err := tr.Dial(ctx, l.Addr(), getTLSClientConfig(), conf)
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := l.Accept(ctx)
	require.NoError(t, err)
	require.True(t, server.ConnectionState().Multipath)

	// Both paths share a UDP tuple. Only the connection IDs distinguish them.
	path, err := client.AddPath(nil)
	require.NoError(t, err)
	require.NoError(t, path.Probe(ctx))
	time.Sleep(100 * time.Millisecond) // finish validation and delayed ACKs
	require.Len(t, server.Paths(), 2)
	require.NoError(t, server.Paths()[id].Switch())
	hold.Store(true)
	require.NoError(t, server.CloseWithError(1337, "closing"))
	synctest.Wait()
	require.Len(t, packets, 1)
	lost := <-packets

	send := func(path *quic.Path) {
		t.Helper()
		require.NoError(t, path.Switch())
		require.NoError(t, client.SendDatagram([]byte("still here")))
		synctest.Wait()
		require.Len(t, packets, 1)
		remote.RecvPacket(<-packets)
		synctest.Wait()
	}
	send(client.Paths()[1-id])
	require.Empty(t, packets, "must not replay the close on another path")
	send(client.Paths()[id])
	require.Len(t, packets, 1, "expected a CONNECTION_CLOSE retransmission on path %d", id)
	retry := <-packets
	require.Equal(t, lost.To, retry.To)
	require.Equal(t, lost.Data, retry.Data)

	local.RecvPacket(retry)
	synctest.Wait()
	require.ErrorIs(t, context.Cause(client.Context()), &quic.ApplicationError{Remote: true, ErrorCode: 1337})
	local.RecvPacket(lost)
	synctest.Wait()
	require.Empty(t, packets, "a remotely closed connection must remain silent")
}
