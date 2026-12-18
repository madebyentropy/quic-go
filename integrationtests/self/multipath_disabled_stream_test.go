package self_test

import (
	"context"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/quic-go"
	"github.com/madebyentropy/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

func TestMultipathDisabledStreamBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetworkWithSettings(t, simnet.NodeBiDiLinkSettings{Latency: 5 * time.Millisecond})
		local, remote, replacement := n.NewConn(), n.NewConn(), n.NewConn()
		ctx, client, server, _ := dialMultipathDisable(t, local, remote, 2)
		time.Sleep(100 * time.Millisecond) // exchange spare CIDs and drain handshake ACKs
		out, err := client.OpenUniStreamSync(ctx)
		require.NoError(t, err)

		// Freeze the first flight before it reaches the peer. The write is
		// larger than the congestion window but fits in the stream window.
		data := PRData[:128<<10]
		before, peerBefore := local.Stats(), remote.Stats()
		writeDeadline := time.Now().Add(2 * time.Second)
		require.NoError(t, out.SetWriteDeadline(writeDeadline))
		type writeResult struct {
			n   int
			err error
		}
		done := make(chan writeResult, 1)
		go func() {
			n, err := out.Write(data)
			done <- writeResult{n, err}
		}()
		synctest.Wait()
		require.Empty(t, done)
		frozen := local.Stats()
		require.Greater(t, frozen.BytesSent, before.BytesSent)
		require.Equal(t, peerBefore, remote.Stats())
		require.NoError(t, client.CurrentPath().Disable())
		require.NoError(t, server.CurrentPath().Disable())
		requireMultipathPaused(t, client, server)

		first := <-done
		require.ErrorIs(t, first.err, os.ErrDeadlineExceeded)
		require.Equal(t, writeDeadline, time.Now())
		require.Positive(t, first.n)
		require.Less(t, first.n, len(data))
		require.LessOrEqual(t, first.n, frozen.BytesSent-before.BytesSent)

		// A retry entirely within the outage must make no further progress.
		suffix := data[first.n:]
		retryDeadline := time.Now().Add(time.Second)
		require.NoError(t, out.SetWriteDeadline(retryDeadline))
		written, err := out.Write(suffix)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, retryDeadline, time.Now())
		require.Zero(t, written)
		requireMultipathPaused(t, client, server)
		require.Equal(t, frozen, local.Stats())
		require.Equal(t, peerBefore.PacketsSent, remote.Stats().PacketsSent)

		tr := &quic.Transport{Conn: replacement}
		defer tr.Close()
		fresh, err := client.AddPathTo(tr, remote.LocalAddr())
		require.NoError(t, err)
		require.NoError(t, fresh.Probe(ctx))
		require.Same(t, fresh, client.CurrentPath())

		// The accepted prefix must arrive without another Write. Retry only
		// the unaccepted bytes and check the complete stream through FIN.
		in, err := server.AcceptUniStream(ctx)
		require.NoError(t, err)
		deadline, _ := ctx.Deadline()
		require.NoError(t, in.SetReadDeadline(deadline))
		prefix := make([]byte, first.n)
		_, err = io.ReadFull(in, prefix)
		require.NoError(t, err)
		require.Equal(t, data[:first.n], prefix)
		require.NoError(t, out.SetWriteDeadline(deadline))
		written, err = out.Write(suffix)
		require.NoError(t, err)
		require.Equal(t, len(suffix), written)
		require.NoError(t, out.Close())
		got, err := io.ReadAll(in)
		require.NoError(t, err)
		require.Equal(t, suffix, got)

		beforeClose := replacement.Stats()
		require.NoError(t, server.CloseWithError(42, "recovered"))
		select {
		case <-client.Context().Done():
		case <-ctx.Done():
			t.Fatal("client did not receive the peer's close")
		}
		require.Equal(t, &quic.ApplicationError{Remote: true, ErrorCode: 42, ErrorMessage: "recovered"}, context.Cause(client.Context()))
		require.Greater(t, replacement.Stats().PacketsRcvd, beforeClose.PacketsRcvd)
		require.Equal(t, frozen, local.Stats())
	})
}

func TestMultipathDisabledCloseWithoutCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetwork(t)
		local, remote, replacement := n.NewConn(), n.NewConn(), n.NewConn()
		ctx, client, server, _ := dialMultipathDisable(t, local, remote, 1)
		stream, err := client.OpenStreamSync(ctx)
		require.NoError(t, err)
		time.Sleep(100 * time.Millisecond)
		before, peerBefore := local.Stats(), remote.Stats()
		require.NoError(t, client.CurrentPath().Disable())
		require.NoError(t, server.CurrentPath().Disable())
		requireMultipathPaused(t, client, server)

		tr := &quic.Transport{Conn: replacement}
		defer tr.Close()
		path, err := client.AddPathTo(tr, remote.LocalAddr())
		require.NoError(t, err)
		results := make(chan error, 3)
		go func() { results <- path.Probe(ctx) }()
		go func() {
			_, err := stream.Read(make([]byte, 1))
			results <- err
		}()
		go func() {
			_, err := stream.Write(PRData)
			results <- err
		}()
		synctest.Wait()
		require.Empty(t, results)
		require.Equal(t, quic.InvalidPathID, path.ID())

		require.NoError(t, client.CloseWithError(43, "offline"))
		synctest.Wait()
		require.Len(t, results, 3)
		want := &quic.ApplicationError{ErrorCode: 43, ErrorMessage: "offline"}
		require.Equal(t, want, context.Cause(client.Context()))
		for range 3 {
			require.Equal(t, want, <-results)
		}
		require.NoError(t, context.Cause(server.Context()))
		require.Equal(t, before, local.Stats())
		require.Equal(t, peerBefore, remote.Stats())
		require.Zero(t, replacement.Stats())
	})
}
