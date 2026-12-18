package self_test

import (
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/madebyentropy/quic-go"

	"github.com/stretchr/testify/require"
)

func TestMultipathCloseTransportAfterDisable(t *testing.T) {
	for _, numPaths := range []int{1, 2} {
		t.Run(fmt.Sprintf("disabled=%d", numPaths), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newTestNetwork(t)
				// Exchange CIDs for one spare ID before losing the only socket.
				ctx, old, client, server := dialMultipathTransport(t, n, uint32(numPaths+1))
				for i := 1; i < numPaths; i++ {
					p, err := client.AddPath(old)
					require.NoError(t, err)
					require.NoError(t, p.Probe(ctx))
				}
				finish := startMultipathStream(t, ctx, client, server)
				synctest.Wait()
				cp, sp := client.Paths(), server.Paths()
				require.Len(t, cp, numPaths)
				require.Len(t, sp, numPaths)
				for i := range cp {
					require.NoError(t, cp[i].Disable())
					require.NoError(t, sp[i].Disable())
				}
				requireMultipathPaused(t, client, server)

				// The old network is gone before a replacement is available.
				require.NoError(t, old.Close())
				require.NoError(t, old.Conn.Close())
				requireMultipathPaused(t, client, server)

				tr := &quic.Transport{Conn: n.NewConn()}
				defer tr.Close()
				fresh, err := client.AddPath(tr)
				require.NoError(t, err)
				require.NoError(t, fresh.Probe(ctx))
				require.Equal(t, quic.PathID(numPaths), fresh.ID())
				require.Same(t, fresh, client.CurrentPath())
				finish()
				peer := server.CurrentPath()
				require.NotNil(t, peer)
				require.Equal(t, fresh.ID(), peer.ID())
				require.Equal(t, tr.Conn.LocalAddr(), peer.RemoteAddr())
			})
		})
	}
}
