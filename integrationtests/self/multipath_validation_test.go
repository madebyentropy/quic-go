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

func TestMultipathValidationRetry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		recovers bool
	}{
		{"recovers", true},
		{"blackhole", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				router := &droppingRouter{}
				local, remote, closeLink := newSimnetLinkWithRouter(t, 5*time.Millisecond, router)
				defer closeLink(t)
				var probing atomic.Bool
				var first time.Time
				var dropped []time.Duration
				router.Drop = func(p simnet.Packet) bool {
					// On this idle connection only path probes are padded to 1200 bytes.
					if !probing.Load() || p.From != local.LocalAddr() || len(p.Data) != 1200 {
						return false
					}
					if first.IsZero() {
						first = time.Now()
					}
					if tc.recovers && time.Since(first) >= 500*time.Millisecond {
						return false
					}
					dropped = append(dropped, time.Since(first))
					return true
				}

				conf := getQuicConfig(&quic.Config{EnableMultipath: true, InitialMaxPaths: 3, Versions: []quic.Version{version}})
				ln, err := quic.Listen(remote, getTLSConfig(), conf)
				require.NoError(t, err)
				defer ln.Close()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				client, err := quic.Dial(ctx, local, ln.Addr(), getTLSClientConfig(), conf)
				require.NoError(t, err)
				defer client.CloseWithError(0, "")
				server, err := ln.Accept(ctx)
				require.NoError(t, err)
				defer server.CloseWithError(0, "")
				require.True(t, client.ConnectionState().Multipath)

				path, err := client.AddPath(nil)
				require.NoError(t, err)
				probing.Store(true)
				err = path.Probe(ctx)
				synctest.Wait()
				require.NotEmpty(t, dropped)
				t.Logf("dropped PATH_CHALLENGEs at %v; validation took %s", dropped, time.Since(first))
				if tc.recovers {
					require.NoError(t, err)
					require.NoError(t, path.Switch())
				} else {
					require.ErrorIs(t, err, quic.ErrPathValidationFailed)
					require.Less(t, len(dropped), 10)
				}
			})
		})
	}
}
