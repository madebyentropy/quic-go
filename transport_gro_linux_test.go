package quic

import (
	"context"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/stretchr/testify/require"
)

func TestTransportRestoresGROOnClose(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GRO", "false")
	socket := newUDPConnLocalhost(t)
	raw, err := socket.SyscallConn()
	require.NoError(t, err)
	value := func() (v int) {
		require.NoError(t, raw.Control(func(fd uintptr) {
			v, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO)
		}))
		if err != nil {
			t.Skip("UDP GRO unavailable")
		}
		return v
	}
	require.Zero(t, value())
	tr := &Transport{Conn: socket}
	t.Cleanup(func() { tr.Close() })
	// Start receiving non-QUIC packets, then synchronize with the reader
	// by waiting for a real packet to pass through the transport.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	buf := make([]byte, 8)
	_, _, err = tr.ReadNonQUICPacket(ctx, buf)
	require.ErrorIs(t, err, context.Canceled)
	peer := newUDPConnLocalhost(t)
	_, err = peer.WriteTo([]byte{0, 1}, socket.LocalAddr())
	require.NoError(t, err)
	ctx, cancel = context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	n, _, err := tr.ReadNonQUICPacket(ctx, buf)
	require.NoError(t, err)
	require.Equal(t, []byte{0, 1}, buf[:n])
	if value() == 0 {
		t.Skip("socket did not accept UDP GRO")
	}
	require.NoError(t, tr.Close())
	require.Zero(t, value())
}
