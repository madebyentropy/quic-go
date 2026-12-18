package quic

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// testMultipath doesn't start the connection loop. Give it one turn to
// process the public Path call once the caller is waiting for its result.
func runPathOperation(t *testing.T, m *multipath, op func() error) error {
	t.Helper()
	result := make(chan error, 1)
	go func() { result <- op() }()
	synctest.Wait()
	require.NoError(t, m.handleRequests(monotime.Now()))
	return <-result
}

func TestMultipathDisableLastPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := testMultipath(t)
		h := m.conn.CurrentPath()
		require.NoError(t, runPathOperation(t, m, h.Disable))
		require.NoError(t, runPathOperation(t, m, h.Disable))
		require.Nil(t, m.conn.CurrentPath())
		require.Empty(t, m.conn.Paths())
		require.False(t, m.paths[0].canProbe(m.conn))
		require.ErrorIs(t, runPathOperation(t, m, h.Switch), ErrPathNotValidated)
		require.ErrorIs(t, runPathOperation(t, m, func() error { return h.Probe(t.Context()) }), ErrPathNotValidated)
		require.ErrorIs(t, runPathOperation(t, m, func() error { return h.AdvertiseStatus(PathAvailable) }), ErrPathNotValidated)
	})
}

func TestMultipathDisableDuringRebinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, offer := testSelectedRebindingPath(t)
		p, other := m.paths[1], m.paths[0]
		p.writer, p.handle = m.conn.conn, &Path{mp: m}
		p.updateInfo()
		m.publish()
		h := m.conn.CurrentPath()

		// Hold the writer until both routes for path 1 have queued packets.
		q := m.conn.sendQueue
		q.SendOnPath(getPacketWithContents([]byte("data")), p.route, 0, protocol.ECNNon)
		q.SendOnPath(getPacketWithContents([]byte("probe")), p.migration.route, 0, protocol.ECNNon)
		q.SendOnPath(getPacketWithContents([]byte("other")), other.route, 0, protocol.ECNNon)
		require.NoError(t, runPathOperation(t, m, h.Disable))
		var writes []string
		m.conn.conn.(*MockSendConn).EXPECT().WriteOnRoute(gomock.Any(), gomock.Any(), uint16(0), protocol.ECNNon).DoAndReturn(
			func(b []byte, _ *sendRoute, _ uint16, _ protocol.ECN) error {
				writes = append(writes, string(b))
				return nil
			},
		).AnyTimes()
		go q.Run()
		q.Close()
		require.Equal(t, []string{"other"}, writes)

		require.Same(t, other.handle, m.conn.CurrentPath())
		require.Equal(t, []*Path{other.handle}, m.conn.Paths())
		frames, _ := m.conn.framer.AppendControlFrames(nil, 1200, monotime.Now(), protocol.Version1)
		for _, f := range frames {
			require.IsNotType(t, &wire.PathAbandonFrame{}, f.Frame)
		}

		// The peer retires both CIDs and offers a replacement via path 0.
		offer(4, 4)
		require.Nil(t, m.alternative(other))
		require.False(t, p.canProbe(m.conn))
		require.Error(t, runPathOperation(t, m, h.Switch))
		require.Same(t, other.handle, m.conn.CurrentPath())
		require.Equal(t, []*Path{other.handle}, m.conn.Paths())
	})
}

func TestMultipathDisableDropsLatePacket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := testMultipath(t)
		p := m.paths[0]
		now := monotime.Now()
		receiveValidationPacket(t, m, p.route.remote, 1, &wire.PingFrame{}, now)

		// Use the same (now cached) destination CID and a fresh packet number.
		packet := getShortHeaderPacket(t, p.route.remote, p.src.activeSrcConnIDs[0], 2, make([]byte, 1200))
		packet.rcvTime = now.Add(time.Second)
		u := NewMockUnpacker(gomock.NewController(t))
		u.EXPECT().UnpackShortHeader(packet.rcvTime, gomock.Any()).Return(
			protocol.PacketNumber(2), protocol.PacketNumberLen2, protocol.KeyPhaseOne, []byte{byte(wire.FrameTypePing)}, nil,
		).MaxTimes(1)
		p.unpacker = u

		h := m.conn.CurrentPath()
		require.NoError(t, runPathOperation(t, m, h.Disable))
		before := h.Stats()
		processed, err := m.conn.handleOnePacket(packet, 0, activePathID)
		require.NoError(t, err)
		require.False(t, processed)
		require.Equal(t, before.BytesReceived, h.Stats().BytesReceived)
		require.Equal(t, now, m.conn.lastPacketReceivedTime)
		require.Equal(t, protocol.PacketNumber(1), m.conn.largestRcvdAppData)
	})
}
