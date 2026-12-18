package quic

import (
	"crypto/tls"
	"testing"

	"github.com/madebyentropy/quic-go/internal/handshake"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/testdata"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// testMultipath skips TLS. Exchange the handshake flights in memory
// so MAX_PATH_ID can install keys and issue our CIDs for the new path.
func installMultipathTestKeys(t *testing.T, m *multipath) *handshake.MultipathKeys {
	t.Helper()
	serverTLS := testdata.GetTLSConfig()
	serverTLS.NextProtos = []string{"multipath"}
	clientTLS := &tls.Config{ServerName: "localhost", RootCAs: testdata.GetRootCA(), NextProtos: serverTLS.NextProtos}
	cid := m.conn.connIDManager.Get()
	client := handshake.NewCryptoSetupClient(cid, &wire.TransportParameters{InitialMaxPathID: &m.localMax, ActiveConnectionIDLimit: 2},
		clientTLS, false, m.conn.rttStats, nil, utils.DefaultLogger, protocol.Version1)
	t.Cleanup(func() { client.Close() })
	server := handshake.NewCryptoSetupServer(cid, m.conn.RemoteAddr(), m.conn.LocalAddr(),
		&wire.TransportParameters{InitialMaxPathID: &m.peerMax, ActiveConnectionIDLimit: 2},
		serverTLS, false, utils.NewRTTStats(), nil, utils.DefaultLogger, protocol.Version1)
	t.Cleanup(func() { server.Close() })
	require.NoError(t, client.StartHandshake(t.Context()))
	require.NoError(t, server.StartHandshake(t.Context()))
	for ev := client.NextEvent(); ev.Kind != handshake.EventNoEvent; ev = client.NextEvent() {
		if ev.Kind == handshake.EventWriteInitialData {
			require.NoError(t, server.HandleMessage(ev.Data, protocol.EncryptionInitial))
		}
	}
	var peer *handshake.MultipathKeys
	for ev := server.NextEvent(); ev.Kind != handshake.EventNoEvent; ev = server.NextEvent() {
		switch ev.Kind {
		case handshake.EventReceivedTransportParameters:
			peer = ev.Multipath
		case handshake.EventWriteInitialData:
			require.NoError(t, client.HandleMessage(ev.Data, protocol.EncryptionInitial))
		case handshake.EventWriteHandshakeData:
			require.NoError(t, client.HandleMessage(ev.Data, protocol.EncryptionHandshake))
		}
	}
	m.keys = nil
	for ev := client.NextEvent(); ev.Kind != handshake.EventNoEvent; ev = client.NextEvent() {
		switch ev.Kind {
		case handshake.EventReceivedTransportParameters:
			m.keys = ev.Multipath
		case handshake.EventWriteHandshakeData:
			require.NoError(t, server.HandleMessage(ev.Data, protocol.EncryptionHandshake))
		}
	}
	require.NotNil(t, m.keys)
	require.NotNil(t, peer)
	client.SetHandshakeConfirmed()
	server.SetHandshakeConfirmed()
	return peer
}

func TestMultipathRetireCIDWaitsForPeerCredit(t *testing.T) {
	m := testMultipath(t)
	m.conn.connIDGenerator.connRunners = nil
	m.conn.connIDGenerator.generator = &protocol.DefaultConnectionIDGenerator{ConnLen: 8}
	installMultipathTestKeys(t, m)
	now := monotime.Now()
	handle := func(f wire.Frame) error { return m.handleControl(f, protocol.ConnectionID{}, now) }
	for _, seq := range []uint64{1, 0} {
		b := byte(10 + seq)
		require.NoError(t, handle(&wire.PathNewConnectionIDFrame{PathID: 1, NewConnectionIDFrame: wire.NewConnectionIDFrame{
			SequenceNumber: seq, ConnectionID: protocol.ParseConnectionID([]byte{b}), StatelessResetToken: protocol.StatelessResetToken{b},
		}}))
	}
	// We can accept offers for path 1, but the peer can only receive frames for path 0.
	require.Equal(t, uint64(1), m.paths[1].dest.activeSequenceNumber)
	require.Empty(t, m.paths[1].dest.queue)
	frames, _ := m.conn.framer.AppendControlFrames(nil, 1200, now, protocol.Version1)
	require.Empty(t, frames, "sent a control frame before the peer granted path 1")

	require.NoError(t, handle(&wire.MaxPathIDFrame{MaxPathID: 1}))
	frames, _ = m.conn.framer.AppendControlFrames(nil, 1200, now, protocol.Version1)
	var retired []*wire.PathRetireConnectionIDFrame
	for _, f := range frames {
		if r, ok := f.Frame.(*wire.PathRetireConnectionIDFrame); ok {
			retired = append(retired, r)
		}
	}
	require.Equal(t, []*wire.PathRetireConnectionIDFrame{{PathID: 1, SequenceNumber: 0}}, retired)
	require.NoError(t, handle(&wire.MaxPathIDFrame{MaxPathID: 1}))
	frames, _ = m.conn.framer.AppendControlFrames(nil, 1200, now, protocol.Version1)
	require.Empty(t, frames)
}

func TestMultipathAbandonWaitsForPeerCredit(t *testing.T) {
	t.Run("while draining", func(t *testing.T) { testMultipathAbandonBeforeCredit(t, false) })
	t.Run("after draining", func(t *testing.T) { testMultipathAbandonBeforeCredit(t, true) })
}

func testMultipathAbandonBeforeCredit(t *testing.T, expire bool) {
	m := testMultipath(t)
	now := monotime.Now()
	handle := func(f wire.Frame) error { return m.handleControl(f, protocol.ConnectionID{}, now) }
	p := m.paths[1]
	abandon := &wire.PathAbandonFrame{PathID: 1}
	require.NoError(t, handle(abandon))
	require.True(t, p.draining())
	require.NoError(t, handle(abandon))
	frames, _ := m.conn.framer.AppendControlFrames(nil, 1200, now, protocol.Version1)
	require.Empty(t, frames, "reciprocated PATH_ABANDON before the peer granted path 1")

	if expire {
		// Freeing the slot grants the peer another path, but still doesn't
		// give us permission to send the reciprocal PATH_ABANDON.
		now = p.drainUntil
		require.NoError(t, m.expire(now))
		require.Nil(t, m.path(1))
		frames, _ = m.conn.framer.AppendControlFrames(nil, 1200, now, protocol.Version1)
		require.Len(t, frames, 1)
		require.Equal(t, &wire.MaxPathIDFrame{MaxPathID: 3}, frames[0].Frame)
	}
	require.NoError(t, handle(&wire.MaxPathIDFrame{MaxPathID: 1}))
	frames, _ = m.conn.framer.AppendControlFrames(nil, 1200, now, protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, abandon, frames[0].Frame)
	if expire {
		require.Nil(t, m.path(1))
	} else {
		require.Same(t, p, m.paths[1])
		require.True(t, p.draining())
		require.Nil(t, p.src, "the abandoned path must not issue connection IDs")
	}

	require.NoError(t, handle(abandon))
	require.NoError(t, handle(&wire.MaxPathIDFrame{MaxPathID: 1}))
	frames, _ = m.conn.framer.AppendControlFrames(nil, 1200, now, protocol.Version1)
	require.Empty(t, frames)
}
