package quic

import (
	"testing"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestMultipathReservedPathResetTokens(t *testing.T) {
	m := testMultipath(t)
	initial := m.paths[0].dest
	var added, removed []protocol.StatelessResetToken
	initial.addStatelessResetToken = func(token protocol.StatelessResetToken) {
		added = append(added, token)
	}
	initial.removeStatelessResetToken = func(token protocol.StatelessResetToken) {
		removed = append(removed, token)
	}
	active := protocol.StatelessResetToken{1}
	initial.SetStatelessResetToken(active)
	initial.SentPacket()

	// Neither offering nor replacing a CID on path 1 uses it to send a
	// packet (RFC 9000 Section 10.3.1, RFC 10069 Section 3.4.2).
	for seq, b := range []byte{11, 12} {
		token := protocol.StatelessResetToken{b}
		f := &wire.PathNewConnectionIDFrame{PathID: 1, NewConnectionIDFrame: wire.NewConnectionIDFrame{
			SequenceNumber: uint64(seq), RetirePriorTo: uint64(seq),
			ConnectionID: protocol.ParseConnectionID([]byte{b}), StatelessResetToken: token,
		}}
		require.NoError(t, m.handleControl(f, protocol.ConnectionID{}, monotime.Now()))
		if m.statelessReset(token) {
			t.Errorf("matched reset token for unused path 1 CID %d", seq)
		}
	}
	require.True(t, m.statelessReset(active))
	require.Equal(t, []protocol.StatelessResetToken{active}, added)
	require.Empty(t, removed)

	// A validation probe is the first packet to use the replacement CID.
	p := m.paths[1]
	p.src, p.rtt = &connIDGenerator{}, m.preferred.rtt
	m.preparePackets(p)
	cid := p.dest.Get()
	token := protocol.StatelessResetToken{12}
	require.False(t, m.statelessReset(token))
	for range 2 {
		packet := shortHeaderPacket{
			PacketNumber: p.sent.PopPacketNumber(protocol.PacketNumberSpaceAppData),
			DestConnID:   cid, IsPathProbePacket: true, Length: 1200,
		}
		m.register(p, packet, protocol.ECNNon, packet.Length, monotime.Now())
		require.True(t, m.statelessReset(token))
	}
	require.Equal(t, []protocol.StatelessResetToken{active, token}, added)
	require.NoError(t, m.abandon(p.id, 0, monotime.Now()))
	require.False(t, m.statelessReset(token))
	require.True(t, m.statelessReset(active))
	require.Equal(t, []protocol.StatelessResetToken{token}, removed)
}
