package quic

import (
	"testing"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/assert"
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
	m.preparePackets(p, m.newUnpacker(p.id))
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

func TestMultipathRebindingResetToken(t *testing.T) {
	m, peer, _ := testValidationPeer(t, true)
	d := m.preferred.dest
	token := protocol.StatelessResetToken{42}
	d.queue[0].StatelessResetToken = token
	var added, removed []protocol.StatelessResetToken
	d.addStatelessResetToken = func(t protocol.StatelessResetToken) { added = append(added, t) }
	d.removeStatelessResetToken = func(t protocol.StatelessResetToken) { removed = append(removed, t) }

	// The receiver can process a batch from the new port before the first probe.
	now := monotime.Now()
	for i := range 2 {
		receiveValidationPacket(t, m, peer, protocol.PacketNumber(i), &wire.PathChallengeFrame{Data: [8]byte{byte(i)}}, now)
		assert.False(t, m.statelessReset(token))
		assert.Empty(t, added)
	}
	for range 2 {
		require.NoError(t, m.sendProbesAndAcks(now))
		require.True(t, m.statelessReset(token))
		require.Equal(t, []protocol.StatelessResetToken{token}, added)
	}
	d.RetireConnIDForPath(migrationCID)
	require.False(t, m.statelessReset(token))
	require.Equal(t, []protocol.StatelessResetToken{token}, removed)

	// Retire Prior To can also cancel a reservation before the sender runs.
	m, offer := testSelectedRebindingPath(t)
	m.preferred.dest.removeStatelessResetToken = func(token protocol.StatelessResetToken) {
		require.NotEqual(t, protocol.StatelessResetToken{3}, token)
	}
	offer(4, 4)
	require.Nil(t, m.paths[1].migration)
}
