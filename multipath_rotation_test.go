package quic

import (
	"testing"
	"time"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

type rotationCIDGenerator []byte

func (g rotationCIDGenerator) ConnectionIDLen() int { return len(g) }

func (g rotationCIDGenerator) GenerateConnectionID() (ConnectionID, error) {
	g[0]++
	return ConnectionIDFromBytes(g), nil
}

func TestMultipathRapidCIDRotation(t *testing.T) {
	m := testMultipath(t)
	installMultipathTestKeys(t, m)
	p := m.path(0)
	p.rtt.UpdateRTT(5*time.Millisecond, 0)
	p.rtt.SetMaxAckDelay(25 * time.Millisecond)
	require.NoError(t, m.keys.AddPath(1, utils.NewRTTStats()))
	pto := p.rtt.PTO(false)
	require.Greater(t, m.keys.MaxPTO(), pto)
	current := p.src.activeSrcConnIDs[0]
	var tracker connIDTracker
	p.src.connRunners = connRunners{&tracker: &pathReceiver{}}
	p.src.generator = rotationCIDGenerator(current.Bytes())
	require.NoError(t, p.src.SetMaxActiveConnIDs(2))

	now := monotime.Now()
	nextCID := func(seq uint64) ConnectionID {
		t.Helper()
		frames, _ := m.conn.framer.AppendControlFrames(nil, 1200, now, protocol.Version1)
		require.Len(t, frames, 1)
		f := frames[0].Frame.(*wire.PathNewConnectionIDFrame)
		require.Equal(t, p.id, f.PathID)
		require.Equal(t, seq, f.SequenceNumber)
		require.Same(t, p, m.incoming(f.ConnectionID))
		return f.ConnectionID
	}

	// Rotate within one PTO. The peer always switches to the advertised
	// spare before retiring the previous CID, even on retransmission.
	const rotations = 40
	spare := nextCID(1)
	var retired []ConnectionID
	firstExpiry := now.Add(3 * pto)
	for seq := range uint64(rotations) {
		if seq != 0 {
			now = now.Add(pto / rotations)
		}
		f := &wire.PathRetireConnectionIDFrame{PathID: 0, SequenceNumber: seq}
		require.NoError(t, m.handleControl(f, spare, now), "retiring sequence %d", seq)
		require.NoError(t, m.handleControl(f, spare, now))
		require.Same(t, p, m.incoming(current), "a reordered packet still needs to reach path 0")
		retired = append(retired, current)
		current, spare = spare, nextCID(seq+2)
	}

	require.NoError(t, m.expire(firstExpiry.Add(-time.Nanosecond)))
	require.Empty(t, tracker.removed)
	for _, cid := range retired {
		require.Same(t, p, m.incoming(cid))
	}
	require.NoError(t, m.expire(firstExpiry))
	require.Equal(t, retired[:1], tracker.removed)
	require.Nil(t, m.incoming(retired[0]))
	require.Same(t, p, m.incoming(retired[1]))
	require.NoError(t, m.expire(now.Add(3*pto)))
	require.ElementsMatch(t, retired, tracker.removed)
	for _, cid := range retired {
		require.Nil(t, m.incoming(cid))
	}
	require.Same(t, p, m.incoming(current))
	require.Same(t, p, m.incoming(spare))
}
