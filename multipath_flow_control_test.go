package quic

import (
	"testing"
	"time"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/utils"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMultipathReceiveWindowGrowthAfterPathZeroRetirement(t *testing.T) {
	m := testMultipath(t)
	zero, one := m.paths[0], m.paths[1]
	zero.rtt.UpdateRTT(5*time.Millisecond, 0)
	stream := m.conn.newFlowController(1)
	now := monotime.Now()
	var offset protocol.ByteCount
	// Read a full stream window (2/3 of the connection window) in 120 ms.
	// That's 24 RTTs on path 0, but only one RTT on path 1.
	readWindow := func(wantFactor protocol.ByteCount) {
		t.Helper()
		offset += protocol.DefaultInitialMaxStreamData
		require.NoError(t, stream.UpdateHighestReceived(offset, false, now))
		now = now.Add(120 * time.Millisecond)
		stream.AddBytesRead(protocol.DefaultInitialMaxStreamData)
		// Check MAX_DATA first: stream growth can also raise the connection window.
		assert.Equal(t, wantFactor*protocol.DefaultInitialMaxData, m.conn.connFlowController.GetWindowUpdate(now)-offset, "connection window")
		assert.Equal(t, wantFactor*protocol.DefaultInitialMaxStreamData, stream.GetWindowUpdate(now)-offset, "stream window")
	}
	readWindow(1)

	one.validated, one.rtt = true, utils.NewRTTStats()
	one.rtt.UpdateRTT(120*time.Millisecond, 0)
	one.route = &sendRoute{remote: zero.route.remote}
	one.src = &connIDGenerator{}
	m.preparePackets(one, m.newUnpacker(one.id))
	zero.src.connRunners = nil
	require.NoError(t, m.abandon(0, 0, now))
	require.NoError(t, m.expire(zero.drainUntil))
	require.Nil(t, m.path(0))
	require.Equal(t, 120*time.Millisecond, m.conn.ConnectionStats().SmoothedRTT)
	readWindow(2)
}
