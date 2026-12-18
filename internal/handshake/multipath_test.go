package handshake

import (
	"crypto/fips140"
	"crypto/tls"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/qerr"
	"github.com/madebyentropy/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

func TestMultipathNonce(t *testing.T) {
	// RFC 10069 figure 3. Expected ciphertext independently sealed with
	// AES-128-GCM, a zero key and the literal nonce 6b2611489cba2b63a9e8097e.
	iv := splitHexString(t, "6b26114b9cba2b63a9e8dd4f")
	a := newPathAEAD(getCipherSuite(tls.TLS_AES_128_GCM_SHA256), make([]byte, 16), iv, 3)
	got := a.Seal(nil, splitHexString(t, "000000000000d431"), []byte("payload"), []byte("header"))
	require.Equal(t, splitHexString(t, "e937c30bd756f1155ca82605425930ad3412bcb66c524c"), got)
}

func testPathKeys(t *testing.T, v protocol.Version, suite cipherSuite) (*MultipathKeys, *MultipathKeys) {
	t.Helper()
	clientSecret, serverSecret := make([]byte, suite.Hash.Size()), make([]byte, suite.Hash.Size())
	serverSecret[0] = 1
	newKeys := func(read, write []byte) *MultipathKeys {
		a := newUpdatableAEAD(utils.NewRTTStats(), nil, utils.DefaultLogger, v)
		a.enableMultipath()
		a.SetReadKey(suite, read)
		a.SetWriteKey(suite, write)
		a.SetHandshakeConfirmed()
		a.rttStats.UpdateRTT(time.Millisecond, 0)
		slow := utils.NewRTTStats()
		slow.UpdateRTT(time.Second, 0)
		require.NoError(t, a.mp.AddPath(3, slow))
		return a.mp
	}
	return newKeys(serverSecret, clientSecret), newKeys(clientSecret, serverSecret)
}

func sealPath(t *testing.T, m *MultipathKeys, id protocol.PathID, pn protocol.PacketNumber) []byte {
	t.Helper()
	s, err := m.Sealer(id)
	require.NoError(t, err)
	return s.Seal(nil, []byte(msg), pn, []byte(ad))
}

func openPath(t *testing.T, m *MultipathKeys, id protocol.PathID, pn protocol.PacketNumber, kp protocol.KeyPhaseBit, now monotime.Time, b []byte) {
	t.Helper()
	o, err := m.Opener(id)
	require.NoError(t, err)
	out, err := o.Open(b[:0], b, now, pn, kp, []byte(ad))
	require.NoError(t, err)
	require.Equal(t, msg, string(out))
}

func TestMultipathProtection(t *testing.T) {
	for _, v := range []protocol.Version{protocol.Version1, protocol.Version2} {
		for _, suite := range cipherSuites {
			t.Run(fmt.Sprintf("%s/%s", v, tls.CipherSuiteName(suite.ID)), func(t *testing.T) {
				c, s := testPathKeys(t, v, suite)
				now := monotime.Now()
				zero, three := sealPath(t, c, 0, 42), sealPath(t, c, 3, 42)
				require.NotEqual(t, zero, three)
				stock := newUpdatableAEAD(utils.NewRTTStats(), nil, utils.DefaultLogger, v)
				stock.SetWriteKey(suite, make([]byte, suite.Hash.Size()))
				require.Equal(t, stock.Seal(nil, []byte(msg), 42, []byte(ad)), zero)
				_, err := s.paths[0].Open(nil, three, now, 42, protocol.KeyPhaseZero, []byte(ad))
				require.ErrorIs(t, err, ErrDecryptionFailed)
				openPath(t, s, 0, 42, protocol.KeyPhaseZero, now, zero)
				openPath(t, s, 3, 42, protocol.KeyPhaseZero, now, three)
				require.Panics(t, func() { sealPath(t, c, 3, 42) })
				require.Equal(t, uint64(2), c.a.numSentWithCurrentKey)
				if fips140.Enabled() {
					require.Equal(t, uint64(2), c.primingSeals)
				}
				for _, m := range []*MultipathKeys{c, s} {
					require.NoError(t, m.AddPath(math.MaxUint32, utils.NewRTTStats()))
				}
				openPath(t, s, math.MaxUint32, 1<<62-1, protocol.KeyPhaseZero, now, sealPath(t, c, math.MaxUint32, 1<<62-1))
				c.DropPath(3)
				require.Error(t, c.AddPath(3, utils.NewRTTStats()))
				_, err = c.Sealer(3)
				require.ErrorIs(t, err, ErrKeysDropped)
			})
		}
	}
}

func TestMultipathKeyUpdate(t *testing.T) {
	c, s := testPathKeys(t, protocol.Version2, randomCipherSuite())
	now := monotime.Now()
	old := sealPath(t, c, 3, 12)
	tooLate := sealPath(t, c, 3, 13)
	setKeyUpdateIntervals(t, 3, 20)
	sealPath(t, c, 0, 3000)
	require.Equal(t, protocol.KeyPhaseOne, c.paths[3].KeyPhase())
	openPath(t, s, 0, 3001, protocol.KeyPhaseOne, now, sealPath(t, c, 0, 3001))
	require.Equal(t, protocol.KeyPhaseOne, s.paths[3].KeyPhase())
	require.ErrorIs(t, c.Acknowledge(0, 3001, now), &qerr.TransportError{ErrorCode: qerr.KeyUpdateError})
	openPath(t, c, 3, 1, protocol.KeyPhaseOne, now, sealPath(t, s, 3, 1))
	require.NoError(t, c.Acknowledge(3, 13, now))
	require.True(t, c.confirmedAt.IsZero())
	require.NoError(t, c.Acknowledge(0, 3001, now))
	wait := 3 * c.paths[3].rtt.PTO(true)
	require.False(t, c.updateAllowed(now.Add(wait-time.Nanosecond)))
	require.True(t, c.updateAllowed(now.Add(wait)))
	openPath(t, s, 3, 12, protocol.KeyPhaseZero, now.Add(wait/2), old)
	openPath(t, s, 3, 14, protocol.KeyPhaseOne, now.Add(wait/2), sealPath(t, c, 3, 14))
	_, err := s.paths[3].Open(nil, tooLate, now.Add(wait+time.Nanosecond), 13, protocol.KeyPhaseZero, []byte(ad))
	require.ErrorIs(t, err, ErrKeysDropped)
	require.Nil(t, s.paths[0].keys.prevRcvAEAD)
	c.DropPath(3)
	require.False(t, c.updateAllowed(now.Add(wait/2)))
	for _, m := range []*MultipathKeys{c, s} {
		require.NoError(t, m.AddPath(4, utils.NewRTTStats()))
	}
	openPath(t, s, 4, 0, protocol.KeyPhaseOne, now.Add(wait*2), sealPath(t, c, 4, 0))
}

func TestMultipathIdlePathSkipsPhase(t *testing.T) {
	c, s := testPathKeys(t, protocol.Version1, randomCipherSuite())
	now := monotime.Now()
	old := sealPath(t, c, 3, 0)
	c.a.rollKeys()
	openPath(t, s, 0, 1, protocol.KeyPhaseOne, now, sealPath(t, c, 0, 1))
	openPath(t, c, 0, 1, protocol.KeyPhaseOne, now, sealPath(t, s, 0, 1))
	openPath(t, s, 3, 0, protocol.KeyPhaseZero, now, old)
	c.a.rollKeys()
	openPath(t, s, 3, 1, protocol.KeyPhaseZero, now, sealPath(t, c, 3, 1))
	require.Equal(t, protocol.KeyPhase(2), s.a.keyPhase)
	require.Equal(t, uint64(1), s.a.invalidPacketCount)
}

func TestMultipathUsageLimits(t *testing.T) {
	c, s := testPathKeys(t, protocol.Version1, randomCipherSuite())
	s.a.invalidPacketCount = s.a.suite.IntegrityLimit() - 4*protocol.InvalidPacketLimitLongHeader - 2
	for _, id := range []protocol.PathID{3, 0} {
		_, err := s.paths[id].Open(nil, nil, monotime.Now(), 0, protocol.KeyPhaseZero, nil)
		if id == 3 {
			require.ErrorIs(t, err, ErrDecryptionFailed)
		} else {
			require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.AEADLimitReached})
		}
	}
	c.a.numSentWithCurrentKey = (1 << 23) - 2
	sealPath(t, c, 3, 1)
	_, err := c.Sealer(0)
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.AEADLimitReached})
}
