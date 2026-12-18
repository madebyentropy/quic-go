package handshake

import (
	"crypto/cipher"
	"fmt"
	"time"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/qerr"
	"github.com/madebyentropy/quic-go/internal/utils"
)

// Each path gets a separate TLS nonce mask and packet number history. The
// traffic secrets, key phase, header protection and usage limits stay shared.
type pathCrypto struct {
	prevRcvAEAD, rcvAEAD, sendAEAD cipher.AEAD
	nextRcvAEAD, nextSendAEAD      cipher.AEAD
	lowestRcvdWithCurrentKey       protocol.PacketNumber
	firstSentWithCurrentKey        protocol.PacketNumber
}

func (p *pathCrypto) roll() {
	p.lowestRcvdWithCurrentKey = protocol.InvalidPacketNumber
	p.firstSentWithCurrentKey = protocol.InvalidPacketNumber
	p.prevRcvAEAD = p.rcvAEAD
	p.rcvAEAD = p.nextRcvAEAD
	p.sendAEAD = p.nextSendAEAD
}

// MultipathKeys is owned by the connection loop. No incoming packet can
// allocate a path: the local CID issuer provisions each path exactly once.
type MultipathKeys struct {
	a                       *updatableAEAD
	paths                   map[protocol.PathID]*pathKeys
	highest                 protocol.PathID
	readSecret, writeSecret []byte
	confirmedAt             monotime.Time
	holdoff                 time.Duration
	primingSeals            uint64
}

type pathKeys struct {
	*updatableAEAD
	keys     *pathCrypto
	rtt      *utils.RTTStats
	lastSent protocol.PacketNumber
}

func (a *updatableAEAD) enableMultipath() {
	a.mp = &MultipathKeys{a: a, paths: map[protocol.PathID]*pathKeys{
		0: {updatableAEAD: a, keys: &a.pathCrypto, rtt: a.rttStats, lastSent: protocol.InvalidPacketNumber},
	}}
}

func (m *MultipathKeys) AddPath(id protocol.PathID, rtt *utils.RTTStats) error {
	a := m.a
	if id <= m.highest || len(m.readSecret) == 0 || len(m.writeSecret) == 0 {
		return fmt.Errorf("cannot install keys for path %d", id)
	}
	m.highest = id
	m.paths[id] = &pathKeys{updatableAEAD: a, rtt: rtt, lastSent: protocol.InvalidPacketNumber, keys: &pathCrypto{
		lowestRcvdWithCurrentKey: protocol.InvalidPacketNumber,
		firstSentWithCurrentKey:  protocol.InvalidPacketNumber,
		rcvAEAD:                  createPathAEAD(a.suite, m.readSecret, a.version, id),
		sendAEAD:                 createPathAEAD(a.suite, m.writeSecret, a.version, id),
		nextRcvAEAD:              createPathAEAD(a.suite, a.nextRcvTrafficSecret, a.version, id),
		nextSendAEAD:             createPathAEAD(a.suite, a.nextSendTrafficSecret, a.version, id),
	}}
	return nil
}

func (m *MultipathKeys) DropPath(id protocol.PathID) {
	if p := m.paths[id]; p != nil {
		delete(m.paths, id)
		if id != 0 {
			*p.keys = pathCrypto{}
		}
	}
}

func (m *MultipathKeys) MaxPTO() time.Duration {
	var pto time.Duration
	for _, p := range m.paths {
		pto = max(pto, p.rtt.PTO(true))
	}
	return pto
}

func (m *MultipathKeys) roll() {
	a := m.a
	m.confirmedAt, m.holdoff = 0, 0
	m.primingSeals = 0
	clear(m.readSecret)
	clear(m.writeSecret)
	m.readSecret, m.writeSecret = a.nextRcvTrafficSecret, a.nextSendTrafficSecret
	for id, p := range m.paths {
		if id != 0 {
			p.keys.roll()
		}
	}
}

func (m *MultipathKeys) prepareNext() {
	a := m.a
	for id, p := range m.paths {
		if id != 0 {
			p.keys.nextRcvAEAD = createPathAEAD(a.suite, a.nextRcvTrafficSecret, a.version, id)
			p.keys.nextSendAEAD = createPathAEAD(a.suite, a.nextSendTrafficSecret, a.version, id)
		}
	}
}

func (m *MultipathKeys) Sealer(id protocol.PathID) (ShortHeaderSealer, error) {
	p := m.paths[id]
	if p == nil {
		return nil, ErrKeysDropped
	}
	// RFC 9001 Section 6.6. Use the lower AES-GCM bound for every suite, with
	// headroom for TLS backend priming. An unconfirmed update can stall.
	if m.a.numSentWithCurrentKey+m.primingSeals >= (1<<23)-1 {
		return nil, &qerr.TransportError{ErrorCode: qerr.AEADLimitReached}
	}
	return p, nil
}

func (m *MultipathKeys) Opener(id protocol.PathID) (ShortHeaderOpener, error) {
	p := m.paths[id]
	if p == nil {
		return nil, ErrKeysDropped
	}
	return p, nil
}

func (p *pathKeys) Open(dst, src []byte, now monotime.Time, pn protocol.PacketNumber, kp protocol.KeyPhaseBit, ad []byte) ([]byte, error) {
	return p.open(p.keys, dst, src, now, pn, kp, ad)
}

func (p *pathKeys) Seal(dst, src []byte, pn protocol.PacketNumber, ad []byte) []byte {
	if pn <= p.lastSent || pn >= 1<<62 {
		panic("invalid multipath packet number")
	}
	p.lastSent = pn
	if p.keys.firstSentWithCurrentKey == protocol.InvalidPacketNumber && pn != 0 {
		if _, ok := p.keys.sendAEAD.(*tls13AESGCMAEADFIPS140); ok {
			p.mp.primingSeals++
		}
	}
	p.prepareSeal(p.keys, pn)
	return p.keys.sendAEAD.Seal(dst, p.nonceBuf[:], src, ad)
}

// Acknowledge uses the path named by the ACK, not the one carrying it.
func (m *MultipathKeys) Acknowledge(id protocol.PathID, pn protocol.PacketNumber, now monotime.Time) error {
	p := m.paths[id]
	if p == nil || p.keys.firstSentWithCurrentKey == protocol.InvalidPacketNumber || pn < p.keys.firstSentWithCurrentKey {
		return nil
	}
	if m.a.numRcvdWithCurrentKey == 0 {
		return &qerr.TransportError{ErrorCode: qerr.KeyUpdateError, ErrorMessage: "ACK for an unconfirmed key phase"}
	}
	if m.confirmedAt.IsZero() {
		m.confirmedAt, m.holdoff = now, 3*m.MaxPTO()
	}
	return nil
}

func (m *MultipathKeys) updateAllowed(now monotime.Time) bool {
	return !m.confirmedAt.IsZero() && now.Sub(m.confirmedAt) >= max(m.holdoff, 3*m.MaxPTO())
}
