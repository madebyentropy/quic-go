package quic

import (
	"net"
	"time"

	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/wire"
)

// Each path ID has its own CID manager. Reserve at most one extra CID per
// manager to probe a change of address without redirecting ordinary traffic.
const migrationCID pathID = 1

type pathMigration struct {
	route     *sendRoute
	probe     pathValidation
	responses pathResponses
	nextCID   uint64 // first sequence not consumed before reserving the probe CID
	budget    protocol.ByteCount
	validated bool
	reachable bool
	fullSize  [maxPathChallenges]bool
	latest    bool // received the highest numbered non-probing packet
}

func (r *sendRoute) matches(p receivedPacket) bool {
	return addrsEqual(r.remote, p.remoteAddr) &&
		(!r.info.Addr.IsValid() || !p.info.Addr.IsValid() || r.info.Addr == p.info.Addr)
}

// Called only after authentication and duplicate detection. A NAT rebinding
// changes the tuple, not the packet number space (RFC 10069 Section 3.1).
func (p *mpPath) observeAddress(packet receivedPacket) bool {
	if p.draining() {
		return true
	}
	if p.route == nil {
		p.startValidation(packet.remoteAddr, packet.info, packet.rcvTime)
	}
	if p.route.matches(packet) {
		if !p.validated {
			p.unvalidatedBytes += 3 * packet.Size()
		}
		return true
	}
	if !p.validated {
		return false
	}
	if p.migration == nil {
		nextCID := p.dest.highestUsedSequenceNumber + 1
		// We may receive more packets before we can send the first probe.
		if _, ok := p.dest.reserveConnIDForPath(migrationCID, true); !ok {
			return false
		}
		p.migration = &pathMigration{
			nextCID: nextCID,
			route:   newSendRoute(packet.remoteAddr, packet.info),
			probe:   pathValidation{retry: packet.rcvTime, expires: packet.rcvTime.Add(3 * max(p.rtt.PTO(true), time.Second))},
		}
		p.migration.route.writer = p.writer
		p.migration.route.wake = p.route.wake
	}
	if !p.migration.route.matches(packet) {
		return false
	}
	p.migration.budget += 3 * packet.Size()
	return true
}

// Reserving a CID for rebinding can skip an offer still in flight. If the
// delayed offer retires the active CID, use it on the established tuple
// without borrowing the probe's CID (RFC 10069 Section 3.2.2).
func (a *pathMigration) reorderedCID(d *connIDManager, f *wire.NewConnectionIDFrame) {
	if f.SequenceNumber < a.nextCID || f.SequenceNumber >= d.pathProbing[migrationCID].SequenceNumber {
		return
	}
	// Don't reuse this CID if we retire it and the peer repeats the offer.
	a.nextCID = f.SequenceNumber + 1
	if max(f.RetirePriorTo, d.highestRetired) <= d.activeSequenceNumber || f.SequenceNumber < d.highestRetired {
		return
	}
	d.replaceActiveConnectionID(newConnID{
		SequenceNumber: f.SequenceNumber, ConnectionID: f.ConnectionID, StatelessResetToken: f.StatelessResetToken,
	})
	d.scheduleResetToken()
}

// A repeated offer for the rebinding CID can retire the last CID usable
// on the established tuple. Retire it over another path without borrowing
// the candidate's CID or discarding this path's packet number space.
func (m *multipath) updateCIDAvailability(p *mpPath) {
	d := p.dest
	blocked := d.activeSequenceNumber < d.highestRetired
	if !blocked && !p.disabled && p.route != nil && p.route.retired.Load() {
		route := newSendRoute(p.route.remote, p.route.info)
		route.writer, route.wake = p.writer, p.route.wake
		p.route = route
	}
	if blocked == p.cidBlocked {
		return
	}
	p.cidBlocked = blocked
	if blocked {
		m.clearFailure(p)
		d.removeActiveResetToken()
		m.conn.queueControlFrame(&wire.PathRetireConnectionIDFrame{PathID: p.id, SequenceNumber: d.activeSequenceNumber})
	}
	if !m.preferred.usable() {
		if next := m.alternative(m.preferred); next != nil {
			m.selectPath(next)
			return
		}
	}
	m.publish()
}

// Up to 25 bytes of short header, two 9-byte frames and a 16-byte tag.
const minProbeBudget = 64

func (a *pathMigration) canChallenge() bool {
	return !a.validated && (a.reachable || a.budget >= minProbeBudget) && a.probe.sent < len(a.probe.challenges)
}

func (a *pathMigration) validate(f *wire.PathResponseFrame, now monotime.Time) bool {
	i := a.probe.match(f, now)
	if a.validated || i < 0 {
		return false
	}
	// A short challenge proves reachability, but not the minimum MTU.
	a.reachable = true
	if a.fullSize[i] {
		a.validated = true
	} else {
		a.probe = pathValidation{retry: now, expires: a.probe.expires}
	}
	return true
}

func (m *multipath) probeMigration(p *mpPath, now monotime.Time) error {
	a := p.migration
	if !a.reachable && a.budget < minProbeBudget || (len(a.responses) == 0 && (!a.canChallenge() || a.probe.retry.After(now))) {
		return nil
	}
	cid, ok := p.dest.pathProbing[migrationCID]
	if !ok {
		// Retire Prior To may have consumed the candidate's CID.
		a.route.retired.Store(true)
		p.migration = nil
		return nil
	}
	size := protocol.ByteCount(protocol.MinInitialPacketSize)
	if !a.reachable {
		size = min(a.budget, size)
	}
	var probe *pathValidation
	if a.canChallenge() && !a.probe.retry.After(now) {
		probe = &a.probe
		a.fullSize[probe.sent] = size == protocol.MinInitialPacketSize
	}
	frames := probe.frames(a.responses.pop(), now, p.rtt.PTO(true))
	packet, buf, err := p.packer.(*packetPacker).packPathProbePacket(cid.ConnectionID, frames, size, m.conn.version)
	if err != nil {
		return err
	}
	if !a.reachable {
		a.budget -= buf.Len()
	}
	if cid.resetTokenPending {
		p.dest.addStatelessResetToken(cid.StatelessResetToken)
		cid.resetTokenPending = false
		p.dest.pathProbing[migrationCID] = cid
	}
	m.sendOnRoute(p, a.route, packet, buf, now)
	if len(a.responses) > 0 && (a.reachable || a.budget >= minProbeBudget) {
		m.conn.scheduleSending()
	}
	return nil
}

func (m *multipath) finishReceive(p *mpPath, pn protocol.PacketNumber, nonProbing bool, challenge *wire.PathChallengeFrame, now monotime.Time) error {
	if p.draining() {
		return nil
	}
	a := p.migration
	if m.rebinding && a == nil {
		// A frame in this packet retired the candidate's CID.
		return nil
	}
	if nonProbing && pn > p.largestNonProbing {
		p.largestNonProbing = pn
		if a != nil {
			a.latest = m.rebinding
		}
	}
	if challenge != nil {
		if m.rebinding {
			a.responses.queue(challenge)
		} else {
			p.responses.queue(challenge)
		}
	}
	if p.issueToken {
		p.issueToken = false
		if err := m.issueAddressToken(p); err != nil {
			return err
		}
	}
	if a == nil || !a.validated || !a.latest {
		return nil
	}
	c := m.conn
	p.route.retired.Store(true)
	p.dest.SwitchToPath(migrationCID)
	p.route, p.responses, p.migration = a.route, a.responses, nil
	m.updateCIDAvailability(p)
	m.clearFailure(p)
	p.probe = nil
	size := min(c.initialPathPacketSize(), c.maxMTU())
	p.sent.MigratedPath(now, size)
	p.mtu.Reset(size, c.maxMTU())
	if !c.config.DisablePathMTUDiscovery && p.writer.capabilities().DF {
		p.mtu.Start(now)
	}
	p.updateInfo()
	if p == m.preferred {
		m.selectPath(p)
	}
	return m.issueAddressToken(p)
}

// Only include validated, still open addresses. Never carry a failed probe
// or an address from a retired path into a new connection (Section 3.1.3).
func (m *multipath) issueAddressToken(p *mpPath) error {
	c := m.conn
	if c.perspective != protocol.PerspectiveServer {
		return nil
	}
	var others []net.Addr
	for _, q := range m.paths {
		if q != p && q.usable() {
			others = append(others, q.route.remote)
		}
	}
	token, err := c.tokenGenerator.NewPathToken(p.route.remote, others, p.rtt.SmoothedRTT(), c.version)
	if err != nil {
		return err
	}
	c.queueControlFrame(&wire.NewTokenFrame{Token: token})
	return nil
}
