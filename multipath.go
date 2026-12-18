package quic

import (
	"errors"
	"math"
	"net"
	"slices"

	"github.com/madebyentropy/quic-go/internal/ackhandler"
	"github.com/madebyentropy/quic-go/internal/handshake"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/qerr"
	"github.com/madebyentropy/quic-go/internal/utils"
	"github.com/madebyentropy/quic-go/internal/wire"
)

// The connection loop owns all path state. Limit the number of slots,
// including unused and draining ones, independently of the peer's offer.
const maxAdditionalPaths = 8

type multipath struct {
	conn              *Conn
	original          *Transport
	rebinding         bool
	keys              *handshake.MultipathKeys
	localMax, peerMax protocol.PathID
	issued            protocol.PathID
	paths             []*mpPath // increasing IDs, including unused and draining paths
	preferred         *mpPath
	receiving         *mpPath
	requests          chan *pathRequest
	waiting           []*pathRequest
	lastPath          *mpPath
	lastSequence      uint64
	retired           ConnectionStats
	blocked           *wire.PathsBlockedFrame
	nextAck           int // round-robin index into paths
}

type mpPath struct {
	transport         *Transport
	writer            sendConn
	migration         *pathMigration
	issueToken        bool
	largestNonProbing protocol.PacketNumber
	largestAcked      protocol.PacketNumber
	handle            *Path
	opened            *pathRequest
	lastPTOSend       monotime.Time
	failure           *pathFailure
	probe             *pathValidation
	responses         pathResponses
	unvalidatedBytes  protocol.ByteCount
	id                protocol.PathID
	src               *connIDGenerator
	dest              *connIDManager
	rtt               *utils.RTTStats
	stats             *utils.ConnectionStats
	sent              ackhandler.SentPacketHandler
	received          *ackhandler.ReceivedPacketHandler
	unpacker          unpacker
	packer            packer
	mtu               *mtuFinder
	route             *sendRoute
	validated         bool
	disabled          bool // application has stopped all use of this path
	drainUntil        monotime.Time
	peerAbandoned     bool
	status            *wire.PathStatusFrame
	advertised        *wire.PathStatusFrame
	requestedCID      bool
	cidBlocked        bool     // established tuple needs a replacement CID
	pendingRetire     []uint64 // CID retirements waiting for peer path credit
}

// Only publish immutable references to concurrent callers of RemoteAddr
// and ConnectionStats. All path transitions belong to the connection loop.
type selectedPath struct {
	writer  sendConn
	local   net.Addr
	current *Path
	paths   []*Path
	remote  net.Addr
	rtt     *utils.RTTStats
	stats   *utils.ConnectionStats
	totals  ConnectionStats
	active  []*utils.ConnectionStats
}

func (p *mpPath) draining() bool { return !p.drainUntil.IsZero() }

func (p *mpPath) usable() bool { return p.validated && !p.disabled && !p.cidBlocked && !p.draining() }

// The scheduler scans all paths much more often than it looks up a
// particular ID. Keep at most nine entries, even after many replacements.
func (m *multipath) path(id protocol.PathID) *mpPath {
	for _, p := range m.paths {
		if p.id == id {
			return p
		}
	}
	return nil
}

func newMultipath(c *Conn, keys *handshake.MultipathKeys, local, peer protocol.PathID) *multipath {
	// RFC 10069 Section 3.2 recommends path-aware frames even on path 0.
	c.connIDGenerator.queueControlFrame = func(f wire.Frame) {
		c.queueControlFrame(&wire.PathNewConnectionIDFrame{NewConnectionIDFrame: *f.(*wire.NewConnectionIDFrame)})
	}
	initial := &mpPath{
		writer: c.conn, largestNonProbing: c.largestRcvdAppData,
		largestAcked: protocol.InvalidPacketNumber,
		src:          c.connIDGenerator, dest: c.connIDManager,
		sent: c.sentPacketHandler, received: &c.receivedPacketHandler, rtt: c.rttStats,
		unpacker: c.unpacker, packer: c.packer, mtu: c.mtuDiscoverer,
		route: c.conn.currentRoute(), validated: true, stats: &c.connStats,
	}
	for runner := range initial.src.connRunners {
		if h, ok := runner.(*packetHandlerMap); ok {
			initial.transport = (*Transport)(h)
		}
	}
	m := &multipath{
		original: initial.transport,
		requests: make(chan *pathRequest, 1),
		conn:     c, keys: keys, localMax: local, peerMax: peer,
		paths: []*mpPath{initial}, preferred: initial,
	}
	initial.route.writer, initial.route.wake = c.conn, c.scheduleSending
	initial.dest.queueControlFrame = func(f wire.Frame) { m.queueRetirement(initial, f) }
	c.retransmissionQueue.mp = m
	c.framer.mp = m
	initial.handle = &Path{mp: m}
	initial.updateInfo()
	m.publish()
	for id := protocol.PathID(1); id <= local; id++ {
		m.paths = append(m.paths, &mpPath{id: id})
	}
	return m
}

// Allocate keys in local issuance order. Peer frames can arrive out of
// order, including a CID or status update before the peer raises its limit.
func (m *multipath) provision() error {
	c := m.conn
	for id := m.issued; id < min(m.localMax, m.peerMax); {
		id++
		m.issued = id
		p := m.path(id)
		if p == nil || p.draining() {
			// Only an early PATH_ABANDON can remove a slot before
			// issuance. Reciprocate even if draining has ended.
			c.queueControlFrame(&wire.PathAbandonFrame{PathID: id})
			continue
		}
		for _, seq := range p.pendingRetire {
			c.queueControlFrame(&wire.PathRetireConnectionIDFrame{PathID: id, SequenceNumber: seq})
		}
		p.pendingRetire = nil
		p.rtt = utils.NewRTTStats()
		p.transport, p.writer = m.original, c.conn
		p.largestNonProbing = protocol.InvalidPacketNumber
		p.largestAcked = protocol.InvalidPacketNumber
		p.rtt.SetMaxAckDelay(c.peerParams.Load().MaxAckDelay)
		if err := m.keys.AddPath(id, p.rtt); err != nil {
			return err
		}
		p.src = &connIDGenerator{
			path: id, generator: c.connIDGenerator.generator,
			connRunners:       c.connIDGenerator.connRunners,
			statelessResetter: c.connIDGenerator.statelessResetter,
			queueControlFrame: c.queueControlFrame,
			activeSrcConnIDs:  make(map[uint64]protocol.ConnectionID),
		}
		// Only clients initiate paths. Wait until Probe chooses a socket
		// before registering the client's additional connection IDs.
		if c.perspective == protocol.PerspectiveClient {
			p.src.connRunners = make(connRunners)
		}
		// Sequence zero is not implicit on additional paths. Offer one
		// spare so the first rotation doesn't wait for a round trip.
		if err := p.src.issueConnID(0); err != nil {
			return err
		}
		if err := p.src.issueNewConnID(); err != nil {
			return err
		}
	}
	return nil
}

func (m *multipath) incoming(cid protocol.ConnectionID) *mpPath {
	if p := m.lastPath; p != nil && p.src.activeSrcConnIDs[m.lastSequence] == cid {
		return p
	}
	for _, p := range m.paths {
		if p.src == nil {
			continue
		}
		for seq, active := range p.src.activeSrcConnIDs {
			if active == cid {
				m.lastPath, m.lastSequence = p, seq
				return p
			}
		}
		for _, retired := range p.src.connIDsToRetire {
			if retired.connID == cid {
				return p
			}
		}
	}
	return nil
}

func (m *multipath) addCID(id protocol.PathID, f *wire.NewConnectionIDFrame) error {
	p := m.path(id)
	if p == nil || p.draining() {
		return nil
	}
	for _, other := range m.paths {
		d := other.dest
		if d == nil {
			continue
		}
		if other == p && d.activeSequenceNumber == f.SequenceNumber {
			if d.activeConnectionID != f.ConnectionID || (d.activeStatelessResetToken != nil && *d.activeStatelessResetToken != f.StatelessResetToken) {
				return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "conflicting active connection ID"}
			}
		} else if d.activeConnectionID == f.ConnectionID {
			return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "reused connection ID"}
		}
		check := func(entry newConnID) error {
			if other == p && entry.SequenceNumber == f.SequenceNumber {
				if entry.ConnectionID != f.ConnectionID || entry.StatelessResetToken != f.StatelessResetToken {
					return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "conflicting path connection ID or reset token"}
				}
			} else if entry.ConnectionID == f.ConnectionID {
				return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "reused path connection ID"}
			}
			return nil
		}
		for _, entry := range d.queue {
			if err := check(entry); err != nil {
				return err
			}
		}
		for _, entry := range d.pathProbing {
			if err := check(entry); err != nil {
				return err
			}
		}
	}
	if p.dest != nil {
		if p.route != nil && f.RetirePriorTo > p.dest.activeSequenceNumber {
			// Packets already queued for this tuple still carry the old CID.
			p.route.retired.Store(true)
		}
		if p.migration != nil {
			p.migration.reorderedCID(p.dest, f)
		}
		if err := p.dest.Add(f); err != nil {
			return err
		}
		if len(p.pendingRetire) > 2*protocol.MaxActiveConnectionIDs {
			return &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError, ErrorMessage: "too many pending path CID retirements"}
		}
		if p.migration != nil {
			if _, ok := p.dest.pathProbing[migrationCID]; !ok {
				// Retire Prior To can arrive on any path, including in
				// the packet that answers the candidate's challenge.
				p.migration.route.retired.Store(true)
				p.migration = nil
			}
		}
		if len(p.dest.queue)+len(p.dest.pathProbing) >= protocol.MaxActiveConnectionIDs {
			return &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError}
		}
		m.updateCIDAvailability(p)
		return nil
	}
	base := m.conn.connIDManager
	d := newConnIDManager(f.ConnectionID, base.addStatelessResetToken, base.removeStatelessResetToken,
		func(f wire.Frame) { m.queueRetirement(p, f) })
	d.additionalPath = true
	d.SetStatelessResetToken(f.StatelessResetToken)
	d.activeSequenceNumber, d.highestUsedSequenceNumber = f.SequenceNumber, f.SequenceNumber
	d.highestRetired = f.RetirePriorTo
	d.SetHandshakeComplete()
	p.dest = d
	return nil
}

func (m *multipath) queueRetirement(p *mpPath, f wire.Frame) {
	seq := f.(*wire.RetireConnectionIDFrame).SequenceNumber
	if p.cidBlocked && seq == p.dest.activeSequenceNumber {
		return // already retired before the replacement arrived
	}
	// Path limits are directional. The offer is valid under our
	// limit, but its retirement has to respect the peer's limit.
	if p.id > m.peerMax {
		if !slices.Contains(p.pendingRetire, seq) {
			p.pendingRetire = append(p.pendingRetire, seq)
		}
		return
	}
	m.conn.queueControlFrame(&wire.PathRetireConnectionIDFrame{PathID: p.id, SequenceNumber: seq})
}

func (m *multipath) retireCID(id protocol.PathID, seq uint64, dest protocol.ConnectionID, now monotime.Time) error {
	p := m.path(id)
	if p == nil || p.draining() {
		return nil
	}
	if p.src == nil {
		return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "retired unissued path CID"}
	}
	if err := p.src.Retire(seq, dest, now.Add(3*p.rtt.PTO(false))); err != nil {
		return err
	}
	// Additional paths start with one spare. Once the peer rotates,
	// supply the same number of IDs as on the handshake path.
	if id != 0 {
		return p.src.SetMaxActiveConnIDs(m.conn.peerParams.Load().ActiveConnectionIDLimit)
	}
	return nil
}

func (m *multipath) handleControl(f wire.Frame, dest protocol.ConnectionID, now monotime.Time) error {
	switch f := f.(type) {
	case *wire.PathNewConnectionIDFrame:
		return m.addCID(f.PathID, &f.NewConnectionIDFrame)
	case *wire.NewConnectionIDFrame:
		return m.addCID(0, f)
	case *wire.PathRetireConnectionIDFrame:
		return m.retireCID(f.PathID, f.SequenceNumber, dest, now)
	case *wire.RetireConnectionIDFrame:
		return m.retireCID(0, f.SequenceNumber, dest, now)
	case *wire.MaxPathIDFrame:
		if f.MaxPathID > m.peerMax {
			m.peerMax = f.MaxPathID
			return m.provision()
		}
	case *wire.PathStatusFrame:
		if p := m.path(f.PathID); p != nil && !p.draining() && (p.status == nil || f.SequenceNumber > p.status.SequenceNumber) {
			p.status = f
			p.updateInfo()
		}
	case *wire.PathsBlockedFrame:
		if f.MaxPathID == m.localMax {
			return m.grant()
		}
	case *wire.PathCIDsBlockedFrame:
		p := m.path(f.PathID)
		if p == nil || p.draining() {
			return nil
		}
		var next uint64
		if p.src != nil {
			next = p.src.highestSeq + 1
		}
		if f.NextSequenceNumber > next {
			return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, FrameType: uint64(wire.FrameTypePathCIDsBlocked), ErrorMessage: "invalid next path CID sequence"}
		}
		if p.src != nil && f.NextSequenceNumber == next && uint64(len(p.src.activeSrcConnIDs)) < min(m.conn.peerParams.Load().ActiveConnectionIDLimit, protocol.MaxIssuedConnectionIDs) {
			return p.src.issueNewConnID()
		}
	case *wire.PathAbandonFrame:
		if err := m.abandon(f.PathID, 0, now); err != nil {
			return err
		}
		// Retain state for three PTOs from the first reciprocal frame,
		// even if we initiated abandonment earlier (RFC 10069 Section 3.4).
		if p := m.path(f.PathID); p != nil && !p.peerAbandoned {
			p.peerAbandoned = true
			p.drainUntil = max(p.drainUntil, now.Add(3*m.keys.MaxPTO()))
		}
	default:
		return errors.New("unexpected multipath control frame")
	}
	return nil
}

func (m *multipath) grant() error {
	// Bound unissued slots too: each gap requires a reciprocal
	// PATH_ABANDON when the peer eventually raises its limit.
	if m.localMax == math.MaxUint32 || len(m.paths) >= maxAdditionalPaths+1 || m.localMax-m.issued >= maxAdditionalPaths {
		return nil
	}
	m.localMax++
	m.paths = append(m.paths, &mpPath{id: m.localMax})
	m.conn.frameParser.RaiseMaxPathID(m.localMax)
	m.conn.queueControlFrame(&wire.MaxPathIDFrame{MaxPathID: m.localMax})
	return m.provision()
}

func (m *multipath) disable(p *mpPath) {
	if p.disabled {
		return
	}
	p.disabled = true
	p.route.retired.Store(true)
	if p.migration != nil {
		p.migration.route.retired.Store(true)
		p.dest.RetireConnIDForPath(migrationCID)
		p.migration = nil
	}
	m.clearFailure(p)
	p.probe, p.responses = nil, nil
	p.finishOpen(ErrPathClosed)
	// Return outstanding frames to the connection now, even if there's
	// no route for retransmission yet. Don't wait for a PTO on this path.
	p.sent.AbandonPath()
	if m.preferred == p {
		if next := m.alternative(p); next != nil {
			m.selectPath(next)
			return
		}
	}
	m.publish()
}

func (m *multipath) abandon(id protocol.PathID, code uint64, now monotime.Time) error {
	p := m.path(id)
	if p == nil || p.draining() {
		return nil
	}
	if m.preferred == p {
		next := m.alternative(p)
		// The client's PATH_ABANDON can overtake its PATH_RESPONSE on
		// the new path. Section 3.4 allows the server to wait briefly.
		// Keep the existing validation deadline and send only probes
		// until the client proves it can receive on this path.
		if next == nil && m.conn.perspective == protocol.PerspectiveServer {
			if incoming := m.receiving; incoming != nil && incoming != p && incoming.probe != nil {
				next = incoming
			}
		}
		if next == nil {
			return &qerr.TransportError{ErrorCode: qerr.NoViablePathError}
		}
		m.selectPath(next)
	}
	p.drainUntil = now.Add(3 * m.keys.MaxPTO())
	if p.migration != nil {
		p.migration.route.retired.Store(true)
		p.migration = nil
	}
	m.clearFailure(p)
	p.finishOpen(ErrPathClosed)
	p.probe, p.responses = nil, nil
	if p.handle != nil {
		p.handle.closed = true
		m.publish()
	}
	if p.route != nil {
		p.route.retired.Store(true)
	}
	if p.dest != nil {
		p.dest.Close()
	}
	if id <= m.peerMax {
		m.conn.queueControlFrame(&wire.PathAbandonFrame{PathID: id, ErrorCode: code})
	}
	// Requeue information, never ciphertext. Packet numbers and keys on
	// the replacement path are unrelated to those on the old path.
	if !p.disabled && p.sent != nil {
		p.sent.AbandonPath()
	}
	return nil
}

func (m *multipath) selectPath(p *mpPath) {
	m.preferred = p
	m.conn.connFlowController.rttStats = p.rtt
	m.publish()
	m.conn.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(p.mtu.CurrentSize())))
}

// Publish only on path changes. Aggregate counters on demand, keeping a
// single running total for expired paths instead of retaining their senders.
func (m *multipath) publish() {
	p := m.preferred
	s := &selectedPath{current: p.handle, remote: p.route.remote, rtt: p.rtt, stats: p.stats, totals: m.retired}
	if !p.usable() {
		s.current = nil
	}
	if p.writer != nil {
		s.writer = p.writer
		s.local = localAddrForRoute(p.writer.LocalAddr(), p.route.info)
	}
	for _, path := range m.paths {
		if path.usable() && path.handle != nil {
			s.paths = append(s.paths, path.handle)
		}
		if path.stats != nil {
			s.active = append(s.active, path.stats)
		}
	}
	m.conn.selectedPath.Store(s)
}

// Each direction has its own sequence space. Repeating a preference doesn't
// need a new frame; the original frame is already subject to loss recovery.
func (m *multipath) advertise(p *mpPath, backup bool) error {
	var seq uint64
	if prev := p.advertised; prev != nil {
		if prev.Backup == backup {
			return nil
		}
		if prev.SequenceNumber == (1<<62)-1 {
			return errors.New("path status sequence exhausted")
		}
		seq = prev.SequenceNumber + 1
	}
	p.advertised = &wire.PathStatusFrame{PathID: p.id, SequenceNumber: seq, Backup: backup}
	m.conn.queueControlFrame(p.advertised)
	return nil
}

func (m *multipath) alternative(exclude *mpPath) *mpPath {
	// Paths are in ID order. Prefer the first available path over any backup.
	var backup *mpPath
	for _, p := range m.paths {
		if p == exclude || !p.usable() {
			continue
		}
		if !p.backup() {
			return p
		}
		if backup == nil {
			backup = p
		}
	}
	return backup
}

func (p *mpPath) backup() bool { return p.status != nil && p.status.Backup }

// Check both queues at packing time. A newer update can overtake one
// that's waiting to be sent, including one already declared lost.
func (m *multipath) obsolete(f wire.Frame) bool {
	switch f := f.(type) {
	case *wire.PathStatusFrame:
		p := m.path(f.PathID)
		return p == nil || p.draining() || p.advertised != f
	case *wire.MaxPathIDFrame:
		return f.MaxPathID < m.localMax
	case *wire.PathsBlockedFrame:
		return f.MaxPathID < m.peerMax
	case *wire.PathCIDsBlockedFrame:
		p := m.path(f.PathID)
		return p == nil || p.draining() || p.dest != nil
	case *wire.PathNewConnectionIDFrame:
		p := m.path(f.PathID)
		return p == nil || p.draining() || p.src == nil || p.src.activeSrcConnIDs[f.SequenceNumber] != f.ConnectionID
	case *wire.PathRetireConnectionIDFrame:
		p := m.path(f.PathID)
		return p == nil || p.draining()
	}
	// In particular, PATH_ABANDON needs retransmission even after
	// the associated path's draining period ends.
	return false
}

func (m *multipath) expire(now monotime.Time) error {
	// Deleting a slot can grant a new one at the end.
	for i, p := range slices.Backward(m.paths) {
		if p.src != nil {
			p.src.RemoveRetiredConnIDs(now)
		}
		if !p.draining() || p.drainUntil.After(now) {
			continue
		}
		if p.src != nil {
			p.src.RemoveAll()
		}
		if m.lastPath == p {
			m.lastPath = nil
		}
		m.keys.DropPath(p.id)
		m.paths = slices.Delete(m.paths, i, i+1)
		if i < m.nextAck {
			m.nextAck--
		}
		if p.stats != nil {
			m.retired.addCounters(p.stats)
			m.publish()
		}
		if err := m.grant(); err != nil {
			return err
		}
	}
	return nil
}

// Prefer an unused ID with CIDs in both directions. Distinguish exhaustion
// of the local limit, the peer's limit, and a delayed peer CID offer.
func (m *multipath) nextPath() (*mpPath, error) {
	var missing *mpPath
	var unused bool
	for _, p := range m.paths {
		if p.id == 0 || p.route != nil || p.draining() {
			continue
		}
		unused = true
		if p.src == nil {
			continue
		}
		if p.dest != nil {
			return p, nil
		}
		if missing == nil {
			missing = p
		}
	}
	if missing != nil {
		if !missing.requestedCID {
			missing.requestedCID = true
			m.conn.queueControlFrame(&wire.PathCIDsBlockedFrame{PathID: missing.id})
		}
		return nil, nil
	}
	if !unused {
		if err := m.grant(); err != nil {
			return nil, err
		}
	}
	if m.localMax > m.peerMax && (m.blocked == nil || m.blocked.MaxPathID != m.peerMax) {
		m.blocked = &wire.PathsBlockedFrame{MaxPathID: m.peerMax}
		m.conn.queueControlFrame(m.blocked)
	}
	return nil, nil
}
