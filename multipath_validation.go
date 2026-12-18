package quic

import (
	"context"
	"crypto/rand"
	"net"
	"slices"
	"time"

	"github.com/madebyentropy/quic-go/internal/ackhandler"
	"github.com/madebyentropy/quic-go/internal/monotime"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/udp"
	"github.com/madebyentropy/quic-go/internal/wire"
)

type pathOperation uint8

const (
	probePath pathOperation = iota
	switchPath
	closePath
	disablePath
	advertiseBackup
	advertiseAvailable
)

type pathRequest struct {
	lost   *Transport
	cause  error
	handle *Path
	op     pathOperation
	ctx    context.Context
	result chan error
}

func (p *Path) request(ctx context.Context, op pathOperation) error {
	c := p.mp.conn
	r := &pathRequest{handle: p, op: op, ctx: ctx, result: make(chan error, 1)}
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-c.ctx.Done():
		return context.Cause(c.ctx)
	case p.mp.requests <- r:
		c.scheduleSending()
	}
	// After submission the loop owns cancellation, including retiring a
	// consumed identity before Probe returns to the caller.
	stop := context.AfterFunc(ctx, c.scheduleSending)
	defer stop()
	if op == probePath && p.tr != nil {
		// Until a CID is bound, transportClosed has no receiver to
		// notify. Wake the connection loop if the listener exits first.
		select {
		case <-p.tr.listening:
			c.scheduleSending()
		case <-c.ctx.Done():
			return context.Cause(c.ctx)
		case err := <-r.result:
			return err
		}
	}
	select {
	case <-c.ctx.Done():
		return context.Cause(c.ctx)
	case err := <-r.result:
		return err
	}
}

func (p *mpPath) finishOpen(err error) {
	if p.opened != nil {
		p.opened.result <- err
		p.opened = nil
	}
}

func (m *multipath) request(r *pathRequest, now monotime.Time) (pending bool, err error) {
	h := r.handle
	if h.closed {
		if r.op == closePath {
			return false, nil
		}
		return false, ErrPathClosed
	}
	i := h.info.Load()
	if r.op == disablePath || r.op == closePath {
		if i == nil {
			h.closed = true
			return false, nil
		}
		if r.op == disablePath {
			m.disable(i.path)
			return false, nil
		}
		if (i.path.usable() || i.path == m.preferred) && m.alternative(i.path) == nil {
			return false, ErrLastPath
		}
		return false, m.abandon(i.path.id, 0x3e, now)
	}
	if r.op == probePath && i == nil {
		if uint32(len(m.waiting)) >= m.conn.config.maxPaths()-1 {
			return false, ErrPathLimitReached
		}
		m.waiting = append(m.waiting, r)
		return true, nil
	}
	if i == nil || !i.path.usable() {
		return false, ErrPathNotValidated
	}
	switch r.op {
	case switchPath:
		m.selectPath(i.path)
	case advertiseBackup, advertiseAvailable:
		return false, m.advertise(i.path, r.op == advertiseBackup)
	case probePath, closePath, disablePath:
	}
	return false, nil
}

func (m *multipath) handleRequests(now monotime.Time) error {
	select {
	case r := <-m.requests:
		if r.lost != nil {
			err := m.removeTransport(r.lost, r.cause, now)
			r.result <- err
			if err != nil {
				return err
			}
		} else if pending, err := m.request(r, now); !pending {
			r.result <- err
		}
	default:
	}
	waiting := m.waiting[:0]
	for _, r := range m.waiting {
		h := r.handle
		if err := context.Cause(r.ctx); err != nil {
			r.result <- err
			continue
		}
		if h.closed {
			r.result <- ErrPathClosed
			continue
		}
		if h.info.Load() != nil {
			r.result <- ErrPathNotValidated
			continue
		}
		h.tr.mutex.Lock()
		err := h.tr.closeErr
		h.tr.mutex.Unlock()
		if err != nil {
			r.result <- err
			continue
		}
		var next *mpPath
		if m.conn.handshakeConfirmed {
			var err error
			next, err = m.nextPath()
			if err != nil {
				return err
			}
		}
		if next == nil {
			if m.atCapacity() {
				r.result <- ErrPathLimitReached
				continue
			}
			waiting = append(waiting, r)
			continue
		}
		next.handle, next.opened = h, r
		if err := m.bind(next, h.tr); err != nil {
			next.finishOpen(err)
			if err := m.abandon(next.id, 0x3e76, now); err != nil {
				return err
			}
			continue
		}
		m.preparePackets(next, m.newUnpacker(next.id))
		next.startValidation(h.remote, udp.PacketInfo{}, now)
		next.route.wake = m.conn.scheduleSending
		next.updateInfo()
	}
	clear(m.waiting[len(waiting):])
	m.waiting = waiting
	for _, p := range m.paths {
		if p.disabled || p.draining() {
			continue
		}
		if p.route != nil {
			if cause := p.route.writeErr.Load(); cause != nil {
				if err := m.failPath(p, *cause, now); err != nil {
					return err
				}
				continue
			}
		}
		if candidate := p.migration; candidate != nil && (candidate.route.writeErr.Load() != nil || !now.Before(candidate.probe.expires)) {
			candidate.route.retired.Store(true)
			p.dest.RetireConnIDForPath(migrationCID)
			p.migration = nil
		}
		if p.probe == nil {
			continue
		}
		var err error
		if p.opened != nil {
			err = context.Cause(p.opened.ctx)
		}
		if err == nil && !now.Before(p.probe.expires) {
			err = ErrPathValidationFailed
		}
		if err != nil {
			if p.probe.recovery != nil {
				// A failed check of an alternative says nothing about the
				// path carrying data. Keep both available for later probes.
				p.probe = nil
				continue
			}
			p.finishOpen(err)
			if err := m.abandon(p.id, 0x3e76, now); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *multipath) atCapacity() bool {
	if uint32(len(m.paths)) < m.conn.config.maxPaths() && m.localMax < 1<<32-1 {
		return false
	}
	for _, p := range m.paths {
		if p.route == nil || p.draining() {
			return false
		}
	}
	return true
}

// At the minimum 100 ms interval, exponential backoff fits five
// challenges into the three-second validation window.
const maxPathChallenges = 5

type pathValidation struct {
	recovery       *pathFailure
	challenges     [maxPathChallenges][8]byte
	sent           int
	retry, expires monotime.Time
}

// The return path of a PATH_ACK can fail while the data path still works.
// Before permanently retiring a path, require a fresh round trip on a
// replacement. A new ACK cancels this attempt, including delayed responses.
type pathFailure struct {
	confirmed *mpPath
}

func (m *multipath) checkAlternatives(failed *mpPath, now monotime.Time) {
	if failed.failure == nil {
		failed.failure = &pathFailure{}
	}
	for _, p := range m.paths {
		if p == failed || !p.usable() || p.probe != nil {
			continue
		}
		p.probe = &pathValidation{
			retry: now, expires: now.Add(3 * max(p.rtt.PTO(true), time.Second)),
			recovery: failed.failure,
		}
	}
}

func (m *multipath) clearFailure(p *mpPath) {
	p.lastPTOSend = 0
	if p.failure == nil {
		return
	}
	for _, other := range m.paths {
		if other.probe != nil && other.probe.recovery == p.failure {
			other.probe = nil
		}
	}
	p.failure = nil
}

func (p *mpPath) startValidation(remote net.Addr, info udp.PacketInfo, now monotime.Time) {
	p.route = newSendRoute(remote, info)
	p.route.writer = p.writer
	p.probe = &pathValidation{retry: now, expires: now.Add(3 * max(p.rtt.PTO(true), time.Second))}
}

func (v *pathValidation) match(f *wire.PathResponseFrame, now monotime.Time) int {
	if v == nil || !now.Before(v.expires) {
		return -1
	}
	return slices.Index(v.challenges[:v.sent], f.Data)
}

func (m *multipath) validate(f *wire.PathResponseFrame, now monotime.Time) bool {
	p := m.receiving
	if p == nil || p.draining() {
		return false
	}
	// NAT can change the return tuple. The challenge identifies the
	// address being validated (RFC 9000 Section 8.2.3).
	if p.migration != nil && p.migration.validate(f, now) {
		return true
	}
	if m.rebinding || p.probe.match(f, now) < 0 || p.opened != nil && p.opened.ctx.Err() != nil {
		return false
	}
	recovery := p.probe.recovery
	p.probe = nil
	if recovery != nil {
		recovery.confirmed = p
		return true
	}
	p.validated = true
	p.issueToken = m.conn.perspective == protocol.PerspectiveServer
	if p.handle == nil {
		p.handle = &Path{mp: m}
	}
	p.updateInfo()
	if !m.preferred.usable() {
		// A different validation may finish first while the server is
		// waiting for a replacement for its last path.
		m.selectPath(p)
	} else {
		m.publish()
	}
	p.finishOpen(nil)
	if !m.conn.config.DisablePathMTUDiscovery && p.writer.capabilities().DF {
		p.mtu.Start(now)
	}
	return true
}

func (p *mpPath) canProbe(c *Conn) bool {
	return !p.disabled && !p.draining() && !p.cidBlocked && p.dest != nil && (p.validated || c.perspective == protocol.PerspectiveClient || p.unvalidatedBytes >= protocol.MinInitialPacketSize)
}

// Keep challenges on their original route, with the same queue limit as
// the ordinary framer. Each response needs a separate packet.
type pathResponses []*wire.PathResponseFrame

func (q *pathResponses) queue(challenge *wire.PathChallengeFrame) {
	if len(*q) < maxPathResponses {
		*q = append(*q, &wire.PathResponseFrame{Data: challenge.Data})
	}
}

func (q *pathResponses) pop() *wire.PathResponseFrame {
	if len(*q) == 0 {
		return nil
	}
	f := (*q)[0]
	(*q)[0] = nil
	*q = (*q)[1:]
	return f
}

func (m *multipath) sendValidation(p *mpPath, now monotime.Time) error {
	c := m.conn
	if !p.canProbe(c) {
		return nil
	}
	frames := p.probe.frames(p.responses.pop(), now, p.rtt.PTO(true))
	if len(frames) == 0 {
		return nil
	}
	packet, buf, err := p.packer.PackPathProbePacket(p.dest.Get(), frames, c.version)
	if err != nil {
		return err
	}
	if !p.validated && c.perspective == protocol.PerspectiveServer {
		p.unvalidatedBytes -= buf.Len()
	}
	m.send(p, packet, buf, now)
	if len(p.responses) > 0 && p.canProbe(c) {
		c.scheduleSending()
	}
	return nil
}

func (v *pathValidation) frames(response *wire.PathResponseFrame, now monotime.Time, pto time.Duration) []ackhandler.Frame {
	var frames []ackhandler.Frame
	if response != nil {
		frames = append(frames, ackhandler.Frame{Frame: response, Handler: emptyHandler{}})
	}
	if v != nil && v.sent < len(v.challenges) && !now.Before(v.retry) {
		data := &v.challenges[v.sent]
		rand.Read(data[:])
		frames = append(frames, ackhandler.Frame{Frame: &wire.PathChallengeFrame{Data: *data}, Handler: emptyHandler{}})
		v.retry = now.Add(max(pto, 100*time.Millisecond) << v.sent)
		v.sent++
	}
	return frames
}
