package quic

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/quic-go/internal/ackhandler"
	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/wire"
)

var (
	// ErrPathClosed can be returned by [Path.Probe] or [Path.Switch] after the path has been closed.
	ErrPathClosed = errors.New("path closed")
	// ErrPathNotValidated is returned by [Path.Switch] when the path has not yet been validated.
	ErrPathNotValidated = errors.New("path not yet validated")
)

var (
	errPathDoesNotExist = errors.New("path does not exist")
	errActivePath       = errors.New("cannot close active path")
	errReadOnlyPath     = errors.New("only paths created by the client can be probed or selected")
)

// Path is a network path.
type Path struct {
	mp          *multipath
	migration   *migrationPath
	remote      net.Addr
	info        atomic.Pointer[pathInfo]
	closed      bool // owned by the multipath connection loop
	id          pathID
	pathManager *pathManagerOutgoing
	tr          *Transport
	initialRTT  time.Duration

	enablePath func(pathID)
	validated  atomic.Bool
	abandon    chan struct{}
}

// Probe validates the path without switching application traffic to it.
// Canceling validation retires a multipath identity once it has been used.
func (p *Path) Probe(ctx context.Context) error {
	if p.mp != nil {
		return p.request(ctx, probePath)
	}
	if p.pathManager == nil {
		return errReadOnlyPath
	}
	path := p.pathManager.addPath(p)

	p.pathManager.enqueueProbe(p)
	nextProbeDur := p.initialRTT
	var timer *time.Timer
	var timerChan <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-path.Validated():
			p.validated.Store(true)
			return nil
		case <-timerChan:
			nextProbeDur *= 2 // exponential backoff
			p.pathManager.enqueueProbe(p)
		case <-path.ProbeSent():
		case <-p.abandon:
			return ErrPathClosed
		}

		if timer != nil {
			timer.Stop()
		}
		timer = time.NewTimer(nextProbeDur)
		timerChan = timer.C
	}
}

// Switch switches the QUIC connection to this path.
// With ordinary QUIC, this stops sending on the old path. The client can
// switch back to a previously probed path without probing it again.
// With multipath this changes the local preference for new data packets.
// The peer makes its own selection. Previously queued packets keep their route.
func (p *Path) Switch() error {
	if p.mp != nil {
		return p.request(context.Background(), switchPath)
	}
	if p.pathManager == nil {
		return errReadOnlyPath
	}
	if err := p.pathManager.switchToPath(p.id); err != nil {
		switch {
		case errors.Is(err, ErrPathNotValidated):
			return err
		case errors.Is(err, errPathDoesNotExist) && !p.validated.Load():
			select {
			case <-p.abandon:
				return ErrPathClosed
			default:
				return ErrPathNotValidated
			}
		default:
			return ErrPathClosed
		}
	}
	return nil
}

// Close abandons a path.
// With multipath, closing the selected path switches to a validated alternative
// or returns ErrLastPath. Close never closes a caller-owned Transport.
// An ordinary migration path cannot be closed while active.
// After closing, the path cannot be successfully probed again with [Path.Probe].
func (p *Path) Close() error {
	if p.mp != nil {
		return p.request(context.Background(), closePath)
	}
	if p.pathManager == nil {
		if p.migration != nil && p.migration.conn.CurrentPath() == p {
			return errActivePath
		}
		return nil
	}
	select {
	case <-p.abandon:
		return nil
	default:
	}

	if err := p.pathManager.removePath(p.id); err != nil {
		return err
	}
	close(p.abandon)
	return nil
}

type pathOutgoing struct {
	pathChallenges [][8]byte // length is implicitly limited by exponential backoff
	handle         *Path
	isValidated    bool
	probeSent      chan struct{} // receives when a PATH_CHALLENGE is sent
	validated      chan struct{} // closed when the path the corresponding PATH_RESPONSE is received
}

func (p *pathOutgoing) ProbeSent() <-chan struct{} { return p.probeSent }
func (p *pathOutgoing) Validated() <-chan struct{} { return p.validated }

type pathManagerOutgoing struct {
	getConnID       func(pathID) (_ protocol.ConnectionID, ok bool)
	retireConnID    func(pathID)
	scheduleSending func()

	mx             sync.Mutex
	activePath     pathID
	pathsToProbe   []pathID
	paths          map[pathID]*pathOutgoing
	nextPathID     pathID
	pathToSwitchTo *pathOutgoing
}

// newPathManagerOutgoing creates a new pathManagerOutgoing object. This
// function must be side-effect free as it may be called multiple times for a
// single connection.
func newPathManagerOutgoing(
	getConnID func(pathID) (_ protocol.ConnectionID, ok bool),
	retireConnID func(pathID),
	scheduleSending func(),
) *pathManagerOutgoing {
	return &pathManagerOutgoing{
		activePath:      0, // at initialization time, we're guaranteed to be using the handshake path
		nextPathID:      1,
		getConnID:       getConnID,
		retireConnID:    retireConnID,
		scheduleSending: scheduleSending,
		paths:           make(map[pathID]*pathOutgoing, 4),
	}
}

func (pm *pathManagerOutgoing) addPath(p *Path) *pathOutgoing {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	// path might already exist, and just being re-probed
	if existingPath, ok := pm.paths[p.id]; ok {
		// only a PATH_RESPONSE to a new PATH_CHALLENGE validates the path again
		existingPath.isValidated = false
		existingPath.pathChallenges = nil
		existingPath.validated = make(chan struct{})
		return existingPath
	}

	path := &pathOutgoing{
		handle:    p,
		probeSent: make(chan struct{}, 1),
		validated: make(chan struct{}),
	}
	pm.paths[p.id] = path
	return path
}

func (pm *pathManagerOutgoing) enqueueProbe(p *Path) {
	pm.mx.Lock()
	pm.pathsToProbe = append(pm.pathsToProbe, p.id)
	pm.mx.Unlock()
	pm.scheduleSending()
}

func (pm *pathManagerOutgoing) removePath(id pathID) error {
	if err := pm.removePathImpl(id); err != nil {
		return err
	}
	pm.scheduleSending()
	return nil
}

func (pm *pathManagerOutgoing) removePathImpl(id pathID) error {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	if id == pm.activePath {
		return errActivePath
	}
	if _, ok := pm.paths[id]; !ok {
		return nil
	}
	pm.retireConnID(id)
	delete(pm.paths, id)
	return nil
}

func (pm *pathManagerOutgoing) switchToPath(id pathID) error {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	p, ok := pm.paths[id]
	if !ok {
		return errPathDoesNotExist
	}
	if !p.isValidated {
		return ErrPathNotValidated
	}
	pm.pathToSwitchTo = p
	pm.activePath = id
	return nil
}

func (pm *pathManagerOutgoing) NewPath(t *Transport, initialRTT time.Duration, enablePath func(pathID)) *Path {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	id := pm.nextPathID
	pm.nextPathID++
	return &Path{
		pathManager: pm,
		id:          id,
		tr:          t,
		enablePath:  enablePath,
		initialRTT:  initialRTT,
		abandon:     make(chan struct{}),
	}
}

func (pm *pathManagerOutgoing) NextPathToProbe() (_ protocol.ConnectionID, _ ackhandler.Frame, _ *Path, hasPath bool) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	var p *pathOutgoing
	id := invalidPathID
	for _, pID := range pm.pathsToProbe {
		var ok bool
		p, ok = pm.paths[pID]
		if ok {
			id = pID
			break
		}
		// if the path doesn't exist in the map, it might have been abandoned
		pm.pathsToProbe = pm.pathsToProbe[1:]
	}
	if id == invalidPathID {
		return protocol.ConnectionID{}, ackhandler.Frame{}, nil, false
	}

	connID, ok := pm.getConnID(id)
	if !ok {
		return protocol.ConnectionID{}, ackhandler.Frame{}, nil, false
	}

	var b [8]byte
	_, _ = rand.Read(b[:])
	p.pathChallenges = append(p.pathChallenges, b)

	pm.pathsToProbe = pm.pathsToProbe[1:]
	p.handle.enablePath(id)
	select {
	case p.probeSent <- struct{}{}:
	default:
	}
	frame := ackhandler.Frame{
		Frame:   &wire.PathChallengeFrame{Data: b},
		Handler: (*pathManagerOutgoingAckHandler)(pm),
	}
	return connID, frame, p.handle, true
}

func (pm *pathManagerOutgoing) Path(id pathID) (*Path, bool) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	p, ok := pm.paths[id]
	if !ok {
		return nil, false
	}
	return p.handle, true
}

// A reused transport keeps its original receiver ID, even if the client
// added a new path to switch back to the handshake socket.
func (pm *pathManagerOutgoing) pathForTuple(id pathID) *Path {
	if pm == nil {
		return nil
	}
	pm.mx.Lock()
	defer pm.mx.Unlock()
	var latest *Path
	for _, p := range pm.paths {
		r := p.handle.migration.receiver
		if r != nil && r.id == id && (latest == nil || p.handle.id > latest.id) {
			latest = p.handle
		}
	}
	return latest
}

func (pm *pathManagerOutgoing) HandlePathResponseFrame(f *wire.PathResponseFrame) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	for _, p := range pm.paths {
		if slices.Contains(p.pathChallenges, f.Data) {
			// path validated
			if !p.isValidated {
				// make sure that duplicate PATH_RESPONSE frames are ignored
				p.isValidated = true
				p.pathChallenges = nil
				close(p.validated)
			}
			break
		}
	}
}

func (pm *pathManagerOutgoing) takeSwitch() *Path {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	if pm.pathToSwitchTo == nil {
		return nil
	}
	p := pm.pathToSwitchTo
	pm.pathToSwitchTo = nil
	return p.handle
}

func (pm *pathManagerOutgoing) validatedPaths(current *Path) []*Path {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	paths := []*Path{current}
	for _, p := range pm.paths {
		if p.isValidated && p.handle != current {
			paths = append(paths, p.handle)
		}
	}
	slices.SortFunc(paths, func(a, b *Path) int { return cmp.Compare(a.id, b.id) })
	return paths
}

type pathManagerOutgoingAckHandler pathManagerOutgoing

var _ ackhandler.FrameHandler = &pathManagerOutgoingAckHandler{}

// OnAcked is called when the PATH_CHALLENGE is acked.
// This doesn't validate the path, only receiving the PATH_RESPONSE does.
func (pm *pathManagerOutgoingAckHandler) OnAcked(wire.Frame) {}

func (pm *pathManagerOutgoingAckHandler) OnLost(wire.Frame) {}
