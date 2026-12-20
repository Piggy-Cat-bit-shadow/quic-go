package quic

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/internal/ackhandler"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

var (
	// ErrPathClosed can be returned by [Path.Probe] or [Path.Switch] after the path has been closed.
	ErrPathClosed = errors.New("path closed")
	// ErrPathNotValidated is returned by [Path.Switch] when the path has not yet been validated.
	ErrPathNotValidated = errors.New("path not yet validated")
	// ErrPathActive is returned when trying to retire the path the connection is using.
	ErrPathActive = errors.New("path active")
)

var errPathDoesNotExist = errors.New("path does not exist")

// Path is a network path.
type Path struct {
	id          pathID
	pathManager *pathManagerOutgoing
	tr          *Transport
	initialRTT  time.Duration

	enablePath func(pathID)
	closed     atomic.Bool
	validated  atomic.Bool
	abandon    chan struct{}
}

func (p *Path) Probe(ctx context.Context) error {
	if p.closed.Load() {
		return ErrPathClosed
	}
	path := p.pathManager.addPath(p, p.enablePath)
	if path == nil {
		return ErrPathClosed
	}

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
// It immediately stops sending on the old path, and sends on this new path.
// It is possible to switch back to the old path without probing it again, until it is closed.
func (p *Path) Switch() error {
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
// It is not possible to close the path that’s currently active.
// After closing, the path cannot be successfully probed again with [Path.Probe].
func (p *Path) Close() error {
	if p.closed.Swap(true) {
		return nil
	}

	if err := p.pathManager.removePath(p.id); err != nil {
		p.closed.Store(false)
		return err
	}
	close(p.abandon)
	return nil
}

type pathOutgoing struct {
	pathChallenges [][8]byte // length is implicitly limited by exponential backoff
	tr             *Transport
	isValidated    bool
	probeSent      chan struct{} // receives when a PATH_CHALLENGE is sent
	validated      chan struct{} // closed when the path the corresponding PATH_RESPONSE is received
	enablePath     func(pathID)
}

func (p *pathOutgoing) ProbeSent() <-chan struct{} { return p.probeSent }
func (p *pathOutgoing) Validated() <-chan struct{} { return p.validated }

type pathManagerOutgoing struct {
	getConnID       func(pathID) (_ protocol.ConnectionID, ok bool)
	retireConnID    func(pathID)
	detachPath      func(*Transport) error
	scheduleSending func()

	mx             sync.Mutex
	activePath     pathID
	appliedPath    pathID
	appliedTr      *Transport
	pathsToProbe   []pathID
	paths          map[pathID]*pathOutgoing
	nextPathID     pathID
	pathToSwitchTo *pathOutgoing
	switchApplied  chan struct{}
}

// newPathManagerOutgoing creates a new pathManagerOutgoing object. This
// function must be side-effect free as it may be called multiple times for a
// single connection.
func newPathManagerOutgoing(
	getConnID func(pathID) (_ protocol.ConnectionID, ok bool),
	retireConnID func(pathID),
	detachPath func(*Transport) error,
	scheduleSending func(),
) *pathManagerOutgoing {
	return &pathManagerOutgoing{
		activePath:      0, // at initialization time, we're guaranteed to be using the handshake path
		nextPathID:      1,
		getConnID:       getConnID,
		retireConnID:    retireConnID,
		detachPath:      detachPath,
		scheduleSending: scheduleSending,
		paths:           make(map[pathID]*pathOutgoing, 4),
		switchApplied:   make(chan struct{}, 1),
	}
}

func (pm *pathManagerOutgoing) addPath(p *Path, enablePath func(pathID)) *pathOutgoing {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	if p.closed.Load() {
		return nil
	}

	// path might already exist, and just being re-probed
	if existingPath, ok := pm.paths[p.id]; ok {
		// only a PATH_RESPONSE to a new PATH_CHALLENGE validates the path again
		existingPath.isValidated = false
		existingPath.pathChallenges = nil
		existingPath.validated = make(chan struct{})
		return existingPath
	}

	path := &pathOutgoing{
		tr:         p.tr,
		probeSent:  make(chan struct{}, 1),
		validated:  make(chan struct{}),
		enablePath: enablePath,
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
	tr, err := pm.removePathImpl(id)
	if err != nil {
		return err
	}
	// A closed path must not keep the connection registered on its transport: the caller that
	// owns the socket closes it next, and a transport whose read loop stops destroys every
	// connection still registered there. Detaching here is what makes "abandon the candidate,
	// then close its socket" safe. The active path is refused above, so this can never detach
	// the transport the connection is sending on.
	if tr != nil && pm.detachPath != nil {
		if err := pm.detachPath(tr); err != nil {
			return err
		}
	}
	pm.scheduleSending()
	return nil
}

func (pm *pathManagerOutgoing) removePathImpl(id pathID) (*Transport, error) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	if id == pm.activePath {
		return nil, errors.New("cannot close active path")
	}
	p, ok := pm.paths[id]
	if !ok {
		return nil, nil
	}
	// Retire the connection ID of this path whether or not a probe is still in flight. A validated
	// path owns a connection ID too (GetConnIDForPath took one from the peer's queue and kept it),
	// and a migration that never retires the IDs of the paths it left exhausts that queue: the
	// peer only issues replacements in response to RETIRE_CONNECTION_ID, so after a few moves
	// GetConnIDForPath finds nothing and the next candidate can never be challenged.
	pm.retireConnID(id)
	delete(pm.paths, id)
	return p.tr, nil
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

func (pm *pathManagerOutgoing) NextPathToProbe() (_ protocol.ConnectionID, _ ackhandler.Frame, _ *Transport, hasPath bool) {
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
	p.enablePath(id)
	select {
	case p.probeSent <- struct{}{}:
	default:
	}
	frame := ackhandler.Frame{
		Frame:   &wire.PathChallengeFrame{Data: b},
		Handler: (*pathManagerOutgoingAckHandler)(pm),
	}
	return connID, frame, p.tr, true
}

// Transport returns the Transport of the path.
// It returns false if the path is not being probed or used, e.g. because it was closed.
func (pm *pathManagerOutgoing) Transport(id pathID) (*Transport, bool) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	p, ok := pm.paths[id]
	if !ok {
		return nil, false
	}
	return p.tr, true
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

func (pm *pathManagerOutgoing) ShouldSwitchPath() (pathID, *Transport, bool) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	if pm.pathToSwitchTo == nil {
		return invalidPathID, nil, false
	}
	p := pm.pathToSwitchTo
	pm.pathToSwitchTo = nil
	return pm.activePath, p.tr, true
}

// MarkSwitchApplied records that the connection has actually moved its send path to id and the
// transport that path uses. Switch only registers the request and the run loop applies it, so a
// retirement that acted on the registration alone could close the transport the connection is
// still writing through.
func (pm *pathManagerOutgoing) MarkSwitchApplied(id pathID, tr *Transport) {
	pm.mx.Lock()
	pm.appliedPath = id
	pm.appliedTr = tr
	pm.mx.Unlock()
	select {
	case pm.switchApplied <- struct{}{}:
	default:
	}
}

// SwitchPending reports whether a path switch has been requested and not yet taken by the run
// loop. When it has not, the transport the connection sends on is still the one it started with.
func (pm *pathManagerOutgoing) SwitchPending() bool {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	return pm.pathToSwitchTo != nil
}

// AppliedPath reports the path the connection last moved its send path to. 0 is the path the
// handshake was performed on.
func (pm *pathManagerOutgoing) AppliedPath() pathID {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	return pm.appliedPath
}

// AppliedTransport reports the transport the connection currently sends on, as installed by the
// run loop. nil means the path the handshake was performed on: the caller that owns the dial
// transport knows which object that is.
func (pm *pathManagerOutgoing) AppliedTransport() *Transport {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	return pm.appliedTr
}

// SwitchApplied is signaled whenever the connection applies a path switch.
func (pm *pathManagerOutgoing) SwitchApplied() <-chan struct{} { return pm.switchApplied }

type pathManagerOutgoingAckHandler pathManagerOutgoing

var _ ackhandler.FrameHandler = &pathManagerOutgoingAckHandler{}

// OnAcked is called when the PATH_CHALLENGE is acked.
// This doesn't validate the path, only receiving the PATH_RESPONSE does.
func (pm *pathManagerOutgoingAckHandler) OnAcked(wire.Frame) {}

func (pm *pathManagerOutgoingAckHandler) OnLost(wire.Frame) {}
