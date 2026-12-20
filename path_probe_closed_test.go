package quic

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/protocol"
)

// TestClosedPathCannotBeProbedAgain pins the documented lifetime of a Path: once Close
// succeeded, Probe must return ErrPathClosed and must not reinsert the path into the
// manager. Probe used to call addPath before its select observed the closed abandon
// channel, so it returned ErrPathClosed but still left a live pathOutgoing and queued a
// probe. With the fork's transport detachment on Close, that resurrected candidate could
// also register the connection on the transport the caller was about to close.
func TestClosedPathCannotBeProbedAgain(t *testing.T) {
	pm := newPathManagerOutgoing(
		func(pathID) (protocol.ConnectionID, bool) { return protocol.ConnectionID{}, false },
		func(pathID) {},
		nil,
		func() {},
	)
	p := pm.NewPath(nil, time.Second, func(pathID) {})
	if err := p.Close(); err != nil {
		t.Fatalf("closing an unused path: %v", err)
	}
	if err := p.Probe(context.Background()); !errors.Is(err, ErrPathClosed) {
		t.Fatalf("Probe after Close returned %v, want ErrPathClosed", err)
	}
	if tr, ok := pm.Transport(p.id); ok {
		t.Fatalf("Probe after Close reinserted the closed path (transport %p)", tr)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close must stay a no-op, got %v", err)
	}
}
