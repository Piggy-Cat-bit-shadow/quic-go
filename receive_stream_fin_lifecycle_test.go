package quic

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"sync"
	"testing"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

// finLifecycleTestSender records the callbacks a ReceiveStream makes to its
// connection. Read after a complete FIN and CancelRead must not notify the
// peer (no STOP_SENDING) and must not complete the stream twice.
type finLifecycleTestSender struct {
	mu             sync.Mutex
	controlFrames  int
	completed      int
	creditReleased int
}

func (s *finLifecycleTestSender) onHasConnectionData() {}
func (s *finLifecycleTestSender) onHasStreamData(protocol.StreamID, *SendStream) {
}
func (s *finLifecycleTestSender) onHasStreamRetransmission(protocol.StreamID, *SendStream) {
}
func (s *finLifecycleTestSender) onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter) {
	s.mu.Lock()
	s.controlFrames++
	s.mu.Unlock()
}
func (s *finLifecycleTestSender) updateStreamPriority(protocol.StreamID)                    {}
func (s *finLifecycleTestSender) recordStreamPriorityUpdated(protocol.StreamID, int8, bool) {}
func (s *finLifecycleTestSender) onStreamCompleted(protocol.StreamID) {
	s.mu.Lock()
	s.completed++
	s.mu.Unlock()
}
func (s *finLifecycleTestSender) onStreamCreditReleased(protocol.StreamID) {
	s.mu.Lock()
	s.creditReleased++
	s.mu.Unlock()
}

func (s *finLifecycleTestSender) snapshot() (controlFrames, completed, creditReleased int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.controlFrames, s.completed, s.creditReleased
}

func newFINLifecycleReceiveStream() (*ReceiveStream, *finLifecycleTestSender) {
	stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
	sender := &finLifecycleTestSender{}
	stream.sender = sender
	return stream, sender
}

// requireUsableReadError rejects both an untyped nil error and an error
// interface whose dynamic value is a nil pointer (the typed-nil bug that
// crashed HTTP/3). A returned error must be safe to inspect and print.
func requireUsableReadError(t *testing.T, where string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: got an untyped nil error, want a usable non-nil error", where)
		return
	}
	v := reflect.ValueOf(err)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			t.Errorf("%s: got typed-nil error (%T), want a usable non-nil error", where, err)
			return
		}
	}
	if err.Error() == "" {
		t.Errorf("%s: error %T has an empty Error() string", where, err)
	}
}

func newFINFrameForLifecycleTest(t *testing.T, dataSize int) (*ReceiveStream, *finLifecycleTestSender, *wire.StreamFrame, *framePutBackRecorder, []byte) {
	t.Helper()
	stream, sender := newFINLifecycleReceiveStream()
	frame := newPooledStreamFrameForOwnershipTest(dataSize) // keeps its pooled buffer
	frame.Offset = 0
	frame.Fin = true
	payload := append([]byte(nil), frame.Data[:dataSize]...)
	recorder := observeFramePutBacks(t)
	if err := stream.handleStreamFrameImpl(frame, monotime.Now()); err != nil {
		t.Fatalf("queue FIN frame: %v", err)
	}
	return stream, sender, frame, recorder, payload
}

// TestReceiveStreamFullFINThenCancelReadKeepsEOF is the Q-01 regression for
// the production crash: reading a complete FIN returns io.EOF, CancelRead
// then clears currentFrameIsLast (e8638301) and the next Read/Peek returns a
// (*StreamError)(nil) stored in the error interface. EOF must stay EOF and
// CancelRead after io.EOF is documented to be a no-op.
func TestReceiveStreamFullFINThenCancelReadKeepsEOF(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dataSize int
	}{
		{name: "data FIN", dataSize: 800},
		{name: "empty FIN", dataSize: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream, sender, frame, recorder, payload := newFINFrameForLifecycleTest(t, tc.dataSize)
			buf := make([]byte, 4096)
			n, err := stream.Read(buf)
			if n != tc.dataSize || err != io.EOF {
				t.Fatalf("first Read: n=%d err=%v (%T), want n=%d io.EOF", n, err, err, tc.dataSize)
			}
			if !bytes.Equal(buf[:n], payload) {
				t.Fatal("first Read returned different data than was queued")
			}
			if got := recorder.snapshot(); len(got) != 1 || got[0] != frame {
				t.Fatalf("reading to EOF returned %d pooled frames, want the FIN frame exactly once", len(got))
			}

			// Repeated reads and peeks after EOF stay EOF.
			if n, err := stream.Read(buf[:1]); n != 0 || err != io.EOF {
				t.Errorf("second Read after EOF: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
			}
			if n, err := stream.Peek(buf[:8]); n != 0 || err != io.EOF {
				t.Errorf("Peek after EOF: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
			}

			stream.CancelRead(1)
			if n, err := stream.Read(buf[:1]); n != 0 || err != io.EOF {
				t.Errorf("Read after CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
				if err != nil {
					requireUsableReadError(t, "Read after CancelRead", err)
				}
			}
			if n, err := stream.Peek(buf[:8]); n != 0 || err != io.EOF {
				t.Errorf("Peek after CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
				if err != nil {
					requireUsableReadError(t, "Peek after CancelRead", err)
				}
			}

			// A duplicate CancelRead (different code) is idempotent and must
			// not turn EOF into a cancellation error or re-release buffers.
			stream.CancelRead(2)
			if n, err := stream.Read(buf[:1]); n != 0 || err != io.EOF {
				t.Errorf("third Read after duplicate CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
			}
			if n, err := stream.Peek(buf[:8]); n != 0 || err != io.EOF {
				t.Errorf("Peek after duplicate CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
			}
			if got := recorder.snapshot(); len(got) != 1 {
				t.Errorf("pooled STREAM frame PutBack count = %d after EOF reads/cancels, want 1", len(got))
			}
			if len(stream.frameQueue.queue) != 0 {
				t.Error("frame sorter still holds frames after complete EOF")
			}
			controlFrames, completed, creditReleased := sender.snapshot()
			if controlFrames != 0 {
				t.Errorf("CancelRead after EOF queued %d control frames, want 0", controlFrames)
			}
			if completed != 1 {
				t.Errorf("onStreamCompleted calls = %d, want 1", completed)
			}
			if creditReleased != 0 {
				t.Errorf("onStreamCreditReleased calls = %d, want 0", creditReleased)
			}
			stream.mutex.Lock()
			defer stream.mutex.Unlock()
			if stream.cancelErr != nil {
				t.Errorf("CancelRead after EOF installed cancelErr %v, want nil", stream.cancelErr)
			}
			if stream.queuedStopSending {
				t.Error("CancelRead after EOF queued STOP_SENDING")
			}
		})
	}
}

// TestReceiveStreamCancelReadImplAfterFullFINReadKeepsEOF repeats the Q-01
// counterexample at the lower-level entry named in the investigation:
// cancelReadImpl(1) followed by readImpl(1 byte).
func TestReceiveStreamCancelReadImplAfterFullFINReadKeepsEOF(t *testing.T) {
	stream, _, _, recorder, _ := newFINFrameForLifecycleTest(t, 800)
	if n, err := stream.Read(make([]byte, 800)); n != 800 || err != io.EOF {
		t.Fatalf("initial Read: n=%d err=%v, want 800 io.EOF", n, err)
	}
	stream.mutex.Lock()
	stream.cancelReadImpl(1)
	stream.mutex.Unlock()

	stream.mutex.Lock()
	_, _, n, err := stream.readImpl(make([]byte, 1))
	stream.mutex.Unlock()
	if n != 0 || err != io.EOF {
		t.Errorf("readImpl after cancelReadImpl: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
		if err != nil {
			requireUsableReadError(t, "readImpl after cancelReadImpl", err)
		}
	}
	if got := recorder.snapshot(); len(got) != 1 {
		t.Errorf("pooled STREAM frame PutBack count = %d, want 1", len(got))
	}
}

// TestReceiveStreamShutdownAfterFullFINReadKeepsEOF verifies that EOF that
// was already read stays stable when the connection is later shut down. The
// release helper must not rewrite the final protocol result.
func TestReceiveStreamShutdownAfterFullFINReadKeepsEOF(t *testing.T) {
	stream, _, _, recorder, _ := newFINFrameForLifecycleTest(t, 800)
	if n, err := stream.Read(make([]byte, 800)); n != 800 || err != io.EOF {
		t.Fatalf("initial Read: n=%d err=%v, want 800 io.EOF", n, err)
	}
	shutdownErr := errors.New("shutdown after EOF")
	stream.closeForShutdown(shutdownErr)

	if n, err := stream.Read(make([]byte, 16)); n != 0 || err != io.EOF {
		t.Errorf("Read after closeForShutdown: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
	}
	if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != io.EOF {
		t.Errorf("Peek after closeForShutdown: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
	}
	if got := recorder.snapshot(); len(got) != 1 {
		t.Errorf("pooled STREAM frame PutBack count = %d after shutdown, want 1", len(got))
	}
}

// TestReceiveStreamShutdownBeforeEOFReadStillReturnsShutdownError makes sure
// the fix for the EOF-after-shutdown ordering does not mask a shutdown error
// when the complete FIN is already buffered but the application has not read
// its EOF yet. The buffered frame is released exactly once.
func TestReceiveStreamShutdownBeforeEOFReadStillReturnsShutdownError(t *testing.T) {
	stream, _, frame, recorder, _ := newFINFrameForLifecycleTest(t, 800)
	shutdownErr := errors.New("shutdown before EOF read")
	stream.closeForShutdown(shutdownErr)
	if got := recorder.snapshot(); len(got) != 1 || got[0] != frame {
		t.Fatalf("closeForShutdown returned %d frames, want the FIN frame exactly once", len(got))
	}
	stream.mutex.Lock()
	_, _, n, err := stream.readImpl(make([]byte, 16))
	stream.mutex.Unlock()
	if n != 0 || err != shutdownErr {
		t.Errorf("Read after closeForShutdown before EOF: n=%d err=%v, want 0 %v", n, err, shutdownErr)
	}
	if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != shutdownErr {
		t.Errorf("Peek after closeForShutdown before EOF: n=%d err=%v, want 0 %v", n, err, shutdownErr)
	}
	if got := recorder.snapshot(); len(got) != 1 {
		t.Errorf("pooled STREAM frame PutBack count = %d, want 1", len(got))
	}
}
