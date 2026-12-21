package quic

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/qerr"
	"github.com/sagernet/quic-go/internal/wire"
)

func requireRemoteStreamError(t *testing.T, where string, err error, code StreamErrorCode) *StreamError {
	t.Helper()
	requireUsableReadError(t, where, err)
	var streamErr *StreamError
	if !errors.As(err, &streamErr) || streamErr == nil || !streamErr.Remote || streamErr.ErrorCode != code {
		t.Fatalf("%s: error = %v (%T), want remote *StreamError code %d", where, err, err, code)
	}
	return streamErr
}

func resetStreamFrame800(code StreamErrorCode, reliable protocol.ByteCount) *wire.ResetStreamFrame {
	return &wire.ResetStreamFrame{
		StreamID: 0, ErrorCode: qerr.StreamErrorCode(code), FinalSize: 800, ReliableSize: reliable,
	}
}

// TestReceiveStreamResetAfterFINFrameDequeued is the review regression for a
// FIN frame that was already made current (dequeued) before a legal
// RESET_STREAM_AT arrives. dequeueNextFrame cached currentFrameIsLast=true at
// that moment; the reset must invalidate that clean-EOF outcome so Read/Peek
// deliver the reliable prefix and then the remote *StreamError, never io.EOF.
func TestReceiveStreamResetAfterFINFrameDequeued(t *testing.T) {
	now := monotime.Now()

	t.Run("Read after partial FIN read, reliable 500", func(t *testing.T) {
		stream, sender, frame, recorder, payload := newFINFrameForLifecycleTest(t, 800)
		one := make([]byte, 1)
		if n, err := stream.Read(one); n != 1 || err != nil {
			t.Fatalf("preload Read: n=%d err=%v, want 1 nil", n, err)
		}
		if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 500), now); err != nil {
			t.Fatalf("RESET_STREAM_AT: %v", err)
		}
		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err == io.EOF {
			t.Fatalf("Read after RESET_STREAM_AT (reliable 500): n=%d err=io.EOF, want remote *StreamError code 7", n)
		}
		if n != 799 {
			t.Fatalf("Read after RESET_STREAM_AT returned n=%d, want 799", n)
		}
		if !bytes.Equal(buf[:n], payload[1:]) {
			t.Fatal("Read payload after RESET_STREAM_AT differs from queued data")
		}
		remoteErr := requireRemoteStreamError(t, "Read after RESET_STREAM_AT", err, 7)
		stream.mutex.Lock()
		cancelErr := stream.cancelErr
		currentFrameIsLast := stream.currentFrameIsLast
		stream.mutex.Unlock()
		if err != cancelErr {
			t.Fatalf("Read error = %v, want the stream cancelErr pointer %v", err, cancelErr)
		}
		if currentFrameIsLast {
			t.Fatal("currentFrameIsLast was still cached as true after RESET_STREAM_AT")
		}
		if n, err := stream.Read(make([]byte, 16)); n != 0 || err != remoteErr {
			t.Fatalf("second Read: n=%d err=%v, want 0 %v", n, err, remoteErr)
		}
		if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != remoteErr {
			t.Fatalf("Peek after terminal reset error: n=%d err=%v, want 0 %v", n, err, remoteErr)
		}
		if got := recorder.snapshot(); len(got) != 1 || got[0] != frame {
			t.Fatalf("FIN frame PutBack count = %d, want exactly 1", len(got))
		}
		controlFrames, completed, _ := sender.snapshot()
		if controlFrames != 0 || completed != 1 {
			t.Fatalf("after reset terminal error: controlFrames=%d completed=%d, want 0 and 1", controlFrames, completed)
		}
	})

	t.Run("Read after partial FIN read, reliable equal final 800", func(t *testing.T) {
		stream, _, _, recorder, payload := newFINFrameForLifecycleTest(t, 800)
		if n, err := stream.Read(make([]byte, 1)); n != 1 || err != nil {
			t.Fatalf("preload Read: n=%d err=%v, want 1 nil", n, err)
		}
		if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 800), now); err != nil {
			t.Fatalf("RESET_STREAM_AT: %v", err)
		}
		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err == io.EOF {
			t.Fatalf("Read after RESET_STREAM_AT (reliable 800): n=%d err=io.EOF, want remote *StreamError code 7", n)
		}
		if n != 799 || !bytes.Equal(buf[:n], payload[1:]) {
			t.Fatalf("Read after reset returned n=%d (want 799) or different payload", n)
		}
		remoteErr := requireRemoteStreamError(t, "Read after RESET_STREAM_AT reliable 800", err, 7)
		if n, err := stream.Read(make([]byte, 16)); n != 0 || err != remoteErr {
			t.Fatalf("second Read: n=%d err=%v, want 0 %v", n, err, remoteErr)
		}
		if got := recorder.snapshot(); len(got) != 1 {
			t.Fatalf("FIN frame PutBack count = %d, want exactly 1", len(got))
		}
	})

	t.Run("Read after partial FIN read, reliable exactly at read boundary 500", func(t *testing.T) {
		stream, _, _, _, payload := newFINFrameForLifecycleTest(t, 800)
		if n, err := stream.Read(make([]byte, 1)); n != 1 || err != nil {
			t.Fatalf("preload Read: n=%d err=%v, want 1 nil", n, err)
		}
		if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 500), now); err != nil {
			t.Fatalf("RESET_STREAM_AT: %v", err)
		}
		buf := make([]byte, 499)
		n, err := stream.Read(buf)
		if n != 499 || !bytes.Equal(buf, payload[1:500]) {
			t.Fatalf("bounded Read: n=%d payload=%v, want 499 reliable-prefix bytes", n, bytes.Equal(buf, payload[1:500]))
		}
		requireRemoteStreamError(t, "bounded Read at reliable boundary", err, 7)
	})

	t.Run("Peek after no read, reliable 500", func(t *testing.T) {
		stream, _, _, recorder, payload := newFINFrameForLifecycleTest(t, 800)
		one := make([]byte, 1)
		if n, err := stream.Peek(one); n != 1 || err != nil {
			t.Fatalf("preload Peek: n=%d err=%v, want 1 nil", n, err)
		}
		if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 500), now); err != nil {
			t.Fatalf("RESET_STREAM_AT: %v", err)
		}
		buf := make([]byte, 4096)
		n, err := stream.Peek(buf)
		if err == io.EOF {
			t.Fatalf("Peek after RESET_STREAM_AT: n=%d err=io.EOF, want remote *StreamError code 7", n)
		}
		if n != 500 || !bytes.Equal(buf[:n], payload[:500]) {
			t.Fatalf("Peek after RESET_STREAM_AT: n=%d, want exactly the 500-byte reliable prefix", n)
		}
		requireRemoteStreamError(t, "Peek after RESET_STREAM_AT", err, 7)
		if got := recorder.snapshot(); len(got) != 0 {
			t.Fatalf("Peek consumed the FIN frame: PutBack count = %d, want 0", len(got))
		}
		// Peek did not consume data: Read still obtains the reliable prefix and
		// must terminate with the same remote error.
		readBuf := make([]byte, 4096)
		n, err = stream.Read(readBuf)
		if err == io.EOF {
			t.Fatalf("Read after reset Peek: n=%d err=io.EOF, want remote *StreamError code 7", n)
		}
		if n != 800 || !bytes.Equal(readBuf[:n], payload) {
			t.Fatalf("Read after reset Peek: n=%d, want all 800 queued bytes", n)
		}
		requireRemoteStreamError(t, "Read after reset Peek", err, 7)
		if got := recorder.snapshot(); len(got) != 1 {
			t.Fatalf("FIN frame PutBack count after Read = %d, want 1", len(got))
		}
	})

	t.Run("Peek after no read, reliable equal final 800", func(t *testing.T) {
		stream, _, _, _, payload := newFINFrameForLifecycleTest(t, 800)
		if n, err := stream.Peek(make([]byte, 1)); n != 1 || err != nil {
			t.Fatalf("preload Peek: n=%d err=%v, want 1 nil", n, err)
		}
		if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 800), now); err != nil {
			t.Fatalf("RESET_STREAM_AT: %v", err)
		}
		buf := make([]byte, 4096)
		n, err := stream.Peek(buf)
		if err == io.EOF {
			t.Fatalf("Peek after RESET_STREAM_AT (reliable 800): n=%d err=io.EOF, want remote *StreamError code 7", n)
		}
		if n != 800 || !bytes.Equal(buf[:n], payload) {
			t.Fatalf("Peek after RESET_STREAM_AT reliable 800: n=%d, want 800", n)
		}
		requireRemoteStreamError(t, "Peek after RESET_STREAM_AT reliable 800", err, 7)
	})

	t.Run("Peek request crossing reliable size inside current frame", func(t *testing.T) {
		stream, _, _, _, payload := newFINFrameForLifecycleTest(t, 800)
		if n, err := stream.Peek(make([]byte, 1)); n != 1 || err != nil {
			t.Fatalf("preload Peek: n=%d err=%v, want 1 nil", n, err)
		}
		if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 500), now); err != nil {
			t.Fatalf("RESET_STREAM_AT: %v", err)
		}
		buf := make([]byte, 600)
		n, err := stream.Peek(buf)
		if n != 500 || !bytes.Equal(buf[:n], payload[:500]) {
			t.Fatalf("cross-boundary Peek: n=%d, want 500 reliable prefix bytes", n)
		}
		requireRemoteStreamError(t, "cross-boundary Peek", err, 7)
		// A Peek that exactly covers the remaining reliable prefix does not
		// extend beyond it and therefore reports no error yet.
		exact := make([]byte, 500)
		n, err = stream.Peek(exact)
		if n != 500 || err != nil {
			t.Fatalf("exact reliable-boundary Peek: n=%d err=%v (%T), want 500 nil", n, err, err)
		}
		// One byte more crosses the boundary and must report the reset error.
		over := make([]byte, 501)
		n, err = stream.Peek(over)
		if n != 500 {
			t.Fatalf("boundary+1 Peek: n=%d, want 500", n)
		}
		requireRemoteStreamError(t, "boundary+1 Peek", err, 7)
	})
}

// TestReceiveStreamResetAfterFINDequeuedRepeatedLowering lowers the reliable
// size after the FIN frame was dequeued. Every new smaller reliable size must
// replace the previous boundary (never increase), Peek must stop exactly at
// the current boundary, and reaching 0 must release the frame exactly once.
func TestReceiveStreamResetAfterFINDequeuedRepeatedLowering(t *testing.T) {
	now := monotime.Now()
	stream, sender, frame, recorder, _ := newFINFrameForLifecycleTest(t, 800)
	if n, err := stream.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Fatalf("preload Read: n=%d err=%v, want 1 nil", n, err)
	}
	if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 500), now); err != nil {
		t.Fatalf("first RESET_STREAM_AT: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := stream.Peek(buf)
	if n != 499 {
		t.Fatalf("Peek after reliable 500 with readPos 1: n=%d, want 499", n)
	}
	firstErr := requireRemoteStreamError(t, "Peek at reliable 500", err, 7)

	if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 300), now); err != nil {
		t.Fatalf("lowering RESET_STREAM_AT to 300: %v", err)
	}
	n, err = stream.Peek(buf)
	if n != 299 {
		t.Fatalf("Peek after lowered reliable 300: n=%d, want 299", n)
	}
	if err != firstErr {
		t.Fatalf("Peek error after lowering = %v, want same remote error %v", err, firstErr)
	}
	// A higher reliable size in a reordered/spurious frame must be ignored.
	if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 700), now); err != nil {
		t.Fatalf("raising RESET_STREAM_AT: %v", err)
	}
	n, err = stream.Peek(buf)
	if n != 299 || err != firstErr {
		t.Fatalf("Peek after rejected increase: n=%d err=%v, want 299 %v", n, err, firstErr)
	}
	if got := recorder.snapshot(); len(got) != 0 {
		t.Fatalf("reliable prefix was released before it became effective: PutBack=%d", len(got))
	}

	if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 0), now); err != nil {
		t.Fatalf("lowering RESET_STREAM_AT to 0: %v", err)
	}
	if got := recorder.snapshot(); len(got) != 1 || got[0] != frame {
		t.Fatalf("lowering reliable size to 0 returned %d frames, want FIN frame once", len(got))
	}
	if n, err := stream.Peek(buf); n != 0 || err != firstErr {
		t.Fatalf("Peek after reliable size 0: n=%d err=%v, want 0 %v", n, err, firstErr)
	}
	if n, err := stream.Read(buf); n != 0 || err != firstErr {
		t.Fatalf("Read after reliable size 0: n=%d err=%v, want 0 %v", n, err, firstErr)
	}
	if got := recorder.snapshot(); len(got) != 1 {
		t.Fatalf("FIN frame PutBack count after terminal reset = %d, want 1", len(got))
	}
	controlFrames, completed, _ := sender.snapshot()
	if controlFrames != 0 || completed != 1 {
		t.Fatalf("after terminal lowered reset: controlFrames=%d completed=%d, want 0 and 1", controlFrames, completed)
	}
}

// TestReceiveStreamResetAtOrBelowReadPosAfterFINDequeued covers a reset that
// arrives after the FIN frame became current and whose reliable size is
// already reached (equal or below readPos). Cancellation is immediately
// effective: no EOF, no further bytes, and the frame is returned once.
func TestReceiveStreamResetAtOrBelowReadPosAfterFINDequeued(t *testing.T) {
	now := monotime.Now()
	for _, tc := range []struct {
		name     string
		readN    int
		reliable protocol.ByteCount
	}{
		{name: "reliable below readPos", readN: 450, reliable: 400},
		{name: "reliable equal readPos", readN: 500, reliable: 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream, _, frame, recorder, _ := newFINFrameForLifecycleTest(t, 800)
			if n, err := stream.Read(make([]byte, tc.readN)); n != tc.readN || err != nil {
				t.Fatalf("preload Read: n=%d err=%v, want %d nil", n, err, tc.readN)
			}
			if err := stream.handleResetStreamFrame(resetStreamFrame800(7, tc.reliable), now); err != nil {
				t.Fatalf("RESET_STREAM_AT: %v", err)
			}
			if got := recorder.snapshot(); len(got) != 1 || got[0] != frame {
				t.Fatalf("immediately effective reset returned %d frames, want FIN frame once", len(got))
			}
			n, err := stream.Read(make([]byte, 4096))
			if n != 0 {
				t.Fatalf("Read after immediately effective reset: n=%d, want 0", n)
			}
			requireRemoteStreamError(t, "Read after immediately effective reset", err, 7)
			if n, err := stream.Peek(make([]byte, 16)); n != 0 || err == nil || err == io.EOF {
				t.Fatalf("Peek after immediately effective reset: n=%d err=%v, want remote error", n, err)
			}
			if got := recorder.snapshot(); len(got) != 1 {
				t.Fatalf("FIN frame PutBack count after repeated terminal calls = %d, want 1", len(got))
			}
		})
	}

	t.Run("reliable 0 after Peek dequeued the FIN frame", func(t *testing.T) {
		stream, _, frame, recorder, _ := newFINFrameForLifecycleTest(t, 800)
		if n, err := stream.Peek(make([]byte, 1)); n != 1 || err != nil {
			t.Fatalf("preload Peek: n=%d err=%v, want 1 nil", n, err)
		}
		if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 0), now); err != nil {
			t.Fatalf("RESET_STREAM_AT: %v", err)
		}
		if got := recorder.snapshot(); len(got) != 1 || got[0] != frame {
			t.Fatalf("effective reset returned %d frames, want FIN frame once", len(got))
		}
		if n, err := stream.Peek(make([]byte, 16)); n != 0 || err == nil || err == io.EOF {
			t.Fatalf("Peek after reliable 0: n=%d err=%v, want remote error", n, err)
		}
		if n, err := stream.Read(make([]byte, 16)); n != 0 || err == nil || err == io.EOF {
			t.Fatalf("Read after reliable 0: n=%d err=%v, want remote error", n, err)
		}
		if got := recorder.snapshot(); len(got) != 1 {
			t.Fatalf("FIN frame PutBack count after reliable 0 = %d, want 1", len(got))
		}
	})
}

// TestReceiveStreamTerminalResultAfterResetOrShutdown checks that a delivered
// EOF stays EOF when a reset arrives later, and that a delivered remote
// cancel error is not masked by a later shutdown.
func TestReceiveStreamTerminalResultAfterResetOrShutdown(t *testing.T) {
	now := monotime.Now()

	t.Run("reset after EOF delivered keeps EOF", func(t *testing.T) {
		stream, sender, _, recorder, _ := newFINFrameForLifecycleTest(t, 800)
		if n, err := stream.Read(make([]byte, 800)); n != 800 || err != io.EOF {
			t.Fatalf("initial Read: n=%d err=%v, want 800 io.EOF", n, err)
		}
		if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 500), now); err != nil {
			t.Fatalf("RESET_STREAM_AT after EOF: %v", err)
		}
		if n, err := stream.Read(make([]byte, 16)); n != 0 || err != io.EOF {
			t.Fatalf("Read after late RESET_STREAM_AT: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
		}
		if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != io.EOF {
			t.Fatalf("Peek after late RESET_STREAM_AT: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
		}
		if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 0), now); err != nil {
			t.Fatalf("lowering RESET_STREAM_AT after EOF: %v", err)
		}
		stream.CancelRead(9)
		if n, err := stream.Read(make([]byte, 16)); n != 0 || err != io.EOF {
			t.Fatalf("Read after EOF + late resets + CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
		}
		if got := recorder.snapshot(); len(got) != 1 {
			t.Fatalf("FIN frame PutBack count after EOF + late resets = %d, want 1", len(got))
		}
		controlFrames, completed, _ := sender.snapshot()
		if controlFrames != 0 || completed != 1 {
			t.Fatalf("after EOF + late resets: controlFrames=%d completed=%d, want 0 and 1", controlFrames, completed)
		}
	})

	t.Run("shutdown after delivered remote error keeps remote error", func(t *testing.T) {
		stream, _, _, recorder, _ := newFINFrameForLifecycleTest(t, 800)
		if n, err := stream.Read(make([]byte, 1)); n != 1 || err != nil {
			t.Fatalf("preload Read: n=%d err=%v, want 1 nil", n, err)
		}
		if err := stream.handleResetStreamFrame(resetStreamFrame800(7, 500), now); err != nil {
			t.Fatalf("RESET_STREAM_AT: %v", err)
		}
		n, err := stream.Read(make([]byte, 4096))
		if n != 799 {
			t.Fatalf("Read after reset: n=%d, want 799", n)
		}
		remoteErr := requireRemoteStreamError(t, "Read after reset", err, 7)
		stream.closeForShutdown(errors.New("shutdown after remote error"))
		if n, err := stream.Read(make([]byte, 16)); n != 0 || err != remoteErr {
			t.Fatalf("Read after shutdown: n=%d err=%v, want 0 %v", n, err, remoteErr)
		}
		if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != remoteErr {
			t.Fatalf("Peek after shutdown: n=%d err=%v, want 0 %v", n, err, remoteErr)
		}
		if got := recorder.snapshot(); len(got) != 1 {
			t.Fatalf("FIN frame PutBack count after reset error + shutdown = %d, want 1", len(got))
		}
	})
}

// TestReceiveStreamResetAfterFINDequeueWaitsForReliablePrefixGap has a FIN
// frame (and its cached currentFrameIsLast) already dequeued, but the reliable
// prefix announced by the late RESET_STREAM_AT is not contiguous yet. Peek
// must block for the missing reliable bytes instead of returning EOF or
// erroring early, then deliver exactly the reliable prefix with the remote
// error. The subsequent Read delivers the same prefix and releases every
// frame exactly once.
func TestReceiveStreamResetAfterFINDequeueWaitsForReliablePrefixGap(t *testing.T) {
	now := monotime.Now()
	stream, sender := newFINLifecycleReceiveStream()
	first := newPooledStreamFrameForOwnershipTest(800)
	first.Offset = 0
	first.Fin = false
	for i := range first.Data {
		first.Data[i] = byte(i)
	}
	last := newPooledStreamFrameForOwnershipTest(800)
	last.Offset = 1000
	last.Fin = true
	for i := range last.Data {
		last.Data[i] = byte(0x80 + i)
	}
	recorder := observeFramePutBacks(t)
	if err := stream.handleStreamFrameImpl(first, now); err != nil {
		t.Fatalf("queue first frame: %v", err)
	}
	if err := stream.handleStreamFrameImpl(last, now); err != nil {
		t.Fatalf("queue FIN frame: %v", err)
	}
	if n, err := stream.Peek(make([]byte, 1)); n != 1 || err != nil {
		t.Fatalf("preload Peek: n=%d err=%v, want 1 nil", n, err)
	}
	if err := stream.handleResetStreamFrame(&wire.ResetStreamFrame{
		StreamID: 0, ErrorCode: 7, FinalSize: 1800, ReliableSize: 1000,
	}, now); err != nil {
		t.Fatalf("RESET_STREAM_AT: %v", err)
	}
	resultCh := make(chan readCallResult, 1)
	go func() {
		n, err := stream.Peek(make([]byte, 4096))
		resultCh <- readCallResult{n: n, err: err}
	}()
	waitForBlockedRead(t, stream)
	if got := recorder.snapshot(); len(got) != 0 {
		t.Fatalf("reliable prefix was released before it was delivered: PutBack=%d", len(got))
	}

	missing := wire.GetStreamFrame()
	missing.StreamID = 0
	missing.Offset = 800
	missing.Data = missing.Data[:200]
	for i := range missing.Data {
		missing.Data[i] = byte(0x40 + i)
	}
	missing.Fin = false
	missing.DataLenPresent = true
	// Use the locked wrapper: Peek is running on another goroutine.
	if err := stream.handleStreamFrame(missing, now); err != nil {
		t.Fatalf("queue missing reliable bytes: %v", err)
	}
	var result readCallResult
	select {
	case result = <-resultCh:
	case <-time.After(5 * time.Second):
		t.Fatal("blocked Peek for reliable prefix was not woken up")
	}
	if result.n != 1000 {
		t.Fatalf("Peek after reliable prefix gap resolved: n=%d, want 1000", result.n)
	}
	wantPrefix := append(append([]byte(nil), first.Data...), missing.Data...)
	requireRemoteStreamError(t, "Peek after reliable prefix gap resolved", result.err, 7)
	// The short missing frame was right-sized by the frame sorter, which
	// returns its pooled buffer immediately; the two larger frames stay owned.
	if got := recorder.snapshot(); len(got) != 1 || got[0] != missing {
		t.Fatalf("after filling the gap: PutBack=%d, want the right-sized missing frame once", len(got))
	}

	readBuf := make([]byte, 4096)
	n, err := stream.Read(readBuf)
	if n != 1000 || !bytes.Equal(readBuf[:n], wantPrefix) {
		t.Fatalf("Read after reliable prefix gap resolved: n=%d, want the 1000-byte reliable prefix", n)
	}
	requireRemoteStreamError(t, "Read after reliable prefix gap resolved", err, 7)
	if got := recorder.snapshot(); len(got) != 3 ||
		countReturnedFrame(got, first) != 1 || countReturnedFrame(got, missing) != 1 || countReturnedFrame(got, last) != 1 {
		t.Fatalf("PutBack after reliable prefix Read = %d frames (first=%d missing=%d last=%d), want each exactly once",
			len(got), countReturnedFrame(got, first), countReturnedFrame(got, missing), countReturnedFrame(got, last))
	}
	if stream.frameQueue.HasMoreData() {
		t.Fatal("frames remained queued after the reliable prefix was delivered")
	}
	controlFrames, completed, _ := sender.snapshot()
	if controlFrames != 0 || completed != 1 {
		t.Fatalf("after reliable prefix gap Read: controlFrames=%d completed=%d, want 0 and 1", controlFrames, completed)
	}
}
