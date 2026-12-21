package quic

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

// TestReceiveStreamPartialFINThenCancelReadAndPeekReturnSameStreamError
// strengthens the e8638301 regression through the public API: after a partial
// FIN read, CancelRead releases the FIN frame once, queues STOP_SENDING once
// and both Read and Peek report the same local *StreamError. Repeated
// CancelRead stays a no-op and the flow controller credit is abandoned once.
func TestReceiveStreamPartialFINThenCancelReadAndPeekReturnSameStreamError(t *testing.T) {
	stream, frame := partiallyReadFINStreamForOwnershipTest(t)
	sender := &finLifecycleTestSender{}
	stream.sender = sender
	recorder := observeFramePutBacks(t)

	stream.CancelRead(1)
	if got := recorder.snapshot(); len(got) != 1 || got[0] != frame {
		t.Fatalf("CancelRead returned %d frames, want the current FIN frame exactly once", len(got))
	}
	stream.mutex.Lock()
	cancelErr := stream.cancelErr
	stream.mutex.Unlock()
	if cancelErr == nil || cancelErr.Remote || cancelErr.ErrorCode != 1 || cancelErr.StreamID != 0 {
		t.Fatalf("cancelErr after partial FIN + CancelRead = %#v, want local StreamError code 1 on stream 0", cancelErr)
	}
	controlFrames, completed, _ := sender.snapshot()
	if controlFrames != 1 || completed != 1 {
		t.Fatalf("after partial FIN + CancelRead: controlFrames=%d completed=%d, want 1 and 1", controlFrames, completed)
	}

	n, err := stream.Read(make([]byte, 32))
	if n != 0 || err != cancelErr {
		t.Fatalf("Read after partial FIN + CancelRead: n=%d err=%v, want 0 %v", n, err, cancelErr)
	}
	requireUsableReadError(t, "Read after partial FIN + CancelRead", err)
	var streamErr *StreamError
	if !errors.As(err, &streamErr) || streamErr == nil || streamErr.Remote || streamErr.ErrorCode != 1 {
		t.Fatalf("Read error = %v (%T), want local *StreamError code 1", err, err)
	}
	n, peekErr := stream.Peek(make([]byte, 32))
	if n != 0 || peekErr != cancelErr {
		t.Fatalf("Peek after partial FIN + CancelRead: n=%d err=%v, want 0 %v", n, peekErr, cancelErr)
	}
	requireUsableReadError(t, "Peek after partial FIN + CancelRead", peekErr)

	stream.CancelRead(2)
	if n, err := stream.Read(make([]byte, 32)); n != 0 || err != cancelErr {
		t.Fatalf("Read after repeated CancelRead: n=%d err=%v, want 0 %v", n, err, cancelErr)
	}
	if n, err := stream.Peek(make([]byte, 32)); n != 0 || err != cancelErr {
		t.Fatalf("Peek after repeated CancelRead: n=%d err=%v, want 0 %v", n, err, cancelErr)
	}
	if got := recorder.snapshot(); len(got) != 1 {
		t.Fatalf("pooled STREAM frame PutBack count = %d after repeated cancel/read/peek, want 1", len(got))
	}
	controlFrames, completed, _ = sender.snapshot()
	if controlFrames != 1 || completed != 1 {
		t.Fatalf("after repeated CancelRead: controlFrames=%d completed=%d, want 1 and 1", controlFrames, completed)
	}
	fc := stream.flowController
	fc.mutex.Lock()
	bytesRead, highestReceived := fc.bytesRead, fc.highestReceived
	fc.mutex.Unlock()
	if bytesRead != highestReceived {
		t.Fatalf("flow controller credit after abandon: bytesRead=%d highestReceived=%d, want equal and released once", bytesRead, highestReceived)
	}
}

// TestReceiveStreamReliablePrefixThenCancelAndPeekStayRemoteError reads the
// reliable prefix of a RESET_STREAM_AT. Once the prefix is fully consumed the
// remote StreamError is returned with the bytes that were read; queued frames
// beyond the prefix are returned exactly once and further calls (including
// CancelRead and Peek) keep the same remote error.
func TestReceiveStreamReliablePrefixThenCancelAndPeekStayRemoteError(t *testing.T) {
	now := monotime.Now()
	stream, sender := newFINLifecycleReceiveStream()
	first := newPooledStreamFrameForOwnershipTest(800)
	first.Offset = 0
	first.Fin = false
	firstPayload := append([]byte(nil), first.Data...)
	second := newPooledStreamFrameForOwnershipTest(800)
	second.Offset = 1000
	second.Fin = false
	if err := stream.handleStreamFrameImpl(first, now); err != nil {
		t.Fatalf("queue first frame: %v", err)
	}
	if err := stream.handleStreamFrameImpl(second, now); err != nil {
		t.Fatalf("queue second frame: %v", err)
	}
	recorder := observeFramePutBacks(t)
	if err := stream.handleResetStreamFrame(&wire.ResetStreamFrame{
		StreamID: 0, ErrorCode: 7, FinalSize: 2800, ReliableSize: 800,
	}, now); err != nil {
		t.Fatalf("RESET_STREAM_AT: %v", err)
	}
	if got := recorder.snapshot(); len(got) != 0 {
		t.Fatalf("RESET_STREAM_AT released %d frames before the reliable prefix was read", len(got))
	}
	stream.mutex.Lock()
	remoteErr := stream.cancelErr
	stream.mutex.Unlock()
	if remoteErr == nil || !remoteErr.Remote || remoteErr.ErrorCode != 7 {
		t.Fatalf("cancelErr after RESET_STREAM_AT = %#v, want remote StreamError code 7", remoteErr)
	}

	buf := make([]byte, 800)
	n, err := stream.Read(buf)
	if n != 800 || err != remoteErr {
		t.Fatalf("Read of reliable prefix: n=%d err=%v, want 800 %v", n, err, remoteErr)
	}
	if !bytes.Equal(buf[:n], firstPayload) {
		t.Fatal("reliable prefix differs from the queued frame payload")
	}
	got := recorder.snapshot()
	if len(got) != 2 || countReturnedFrame(got, first) != 1 || countReturnedFrame(got, second) != 1 {
		t.Fatalf("PutBack after reliable prefix: %d frames (first=%d second=%d), want exactly once each", len(got), countReturnedFrame(got, first), countReturnedFrame(got, second))
	}
	if stream.frameQueue.HasMoreData() {
		t.Fatal("queued frames survived the reliable prefix read")
	}
	if n, err := stream.Read(make([]byte, 16)); n != 0 || err != remoteErr {
		t.Fatalf("Read after reliable prefix: n=%d err=%v, want 0 %v", n, err, remoteErr)
	}
	if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != remoteErr {
		t.Fatalf("Peek after reliable prefix: n=%d err=%v, want 0 %v", n, err, remoteErr)
	}
	stream.CancelRead(9)
	if n, err := stream.Read(make([]byte, 16)); n != 0 || err != remoteErr {
		t.Fatalf("Read after CancelRead following remote error: n=%d err=%v, want 0 %v", n, err, remoteErr)
	}
	if got := recorder.snapshot(); len(got) != 2 {
		t.Fatalf("pooled STREAM frame PutBack count = %d after repeated terminal calls, want 2", len(got))
	}
	controlFrames, completed, _ := sender.snapshot()
	if controlFrames != 0 {
		t.Fatalf("CancelRead after remote StreamError queued %d control frames, want 0", controlFrames)
	}
	if completed != 1 {
		t.Fatalf("onStreamCompleted calls = %d, want 1", completed)
	}
	fc := stream.flowController
	fc.mutex.Lock()
	bytesRead, highestReceived := fc.bytesRead, fc.highestReceived
	fc.mutex.Unlock()
	if bytesRead != highestReceived {
		t.Fatalf("flow controller credit after reliable reset: bytesRead=%d highestReceived=%d, want equal", bytesRead, highestReceived)
	}
}

// TestReceiveStreamResetAfterEOFReadKeepsEOF covers a reset arriving after
// the application already consumed the complete FIN. The read result was
// already delivered and must stay io.EOF instead of being rewritten to a
// StreamError.
func TestReceiveStreamResetAfterEOFReadKeepsEOF(t *testing.T) {
	stream, sender, _, recorder, _ := newFINFrameForLifecycleTest(t, 800)
	if n, err := stream.Read(make([]byte, 800)); n != 800 || err != io.EOF {
		t.Fatalf("initial Read: n=%d err=%v, want 800 io.EOF", n, err)
	}
	if err := stream.handleResetStreamFrame(&wire.ResetStreamFrame{
		StreamID: 0, ErrorCode: 7, FinalSize: 800, ReliableSize: 0,
	}, monotime.Now()); err != nil {
		t.Fatalf("RESET_STREAM after EOF read: %v", err)
	}
	if n, err := stream.Read(make([]byte, 16)); n != 0 || err != io.EOF {
		t.Fatalf("Read after RESET_STREAM following EOF: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
	}
	if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != io.EOF {
		t.Fatalf("Peek after RESET_STREAM following EOF: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
	}
	stream.CancelRead(9)
	if n, err := stream.Read(make([]byte, 16)); n != 0 || err != io.EOF {
		t.Fatalf("Read after CancelRead following EOF+RESET: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
	}
	if got := recorder.snapshot(); len(got) != 1 {
		t.Fatalf("pooled STREAM frame PutBack count = %d after EOF+RESET+CancelRead, want 1", len(got))
	}
	controlFrames, completed, _ := sender.snapshot()
	if controlFrames != 0 || completed != 1 {
		t.Fatalf("after EOF+RESET+CancelRead: controlFrames=%d completed=%d, want 0 and 1", controlFrames, completed)
	}
}

// TestReceiveStreamLateFrameAfterTerminalReadIsReturnedOnce feeds a late
// duplicate STREAM frame after EOF was read and CancelRead was a no-op. The
// frame must be returned to the pool exactly once and never queued again.
func TestReceiveStreamLateFrameAfterTerminalReadIsReturnedOnce(t *testing.T) {
	stream, _, _, recorder, _ := newFINFrameForLifecycleTest(t, 800)
	if n, err := stream.Read(make([]byte, 800)); n != 800 || err != io.EOF {
		t.Fatalf("initial Read: n=%d err=%v, want 800 io.EOF", n, err)
	}
	stream.CancelRead(1)
	late := newPooledStreamFrameForOwnershipTest(800)
	late.Offset = 0
	if err := stream.handleStreamFrameImpl(late, monotime.Now()); err != nil {
		t.Fatalf("late STREAM frame after terminal read: %v", err)
	}
	got := recorder.snapshot()
	if len(got) != 2 || got[1] != late {
		t.Fatalf("late STREAM frame PutBack count = %d, want the late frame returned exactly once", len(got))
	}
	if stream.frameQueue.HasMoreData() {
		t.Fatal("late STREAM frame was queued after the terminal read")
	}
	if n, err := stream.Read(make([]byte, 16)); n != 0 || err != io.EOF {
		t.Fatalf("Read after late frame: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
	}
	if got := recorder.snapshot(); len(got) != 2 {
		t.Fatalf("pooled STREAM frame PutBack count = %d after late frame read, want 2", len(got))
	}
}

// TestReceiveStreamPeekEOFDoesNotConsumeData cancels after a Peek observed
// EOF without consuming the data. Peek only looks ahead: the bytes are still
// readable and CancelRead before Read consumed them must still cancel the
// stream with a local StreamError (the documented no-op only follows Read
// returning io.EOF).
func TestReceiveStreamPeekEOFDoesNotConsumeData(t *testing.T) {
	stream, sender, frame, recorder, payload := newFINFrameForLifecycleTest(t, 800)
	peeked := make([]byte, 4096)
	n, err := stream.Peek(peeked)
	if n != 800 || err != io.EOF {
		t.Fatalf("Peek of complete FIN frame: n=%d err=%v, want 800 io.EOF", n, err)
	}
	if !bytes.Equal(peeked[:n], payload) {
		t.Fatal("Peek payload differs from queued data")
	}
	if got := recorder.snapshot(); len(got) != 0 {
		t.Fatalf("Peek consumed the frame: PutBack count = %d, want 0", len(got))
	}
	one := make([]byte, 1)
	if n, err := stream.Read(one); n != 1 || err != nil {
		t.Fatalf("Read one byte after Peek EOF: n=%d err=%v, want 1 nil", n, err)
	}
	if one[0] != payload[0] {
		t.Fatalf("first byte after Peek = %d, want %d", one[0], payload[0])
	}
	stream.CancelRead(7)
	if got := recorder.snapshot(); len(got) != 1 || got[0] != frame {
		t.Fatalf("CancelRead after partial consumption returned %d frames, want the FIN frame once", len(got))
	}
	_, err = stream.Read(make([]byte, 16))
	requireUsableReadError(t, "Read after CancelRead following Peek EOF", err)
	var streamErr *StreamError
	if !errors.As(err, &streamErr) || streamErr == nil || streamErr.Remote || streamErr.ErrorCode != 7 {
		t.Fatalf("Read error after Peek EOF + CancelRead = %v (%T), want local *StreamError code 7", err, err)
	}
	if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != streamErr {
		t.Fatalf("Peek after Peek EOF + CancelRead: n=%d err=%v, want 0 %v", n, err, streamErr)
	}
	controlFrames, _, _ := sender.snapshot()
	if controlFrames != 1 {
		t.Fatalf("CancelRead after Peek EOF queued %d control frames, want 1", controlFrames)
	}
}

// TestReceiveStreamChunkedFINReads covers continuous reading across several
// STREAM frames: one chunked read loop receives all bytes, the FIN frame is
// returned exactly once, EOF is reported once and later CancelRead/Read/Peek
// keep that EOF. The trailing-empty-FIN case also covers a data frame whose
// FIN arrives in a separate zero-length STREAM frame.
func TestReceiveStreamChunkedFINReads(t *testing.T) {
	t.Run("three frames with small reads", func(t *testing.T) {
		now := monotime.Now()
		stream, sender := newFINLifecycleReceiveStream()
		var (
			frames  []*wire.StreamFrame
			payload []byte
		)
		for i, size := range []int{300, 250, 200} {
			frame := newPooledStreamFrameForOwnershipTest(size)
			frame.Offset = protocol.ByteCount(len(payload))
			frame.Fin = i == 2
			for j := range frame.Data {
				frame.Data[j] = byte(i*100 + j)
			}
			payload = append(payload, frame.Data...)
			frames = append(frames, frame)
		}
		recorder := observeFramePutBacks(t)
		for _, frame := range frames {
			if err := stream.handleStreamFrameImpl(frame, now); err != nil {
				t.Fatalf("queue frame at offset %d: %v", frame.Offset, err)
			}
		}
		var got []byte
		readCalls := 0
		var finalErr error
		buf := make([]byte, 7)
		for finalErr == nil {
			n, err := stream.Read(buf)
			readCalls++
			got = append(got, buf[:n]...)
			if err != nil {
				finalErr = err
				break
			}
			if readCalls > 1000 {
				t.Fatal("chunked FIN read did not terminate")
			}
		}
		if finalErr != io.EOF {
			t.Fatalf("chunked FIN final error = %v (%T), want io.EOF", finalErr, finalErr)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("chunked FIN read %d bytes that differ from the %d queued bytes", len(got), len(payload))
		}
		allPutBack := recorder.snapshot()
		if len(allPutBack) != len(frames) {
			t.Fatalf("chunked FIN PutBack count = %d, want %d (one per frame)", len(allPutBack), len(frames))
		}
		for i, frame := range frames {
			if countReturnedFrame(allPutBack, frame) != 1 {
				t.Fatalf("frame %d was returned %d times after chunked FIN read, want 1", i, countReturnedFrame(allPutBack, frame))
			}
		}
		stream.CancelRead(1)
		if n, err := stream.Read(make([]byte, 8)); n != 0 || err != io.EOF {
			t.Fatalf("Read after chunked FIN + CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
		}
		if n, err := stream.Peek(make([]byte, 8)); n != 0 || err != io.EOF {
			t.Fatalf("Peek after chunked FIN + CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
		}
		if gotAfter := recorder.snapshot(); len(gotAfter) != len(frames) {
			t.Fatalf("chunked FIN PutBack count changed to %d after terminal calls", len(gotAfter))
		}
		controlFrames, completed, _ := sender.snapshot()
		if controlFrames != 0 || completed != 1 {
			t.Fatalf("after chunked FIN + CancelRead: controlFrames=%d completed=%d, want 0 and 1", controlFrames, completed)
		}
	})

	t.Run("data frame followed by trailing empty FIN", func(t *testing.T) {
		now := monotime.Now()
		stream, sender := newFINLifecycleReceiveStream()
		data := newPooledStreamFrameForOwnershipTest(800)
		data.Offset = 0
		data.Fin = false
		fin := wire.GetStreamFrame()
		fin.StreamID = 0
		fin.Offset = 800
		fin.Fin = true
		fin.DataLenPresent = true
		fin.Data = fin.Data[:0]
		dataPayload := append([]byte(nil), data.Data...)
		recorder := observeFramePutBacks(t)
		if err := stream.handleStreamFrameImpl(data, now); err != nil {
			t.Fatalf("queue data frame: %v", err)
		}
		if err := stream.handleStreamFrameImpl(fin, now); err != nil {
			t.Fatalf("queue trailing empty FIN: %v", err)
		}
		// The empty FIN owns no queued payload and is returned immediately.
		if got := recorder.snapshot(); len(got) != 1 || got[0] != fin {
			t.Fatalf("trailing empty FIN PutBack count = %d, want exactly 1 for the FIN frame", len(got))
		}
		buf := make([]byte, 1024)
		n, err := stream.Read(buf)
		if n != 800 || err != io.EOF {
			t.Fatalf("Read of data+trailing empty FIN: n=%d err=%v (%T), want 800 io.EOF", n, err, err)
		}
		if !bytes.Equal(buf[:n], dataPayload) {
			t.Fatal("data+trailing empty FIN payload differs from queued data")
		}
		if got := recorder.snapshot(); len(got) != 2 || got[1] != data {
			t.Fatalf("data+trailing empty FIN PutBack count = %d, want the data frame returned once after read", len(got))
		}
		stream.CancelRead(1)
		if n, err := stream.Read(make([]byte, 8)); n != 0 || err != io.EOF {
			t.Fatalf("Read after data+trailing empty FIN + CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
		}
		if n, err := stream.Peek(make([]byte, 8)); n != 0 || err != io.EOF {
			t.Fatalf("Peek after data+trailing empty FIN + CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, err, err)
		}
		controlFrames, completed, _ := sender.snapshot()
		if controlFrames != 0 || completed != 1 {
			t.Fatalf("after trailing empty FIN + CancelRead: controlFrames=%d completed=%d, want 0 and 1", controlFrames, completed)
		}
	})
}

// readCallResult carries the outcome of a blocking Read/Peek invoked on
// another goroutine.
type readCallResult struct {
	n   int
	err error
}

// waitForBlockedRead waits until Read or Peek holds the stream's readOnce
// token. Both calls acquire it on entry and release it only on return, so an
// occupied token means the call is inside readImpl/peekImpl and blocked.
func waitForBlockedRead(t *testing.T, stream *ReceiveStream) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case stream.readOnce <- struct{}{}:
			<-stream.readOnce
			if time.Now().After(deadline) {
				t.Fatal("Read/Peek never started")
			}
			time.Sleep(time.Millisecond)
		default:
			return
		}
	}
}

// TestReceiveStreamBlockedReadAndPeekUnblock covers a blocked reader that is
// unregistered by CancelRead, closeForShutdown, and by a repeated
// RESET_STREAM_AT that lowers the reliable size. Every path must wake with
// the correct valid error (never a typed nil) and keep it stable afterwards.
func TestReceiveStreamBlockedReadAndPeekUnblock(t *testing.T) {
	type runner func(t *testing.T, stream *ReceiveStream, resultCh chan<- readCallResult)
	startRead := func(t *testing.T, stream *ReceiveStream, resultCh chan<- readCallResult) {
		go func() {
			n, err := stream.Read(make([]byte, 16))
			resultCh <- readCallResult{n: n, err: err}
		}()
	}
	startPeek := func(t *testing.T, stream *ReceiveStream, resultCh chan<- readCallResult) {
		go func() {
			n, err := stream.Peek(make([]byte, 16))
			resultCh <- readCallResult{n: n, err: err}
		}()
	}
	waitResult := func(t *testing.T, resultCh <-chan readCallResult) readCallResult {
		t.Helper()
		select {
		case result := <-resultCh:
			return result
		case <-time.After(5 * time.Second):
			t.Fatal("blocked Read/Peek was not unblocked")
			return readCallResult{}
		}
	}

	t.Run("CancelRead wakes blocked Read", func(t *testing.T) {
		stream, sender := newFINLifecycleReceiveStream()
		resultCh := make(chan readCallResult, 1)
		startRead(t, stream, resultCh)
		waitForBlockedRead(t, stream)
		stream.CancelRead(7)
		result := waitResult(t, resultCh)
		requireUsableReadError(t, "blocked Read after CancelRead", result.err)
		if result.n != 0 {
			t.Fatalf("blocked Read after CancelRead returned n=%d, want 0", result.n)
		}
		var streamErr *StreamError
		if !errors.As(result.err, &streamErr) || streamErr == nil || streamErr.Remote || streamErr.ErrorCode != 7 {
			t.Fatalf("blocked Read error = %v (%T), want local *StreamError code 7", result.err, result.err)
		}
		if n, err := stream.Read(make([]byte, 16)); n != 0 || err != result.err {
			t.Fatalf("Read after woken cancellation: n=%d err=%v, want 0 %v", n, err, result.err)
		}
		if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != result.err {
			t.Fatalf("Peek after woken cancellation: n=%d err=%v, want 0 %v", n, err, result.err)
		}
		controlFrames, _, _ := sender.snapshot()
		if controlFrames != 1 {
			t.Fatalf("CancelRead queued %d control frames, want 1", controlFrames)
		}
	})

	t.Run("CancelRead wakes blocked Peek", func(t *testing.T) {
		stream, _ := newFINLifecycleReceiveStream()
		resultCh := make(chan readCallResult, 1)
		startPeek(t, stream, resultCh)
		waitForBlockedRead(t, stream)
		stream.CancelRead(8)
		result := waitResult(t, resultCh)
		requireUsableReadError(t, "blocked Peek after CancelRead", result.err)
		var streamErr *StreamError
		if result.n != 0 || !errors.As(result.err, &streamErr) || streamErr == nil || streamErr.Remote || streamErr.ErrorCode != 8 {
			t.Fatalf("blocked Peek after CancelRead: n=%d err=%v (%T), want 0 local *StreamError code 8", result.n, result.err, result.err)
		}
		if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != result.err {
			t.Fatalf("repeated Peek after canceled blocked Peek: n=%d err=%v, want 0 %v", n, err, result.err)
		}
	})

	t.Run("closeForShutdown wakes blocked Read and Peek", func(t *testing.T) {
		for _, tt := range []struct {
			name   string
			runner runner
		}{
			{name: "Read", runner: startRead},
			{name: "Peek", runner: startPeek},
		} {
			t.Run(tt.name, func(t *testing.T) {
				stream, _ := newFINLifecycleReceiveStream()
				resultCh := make(chan readCallResult, 1)
				tt.runner(t, stream, resultCh)
				waitForBlockedRead(t, stream)
				shutdownErr := errors.New("shutdown while blocked")
				stream.closeForShutdown(shutdownErr)
				result := waitResult(t, resultCh)
				if result.n != 0 || result.err != shutdownErr {
					t.Fatalf("blocked %s after closeForShutdown: n=%d err=%v, want 0 %v", tt.name, result.n, result.err, shutdownErr)
				}
				if n, err := stream.Read(make([]byte, 16)); n != 0 || err != shutdownErr {
					t.Fatalf("Read after blocked shutdown: n=%d err=%v, want 0 %v", n, err, shutdownErr)
				}
				if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != shutdownErr {
					t.Fatalf("Peek after blocked shutdown: n=%d err=%v, want 0 %v", n, err, shutdownErr)
				}
				stream.CancelRead(1) // must be a no-op after shutdown
				if n, err := stream.Read(make([]byte, 16)); n != 0 || err != shutdownErr {
					t.Fatalf("Read after CancelRead during shutdown: n=%d err=%v, want 0 %v", n, err, shutdownErr)
				}
			})
		}
	})

	t.Run("repeated RESET_STREAM_AT lowering reliable size wakes blocked reader", func(t *testing.T) {
		for _, tt := range []struct {
			name   string
			runner runner
		}{
			{name: "Read", runner: startRead},
			{name: "Peek", runner: startPeek},
		} {
			t.Run(tt.name, func(t *testing.T) {
				stream, sender := newFINLifecycleReceiveStream()
				now := monotime.Now()
				if err := stream.handleResetStreamFrame(&wire.ResetStreamFrame{
					StreamID: 0, ErrorCode: 7, FinalSize: 800, ReliableSize: 800,
				}, now); err != nil {
					t.Fatalf("first RESET_STREAM_AT: %v", err)
				}
				resultCh := make(chan readCallResult, 1)
				tt.runner(t, stream, resultCh)
				waitForBlockedRead(t, stream)
				if err := stream.handleResetStreamFrame(&wire.ResetStreamFrame{
					StreamID: 0, ErrorCode: 7, FinalSize: 800, ReliableSize: 0,
				}, now); err != nil {
					t.Fatalf("lowering RESET_STREAM_AT: %v", err)
				}
				result := waitResult(t, resultCh)
				requireUsableReadError(t, "blocked reader after lowered reliable size", result.err)
				var streamErr *StreamError
				if result.n != 0 || !errors.As(result.err, &streamErr) || streamErr == nil || !streamErr.Remote || streamErr.ErrorCode != 7 {
					t.Fatalf("blocked reader after lowered reliable size: n=%d err=%v (%T), want 0 remote *StreamError code 7", result.n, result.err, result.err)
				}
				if n, err := stream.Read(make([]byte, 16)); n != 0 || err != result.err {
					t.Fatalf("Read after lowered reliable size: n=%d err=%v, want 0 %v", n, err, result.err)
				}
				if n, err := stream.Peek(make([]byte, 16)); n != 0 || err != result.err {
					t.Fatalf("Peek after lowered reliable size: n=%d err=%v, want 0 %v", n, err, result.err)
				}
				controlFrames, completed, _ := sender.snapshot()
				if controlFrames != 0 {
					t.Fatalf("remote reset paths queued %d control frames, want 0", controlFrames)
				}
				if completed != 1 {
					t.Fatalf("onStreamCompleted calls = %d, want 1", completed)
				}
			})
		}
	})
}
