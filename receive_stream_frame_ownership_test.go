package quic

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
	"github.com/sagernet/quic-go/qlog"
)

type framePutBackRecorder struct {
	mu     sync.Mutex
	frames []*wire.StreamFrame
}

func (r *framePutBackRecorder) record(frame *wire.StreamFrame) {
	r.mu.Lock()
	r.frames = append(r.frames, frame)
	r.mu.Unlock()
}

func (r *framePutBackRecorder) snapshot() []*wire.StreamFrame {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*wire.StreamFrame(nil), r.frames...)
}

func (r *framePutBackRecorder) reset() {
	r.mu.Lock()
	r.frames = nil
	r.mu.Unlock()
}

func observeFramePutBacks(t *testing.T) *framePutBackRecorder {
	t.Helper()
	recorder := &framePutBackRecorder{}
	previous := wire.SetStreamFramePutBackHook(recorder.record)
	t.Cleanup(func() { wire.SetStreamFramePutBackHook(previous) })
	return recorder
}

func assertReturnedFrames(t *testing.T, recorder *framePutBackRecorder, want int) []*wire.StreamFrame {
	t.Helper()
	got := recorder.snapshot()
	if len(got) != want {
		t.Fatalf("pooled STREAM frame PutBack count = %d, want %d", len(got), want)
	}
	return got
}

func newReceiveStreamForFrameOwnershipTest(receiveWindow protocol.ByteCount) *ReceiveStream {
	rttStats := utils.NewRTTStats()
	connectionFlowController := newConnectionFlowController(
		receiveWindow, receiveWindow, nil, rttStats, utils.DefaultLogger,
	)
	streamFlowController := newStreamFlowController(
		0, connectionFlowController, receiveWindow, receiveWindow, 0, rttStats, utils.DefaultLogger,
	)
	return newReceiveStream(0, nil, streamFlowController)
}

func newPooledStreamFrameForOwnershipTest(size int) *wire.StreamFrame {
	frame := wire.GetStreamFrame()
	frame.StreamID = 0
	frame.Offset = 0
	frame.Data = frame.Data[:size]
	for i := range frame.Data {
		frame.Data[i] = byte(i)
	}
	frame.Fin = false
	frame.DataLenPresent = true
	return frame
}

func TestReceiveStreamReturnsPooledFrameWhenDroppedBeforeQueueing(t *testing.T) {
	now := monotime.Now()
	t.Run("cancelled locally", func(t *testing.T) {
		stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
		stream.cancelledLocally = true
		frame := newPooledStreamFrameForOwnershipTest(512)
		recorder := observeFramePutBacks(t)
		if err := stream.handleStreamFrameImpl(frame, now); err != nil {
			t.Fatalf("cancelled stream should drop the frame, got %v", err)
		}
		got := assertReturnedFrames(t, recorder, 1)
		if got[0] != frame {
			t.Fatal("different STREAM frame was returned to the pool")
		}
	})
	t.Run("connection closed", func(t *testing.T) {
		stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
		stream.closeForShutdownErr = errors.New("closed")
		frame := newPooledStreamFrameForOwnershipTest(512)
		recorder := observeFramePutBacks(t)
		if err := stream.handleStreamFrameImpl(frame, now); err != nil {
			t.Fatalf("closed stream should drop the frame, got %v", err)
		}
		got := assertReturnedFrames(t, recorder, 1)
		if got[0] != frame {
			t.Fatal("different STREAM frame was returned to the pool")
		}
	})
	t.Run("flow control violation", func(t *testing.T) {
		stream := newReceiveStreamForFrameOwnershipTest(16)
		frame := newPooledStreamFrameForOwnershipTest(512)
		recorder := observeFramePutBacks(t)
		if err := stream.handleStreamFrameImpl(frame, now); err == nil {
			t.Fatal("a frame exceeding the receive window must be rejected")
		}
		got := assertReturnedFrames(t, recorder, 1)
		if got[0] != frame {
			t.Fatal("different STREAM frame was returned to the pool")
		}
	})
}

func TestStreamsMapReturnsPooledFrameWhenStreamIsRejectedOrGone(t *testing.T) {
	now := monotime.Now()
	streamsMap := newFrameOwnershipTestStreamsMap()
	frame := newPooledStreamFrameForOwnershipTest(512)
	frame.StreamID = 4 // over the configured incoming-stream limit of 0
	recorder := observeFramePutBacks(t)
	if err := streamsMap.HandleStreamFrame(frame, now); err == nil {
		t.Fatal("an over-limit stream must be rejected")
	}
	got := assertReturnedFrames(t, recorder, 1)
	if got[0] != frame {
		t.Fatal("different STREAM frame was returned to the pool")
	}
}

func newFrameOwnershipTestStreamsMap() *streamsMap {
	return newStreamsMap(
		context.Background(),
		nil,
		func(wire.Frame) {},
		func(protocol.StreamID) *streamFlowController { return nil },
		0, 0, false,
		protocol.PerspectiveServer,
	)
}

// TestHandleFramesReturnsSkippedStreamFrames covers the qlog path: after the
// first frame of a packet fails, the connection keeps parsing the remaining
// frames for the qlog record but does not handle them. A skipped STREAM frame
// still owns its pooled buffer and must PutBack.
func TestHandleFramesReturnsSkippedStreamFrames(t *testing.T) {
	now := monotime.Now()
	conn := &Conn{
		frameParser: *wire.NewFrameParser(true, true, false),
		version:     protocol.Version1,
		logger:      utils.DefaultLogger,
		streamsMap:  newFrameOwnershipTestStreamsMap(),
	}
	first := &wire.StreamFrame{StreamID: 4, Data: make([]byte, 512), DataLenPresent: true}
	second := &wire.StreamFrame{StreamID: 8, Data: make([]byte, 512), DataLenPresent: true}
	firstBytes, err := first.Append(nil, protocol.Version1)
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := second.Append(nil, protocol.Version1)
	if err != nil {
		t.Fatal(err)
	}
	packet := append(firstBytes, secondBytes...)
	recorder := observeFramePutBacks(t)
	if _, _, _, err := conn.handleFrames(
		packet, protocol.ConnectionID{}, protocol.Encryption1RTT,
		func([]qlog.Frame) {}, now,
	); err == nil {
		t.Fatal("an over-limit first STREAM frame must produce an error")
	}
	assertReturnedFrames(t, recorder, 2)
}

// TestReceiveStreamGapLimitReturnsPooledFrameOnce is the review regression for
// the double PutBack when frameSorter.push right-sizes an over-provisioned
// pooled frame (calling its doneCb = frame.PutBack) and then rejects the frame
// for exceeding maxStreamFrameSorterGaps.
func TestReceiveStreamGapLimitReturnsPooledFrameOnce(t *testing.T) {
	now := monotime.Now()
	stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
	for i := 0; i < 20000; i++ {
		if err := stream.frameQueue.Push([]byte{byte(i)}, protocol.ByteCount(2*i), nil); err != nil {
			t.Fatalf("gap setup %d: %v", i, err)
		}
	}
	frame := newPooledStreamFrameForOwnershipTest(200)
	frame.Offset = 40000 // tail gap starts at 39999; splitting it exceeds the gap limit
	recorder := observeFramePutBacks(t)

	// Before the receive path releases it, a fresh pooled frame must not alias
	// the still-owned frame (no reuse-before-return).
	probe := wire.GetStreamFrame()
	if probe == frame {
		t.Fatal("pooled STREAM frame was available for reuse before it was returned")
	}

	err := stream.handleStreamFrameImpl(frame, now)
	if err == nil || err.Error() != "too many gaps in received data" {
		t.Fatalf("gap-limit error = %v, want too many gaps", err)
	}
	got := recorder.snapshot()
	if len(got) != 1 || got[0] != frame {
		t.Fatalf("gap-limit frame was returned %d times (want exactly once for the same frame)", len(got))
	}

	// A double PutBack would place the same pointer in sync.Pool twice; two
	// immediate Gets could then alias it. With exactly one PutBack the two
	// Gets (if they hit this frame at all) must be distinct allocations.
	a := wire.GetStreamFrame()
	b := wire.GetStreamFrame()
	if a == b {
		t.Fatal("same STREAM frame pointer was handed out twice before it was returned")
	}
	a.PutBack()
	b.PutBack()
	probe.PutBack()
}

func queuePooledFramesForOwnershipTest(t *testing.T, stream *ReceiveStream, offsets ...int) []*wire.StreamFrame {
	t.Helper()
	frames := make([]*wire.StreamFrame, len(offsets))
	now := monotime.Now()
	for i, offset := range offsets {
		frame := newPooledStreamFrameForOwnershipTest(800) // keeps its pooled 1452-byte buffer
		frame.Offset = protocol.ByteCount(offset)
		frames[i] = frame
		if err := stream.handleStreamFrameImpl(frame, now); err != nil {
			t.Fatalf("queue frame at offset %d: %v", offset, err)
		}
	}
	return frames
}

func TestReceiveStreamCancelReadReleasesQueuedAndCurrentFrames(t *testing.T) {
	stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
	frames := queuePooledFramesForOwnershipTest(t, stream, 100, 1000, 2000)
	recorder := observeFramePutBacks(t)
	if len(recorder.snapshot()) != 0 {
		t.Fatal("queued out-of-order frames were released before cancellation")
	}
	if !stream.frameQueue.HasMoreData() {
		t.Fatal("out-of-order frames were not queued in the sorter")
	}
	currentDone := 0
	stream.currentFrameDone = func() { currentDone++ }

	stream.mutex.Lock()
	stream.cancelReadImpl(0)
	stream.mutex.Unlock()
	if got := recorder.snapshot(); len(got) != len(frames) {
		t.Fatalf("CancelRead released %d queued frames, want %d", len(got), len(frames))
	}
	if currentDone != 1 {
		t.Fatalf("CancelRead released the current frame %d times, want 1", currentDone)
	}
	if stream.frameQueue.HasMoreData() || len(stream.frameQueue.queue) != 0 {
		t.Fatal("queued frameSorter buffers survived CancelRead")
	}

	// Repeated cancel and a late STREAM frame must not return buffers twice.
	stream.mutex.Lock()
	stream.cancelReadImpl(0)
	stream.mutex.Unlock()
	late := newPooledStreamFrameForOwnershipTest(800)
	late.Offset = 3000
	if err := stream.handleStreamFrameImpl(late, monotime.Now()); err != nil {
		t.Fatalf("late frame after CancelRead: %v", err)
	}
	if got := recorder.snapshot(); len(got) != len(frames)+1 || got[len(frames)] != late {
		t.Fatalf("late frame PutBack count=%d, want one new return for the late frame", len(got))
	}
}

func TestReceiveStreamResetReleasesQueuedFramesAndDropsLateFrames(t *testing.T) {
	now := monotime.Now()
	stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
	frames := queuePooledFramesForOwnershipTest(t, stream, 100, 1000, 2000)
	recorder := observeFramePutBacks(t)
	if len(recorder.snapshot()) != 0 {
		t.Fatal("queued frames were released before RESET_STREAM")
	}
	if err := stream.handleResetStreamFrame(&wire.ResetStreamFrame{
		StreamID: 0, ErrorCode: 0, FinalSize: 3000, ReliableSize: 0,
	}, now); err != nil {
		t.Fatalf("RESET_STREAM: %v", err)
	}
	if got := recorder.snapshot(); len(got) != len(frames) {
		t.Fatalf("RESET_STREAM released %d queued frames, want %d", len(got), len(frames))
	}
	if stream.frameQueue.HasMoreData() {
		t.Fatal("queued frameSorter buffers survived RESET_STREAM")
	}
	late := newPooledStreamFrameForOwnershipTest(800)
	late.Offset = 0
	if err := stream.handleStreamFrameImpl(late, now); err != nil {
		t.Fatalf("late frame after RESET_STREAM: %v", err)
	}
	if got := recorder.snapshot(); len(got) != len(frames)+1 || got[len(frames)] != late {
		t.Fatalf("late frame after RESET_STREAM was not returned exactly once")
	}
	if stream.frameQueue.HasMoreData() {
		t.Fatal("late frame was queued after an effective RESET_STREAM")
	}
}

func TestReceiveStreamReliableResetReleasesCurrentFrameOnceAfterRead(t *testing.T) {
	now := monotime.Now()
	stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
	frame := newPooledStreamFrameForOwnershipTest(800)
	frame.Offset = 0
	recorder := observeFramePutBacks(t)
	if err := stream.handleStreamFrameImpl(frame, now); err != nil {
		t.Fatal(err)
	}
	if err := stream.handleResetStreamFrame(&wire.ResetStreamFrame{
		StreamID: 0, ErrorCode: 0, FinalSize: 800, ReliableSize: 800,
	}, now); err != nil {
		t.Fatal(err)
	}
	if len(recorder.snapshot()) != 0 {
		t.Fatal("reliable RESET_STREAM_AT prefix was released before being read")
	}
	stream.mutex.Lock()
	_, _, n, err := stream.readImpl(make([]byte, 800))
	stream.mutex.Unlock()
	if n != 800 || err != stream.cancelErr {
		t.Fatalf("reading reliable prefix returned n=%d err=%v, want n=800 and cancelErr=%v", n, err, stream.cancelErr)
	}
	got := recorder.snapshot()
	if len(got) != 1 || got[0] != frame {
		t.Fatalf("reliable prefix current frame was returned %d times, want exactly once", len(got))
	}
}

func TestReceiveStreamShutdownReleasesQueuedFrames(t *testing.T) {
	stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
	frames := queuePooledFramesForOwnershipTest(t, stream, 100, 1000, 2000)
	recorder := observeFramePutBacks(t)
	stream.closeForShutdown(errors.New("shutdown"))
	if got := recorder.snapshot(); len(got) != len(frames) {
		t.Fatalf("shutdown released %d queued frames, want %d", len(got), len(frames))
	}
	if stream.frameQueue.HasMoreData() {
		t.Fatal("queued frameSorter buffers survived shutdown")
	}
}

func partiallyReadFINStreamForOwnershipTest(t *testing.T) (*ReceiveStream, *wire.StreamFrame) {
	t.Helper()
	stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
	frame := newPooledStreamFrameForOwnershipTest(800)
	frame.Fin = true
	frame.Offset = 0
	if err := stream.handleStreamFrameImpl(frame, monotime.Now()); err != nil {
		t.Fatalf("queue FIN frame: %v", err)
	}
	stream.mutex.Lock()
	_, _, n, err := stream.readImpl(make([]byte, 1))
	stream.mutex.Unlock()
	if err != nil || n != 1 {
		t.Fatalf("partial read before cancel/shutdown: n=%d err=%v", n, err)
	}
	if !stream.currentFrameIsLast || stream.currentFrame == nil {
		t.Fatal("the FIN frame is not the current last frame after partial read")
	}
	return stream, frame
}

// TestReceiveStreamCancelOrShutdownAfterPartialFINDoesNotMaskError is the
// review regression for releaseUnconsumedFramesLocked clearing currentFrame
// but leaving currentFrameIsLast=true: Read then returned io.EOF before the
// cancellation/shutdown error check.
func TestReceiveStreamCancelOrShutdownAfterPartialFINDoesNotMaskError(t *testing.T) {
	t.Run("CancelRead returns StreamError", func(t *testing.T) {
		stream, frame := partiallyReadFINStreamForOwnershipTest(t)
		recorder := observeFramePutBacks(t)
		stream.mutex.Lock()
		stream.cancelReadImpl(0)
		stream.mutex.Unlock()
		if got := recorder.snapshot(); len(got) != 1 || got[0] != frame {
			t.Fatalf("CancelRead returned %d frames, want exactly the current FIN frame", len(got))
		}
		stream.mutex.Lock()
		_, _, _, err := stream.readImpl(make([]byte, 16))
		stream.mutex.Unlock()
		if err != stream.cancelErr {
			t.Fatalf("Read after CancelRead returned %v, want StreamError %v", err, stream.cancelErr)
		}
		var streamErr *StreamError
		if !errors.As(err, &streamErr) {
			t.Fatalf("Read after CancelRead error type = %T, want *StreamError", err)
		}
	})
	t.Run("closeForShutdown returns shutdown error", func(t *testing.T) {
		stream, frame := partiallyReadFINStreamForOwnershipTest(t)
		recorder := observeFramePutBacks(t)
		shutdownErr := errors.New("shutdown after partial FIN")
		stream.closeForShutdown(shutdownErr)
		if got := recorder.snapshot(); len(got) != 1 || got[0] != frame {
			t.Fatalf("shutdown returned %d frames, want exactly the current FIN frame", len(got))
		}
		stream.mutex.Lock()
		_, _, _, err := stream.readImpl(make([]byte, 16))
		stream.mutex.Unlock()
		if err != shutdownErr {
			t.Fatalf("Read after closeForShutdown returned %v, want %v", err, shutdownErr)
		}
	})
}

// TestRepeatedResetStreamAtLoweringReliableSizeReleasesQueuedFrames is the
// review regression for a duplicate RESET_STREAM_AT that lowers reliableSize
// after cancelledRemotely was already set. The repeated frame must re-evaluate
// effective cancellation, release queued frames and signal readers on the
// early-return path.
func TestRepeatedResetStreamAtLoweringReliableSizeReleasesQueuedFrames(t *testing.T) {
	now := monotime.Now()
	stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
	frames := queuePooledFramesForOwnershipTest(t, stream, 0, 1000)
	recorder := observeFramePutBacks(t)
	if err := stream.handleResetStreamFrame(&wire.ResetStreamFrame{
		StreamID: 0, ErrorCode: 0, FinalSize: 2800, ReliableSize: 800,
	}, now); err != nil {
		t.Fatalf("first RESET_STREAM_AT: %v", err)
	}
	if got := recorder.snapshot(); len(got) != 0 {
		t.Fatalf("first RESET_STREAM_AT released %d queued frames before the reliable prefix was read", len(got))
	}
	if err := stream.handleResetStreamFrame(&wire.ResetStreamFrame{
		StreamID: 0, ErrorCode: 0, FinalSize: 2800, ReliableSize: 0,
	}, now); err != nil {
		t.Fatalf("lowering RESET_STREAM_AT: %v", err)
	}
	got := recorder.snapshot()
	if len(got) != len(frames) {
		t.Fatalf("lowering RESET_STREAM_AT released %d queued frames, want %d", len(got), len(frames))
	}
	for i := range frames {
		if countReturnedFrame(got, frames[i]) != 1 {
			t.Fatalf("frame %d was not returned exactly once after lowering reliable size", i)
		}
	}
	if stream.frameQueue.HasMoreData() {
		t.Fatal("queued frameSorter buffers survived the lowered reliable size")
	}
}
