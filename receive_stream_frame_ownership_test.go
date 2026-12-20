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
