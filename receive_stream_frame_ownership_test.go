package quic

import (
	"context"
	"errors"
	"testing"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
	"github.com/sagernet/quic-go/qlog"
)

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

// assertFrameReturnedToPool checks the deterministic pool-return counter. The
// counter is incremented by wire.putStreamFrame after the buffer passes the
// fromPool/capacity checks and is actually handed back to sync.Pool.
func assertFrameReturnedToPool(t *testing.T, before uint64) {
	t.Helper()
	if got := wire.StreamFramePutBackCount(); got != before+1 {
		t.Fatalf("receive path dropped a pooled STREAM frame: PutBack count changed %d -> %d, want +1", before, got)
	}
}

func TestReceiveStreamReturnsPooledFrameWhenDroppedBeforeQueueing(t *testing.T) {
	now := monotime.Now()
	t.Run("cancelled locally", func(t *testing.T) {
		stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
		stream.cancelledLocally = true
		frame := newPooledStreamFrameForOwnershipTest(512)
		before := wire.StreamFramePutBackCount()
		if err := stream.handleStreamFrameImpl(frame, now); err != nil {
			t.Fatalf("cancelled stream should drop the frame, got %v", err)
		}
		assertFrameReturnedToPool(t, before)
	})
	t.Run("connection closed", func(t *testing.T) {
		stream := newReceiveStreamForFrameOwnershipTest(1 << 20)
		stream.closeForShutdownErr = errors.New("closed")
		frame := newPooledStreamFrameForOwnershipTest(512)
		before := wire.StreamFramePutBackCount()
		if err := stream.handleStreamFrameImpl(frame, now); err != nil {
			t.Fatalf("closed stream should drop the frame, got %v", err)
		}
		assertFrameReturnedToPool(t, before)
	})
	t.Run("flow control violation", func(t *testing.T) {
		stream := newReceiveStreamForFrameOwnershipTest(16)
		frame := newPooledStreamFrameForOwnershipTest(512)
		before := wire.StreamFramePutBackCount()
		if err := stream.handleStreamFrameImpl(frame, now); err == nil {
			t.Fatal("a frame exceeding the receive window must be rejected")
		}
		assertFrameReturnedToPool(t, before)
	})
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

func TestStreamsMapReturnsPooledFrameWhenStreamIsRejectedOrGone(t *testing.T) {
	now := monotime.Now()
	streamsMap := newFrameOwnershipTestStreamsMap()
	frame := newPooledStreamFrameForOwnershipTest(512)
	frame.StreamID = 4 // over the configured incoming-stream limit of 0
	before := wire.StreamFramePutBackCount()
	if err := streamsMap.HandleStreamFrame(frame, now); err == nil {
		t.Fatal("an over-limit stream must be rejected")
	}
	if got := wire.StreamFramePutBackCount(); got != before+1 {
		t.Fatalf("rejected stream frame was not returned to the pool: %d -> %d", before, got)
	}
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
	before := wire.StreamFramePutBackCount()
	if _, _, _, err := conn.handleFrames(
		packet, protocol.ConnectionID{}, protocol.Encryption1RTT,
		func([]qlog.Frame) {}, now,
	); err == nil {
		t.Fatal("an over-limit first STREAM frame must produce an error")
	}
	if got := wire.StreamFramePutBackCount(); got != before+2 {
		t.Fatalf("handled+skipped STREAM frames returned %d buffers, want 2", got-before)
	}
}
