package quic

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/sagernet/quic-go/internal/ackhandler"
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/qerr"
	"github.com/sagernet/quic-go/internal/wire"
)

// A ReceiveStream is a unidirectional Receive Stream.
type ReceiveStream struct {
	mutex sync.Mutex

	streamID protocol.StreamID

	sender streamSender

	frameQueue               *frameSorter
	finalOffset              protocol.ByteCount
	receiveFinalSizeCallback func(int64)

	currentFrame     []byte
	currentFrameDone func()
	readPosInFrame   int
	// currentFrameIsLast is cached by dequeueNextFrame: the currentFrame ends
	// at the stream's final offset. A RESET_STREAM_AT arriving afterwards turns
	// that clean FIN ending into an abrupt reset; currentFrameIsFinal reports
	// the cached flag together with that remote cancellation state.
	currentFrameIsLast bool

	queuedStopSending   bool
	queuedMaxStreamData bool

	// Set once we read the io.EOF or the cancellation error.
	// Note that for local cancellations, this doesn't necessarily mean that we know the final offset yet.
	errorRead bool
	// eofRead records that the result read was io.EOF (and not a cancellation
	// error). It is set together with errorRead. Once set, the final result of
	// the stream must not be replaced by a later cancellation or shutdown.
	eofRead             bool
	completed           bool // set once we've called streamSender.onStreamCompleted
	cancelledRemotely   bool
	cancelledLocally    bool
	cancelErr           *StreamError
	closeForShutdownErr error

	readPos      protocol.ByteCount
	reliableSize protocol.ByteCount

	readChan chan struct{}
	readOnce chan struct{} // cap: 1, to protect against concurrent use of Read
	deadline monotime.Time

	flowController *streamFlowController
}

var (
	_ streamControlFrameGetter  = &ReceiveStream{}
	_ receiveStreamFrameHandler = &ReceiveStream{}
)

func newReceiveStream(
	streamID protocol.StreamID,
	sender streamSender,
	flowController *streamFlowController,
) *ReceiveStream {
	return &ReceiveStream{
		streamID:       streamID,
		sender:         sender,
		flowController: flowController,
		frameQueue:     newFrameSorter(),
		readChan:       make(chan struct{}, 1),
		readOnce:       make(chan struct{}, 1),
		finalOffset:    protocol.MaxByteCount,
	}
}

// StreamID returns the stream ID.
func (s *ReceiveStream) StreamID() StreamID {
	return s.streamID
}

// SetReceiveFinalSizeCallback sets a callback that is called when the receive stream's final size is known.
// The final size is learned from a FIN or RESET_STREAM frame.
// Most applications don't need this. It is mainly useful for protocol layers
// that need exact stream final sizes, such as WebTransport flow control accounting.
// If the final size is already known, the callback is called before this method returns.
// When the final size is learned later, the callback is called from the connection's event loop and must not block.
// The callback is not called if the connection is closed before the final size is known.
// Setting a nil callback removes it if the final size is not yet known.
func (s *ReceiveStream) SetReceiveFinalSizeCallback(callback func(int64)) {
	s.mutex.Lock()
	size := s.finalOffset

	// final size is already known
	if size != protocol.MaxByteCount {
		s.mutex.Unlock()
		if callback != nil {
			callback(int64(size))
		}
		return
	}

	if s.closeForShutdownErr != nil {
		s.mutex.Unlock()
		return
	}
	s.receiveFinalSizeCallback = callback
	s.mutex.Unlock()
}

// Read reads data from the stream.
// Read can be made to time out using [ReceiveStream.SetReadDeadline].
// If the stream was canceled, the error is a [StreamError].
func (s *ReceiveStream) Read(p []byte) (int, error) {
	// Concurrent use of Read is not permitted (and doesn't make any sense),
	// but sometimes people do it anyway.
	// Make sure that we only execute one call at any given time to avoid hard to debug failures.
	s.readOnce <- struct{}{}
	defer func() { <-s.readOnce }()

	s.mutex.Lock()
	queuedStreamWindowUpdate, queuedConnWindowUpdate, n, err := s.readImpl(p)
	completed := s.isNewlyCompleted()
	s.mutex.Unlock()

	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
	if queuedStreamWindowUpdate {
		s.sender.onHasStreamControlFrame(s.streamID, s)
	}
	if queuedConnWindowUpdate {
		s.sender.onHasConnectionData()
	}
	return n, err
}

// ReleaseStreamCredit allows the peer to open a new stream in place of this one.
// It only has an effect if [Config.RequireStreamCreditRelease] is set.
// The peer is granted the new stream credit once the stream has completed
// and ReleaseStreamCredit has been called, in any order.
// Calling it multiple times is a no-op.
func (s *ReceiveStream) ReleaseStreamCredit() {
	s.sender.onStreamCreditReleased(s.streamID)
}

func (s *ReceiveStream) isNewlyCompleted() bool {
	if s.completed {
		return false
	}
	// We need to know the final offset (either via FIN or RESET_STREAM) for flow control accounting.
	if s.finalOffset == protocol.MaxByteCount {
		return false
	}
	// We're done with the stream if it was cancelled locally...
	if s.cancelledLocally {
		s.completed = true
		return true
	}
	// ... or if the error (either io.EOF or the reset error) was read
	if s.errorRead {
		s.completed = true
		return true
	}
	return false
}

func (s *ReceiveStream) readImpl(p []byte) (hasStreamWindowUpdate bool, hasConnWindowUpdate bool, _ int, _ error) {
	// Once the final read result was delivered, keep returning that same
	// result. In particular, EOF stays EOF after CancelRead or
	// closeForShutdown; those only drop frame buffers that can no longer be
	// read, they don't rewrite the protocol result.
	if s.errorRead {
		if s.eofRead {
			return false, false, 0, io.EOF
		}
		return false, false, 0, s.cancellationErrorLocked()
	}
	if s.cancelledLocally || s.isRemoteCancellationEffective() {
		s.errorRead = true
		s.releaseUnconsumedFramesLocked()
		return false, false, 0, s.cancellationErrorLocked()
	}
	if s.closeForShutdownErr != nil {
		return false, false, 0, s.closeForShutdownErr
	}

	var bytesRead int
	var deadlineTimer *time.Timer
	for bytesRead < len(p) {
		if s.currentFrame == nil || s.readPosInFrame >= len(s.currentFrame) {
			s.dequeueNextFrame()
		}
		if s.currentFrame == nil && bytesRead > 0 {
			return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, s.closeForShutdownErr
		}

		for {
			// Stop waiting on errors
			if s.closeForShutdownErr != nil {
				return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, s.closeForShutdownErr
			}
			if s.cancelledLocally || s.isRemoteCancellationEffective() {
				s.errorRead = true
				s.releaseUnconsumedFramesLocked()
				return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, s.cancellationErrorLocked()
			}

			deadline := s.deadline
			if !deadline.IsZero() && !monotime.Now().Before(deadline) {
				return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, errDeadline
			}

			if s.currentFrame != nil || s.currentFrameIsFinal() {
				break
			}

			s.mutex.Unlock()
			if deadline.IsZero() {
				<-s.readChan
			} else {
				if deadlineTimer == nil {
					deadlineTimer = time.NewTimer(monotime.Until(deadline))
					defer deadlineTimer.Stop()
				} else {
					deadlineTimer.Reset(monotime.Until(deadline))
				}
				select {
				case <-s.readChan:
				case <-deadlineTimer.C:
				}
			}
			s.mutex.Lock()
			s.dequeueNextFrame()
		}

		if bytesRead > len(p) {
			return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, fmt.Errorf("BUG: bytesRead (%d) > len(p) (%d) in stream.Read", bytesRead, len(p))
		}
		if s.readPosInFrame > len(s.currentFrame) {
			return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, fmt.Errorf("BUG: readPosInFrame (%d) > frame.DataLen (%d) in stream.Read", s.readPosInFrame, len(s.currentFrame))
		}
		m := copy(p[bytesRead:], s.currentFrame[s.readPosInFrame:])

		// when a RESET_STREAM was received, the flow controller was already
		// informed about the final offset for this stream
		if !s.isRemoteCancellationEffective() {
			hasStream, hasConn := s.flowController.AddBytesRead(protocol.ByteCount(m))
			if hasStream {
				s.queuedMaxStreamData = true
				hasStreamWindowUpdate = true
			}
			if hasConn {
				hasConnWindowUpdate = true
			}
		}

		s.readPosInFrame += m
		s.readPos += protocol.ByteCount(m)
		bytesRead += m

		if s.isRemoteCancellationEffective() {
			s.flowController.Abandon()
			// The reliable prefix has been delivered. RESET_STREAM_AT is an
			// abrupt termination even if a FIN frame was received (and its
			// frame was already dequeued) before the reset, so report the
			// reset error in this Read instead of continuing to a FIN check
			// or returning a nil error for the same call.
			s.errorRead = true
			s.releaseUnconsumedFramesLocked()
			return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, s.cancellationErrorLocked()
		}

		if s.readPosInFrame >= len(s.currentFrame) && s.currentFrameIsFinal() {
			s.currentFrame = nil
			if s.currentFrameDone != nil {
				done := s.currentFrameDone
				s.currentFrameDone = nil
				done()
			}
			s.errorRead = true
			s.eofRead = true
			return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, io.EOF
		}
	}
	if s.isRemoteCancellationEffective() {
		s.errorRead = true
		s.releaseUnconsumedFramesLocked()
		return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, s.cancellationErrorLocked()
	}
	return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, nil
}

// cancellationErrorLocked returns the cancellation error selected for this
// stream. cancelErr is set before errorRead/cancelledLocally can make a
// cancellation effective; keep the error interface's dynamic value valid even
// if that invariant is ever violated instead of returning a typed nil.
func (s *ReceiveStream) cancellationErrorLocked() error {
	if s.cancelErr != nil {
		return s.cancelErr
	}
	return fmt.Errorf("quic: stream %d completed without a cancellation error", s.streamID)
}

// isRemoteCancellationEffective returns whether the stream was cancelled remotely
// and all reliable data has been read.
func (s *ReceiveStream) isRemoteCancellationEffective() bool {
	return s.cancelledRemotely && s.readPos >= s.reliableSize
}

// currentFrameIsFinal reports whether the current frame can end the stream
// with a clean FIN. currentFrameIsLast is only a snapshot taken when the frame
// was dequeued: a RESET_STREAM_AT received afterwards (possibly after FIN) is
// an abrupt termination and must never be reported as io.EOF. Callers that
// decide between EOF and the cancellation error must use this helper instead
// of the cached flag.
func (s *ReceiveStream) currentFrameIsFinal() bool {
	return s.currentFrameIsLast && !s.cancelledRemotely
}

// Peek fills b with stream data, without consuming the stream data.
// It blocks until len(b) bytes are available, or an error occurs.
// It respects the stream deadline set by [ReceiveStream.SetReadDeadline].
// If the stream ends before len(b) bytes are available,
// it returns the number of bytes peeked along with [io.EOF].
func (s *ReceiveStream) Peek(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}

	// prevent concurrent use with Read
	s.readOnce <- struct{}{}
	defer func() { <-s.readOnce }()

	return s.peekImpl(b)
}

func (s *ReceiveStream) peekImpl(b []byte) (int, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	var deadlineTimer *time.Timer

	for {
		if s.errorRead {
			if s.eofRead {
				return 0, io.EOF
			}
			return 0, s.cancellationErrorLocked()
		}
		if s.cancelledLocally || s.isRemoteCancellationEffective() {
			s.releaseUnconsumedFramesLocked()
			return 0, s.cancellationErrorLocked()
		}
		if s.closeForShutdownErr != nil {
			return 0, s.closeForShutdownErr
		}

		deadline := s.deadline
		if !deadline.IsZero() && !monotime.Now().Before(deadline) {
			return 0, errDeadline
		}

		if s.currentFrame == nil || s.readPosInFrame >= len(s.currentFrame) {
			s.dequeueNextFrame()
		}

		if s.currentFrame != nil && s.readPosInFrame < len(s.currentFrame) {
			availableInCurrentFrame := len(s.currentFrame) - s.readPosInFrame
			offset := s.readPos + protocol.ByteCount(availableInCurrentFrame)

			// If the stream was remotely cancelled and the request extends beyond
			// the reliable size, return the data available with the cancel error
			// (once it's all received). This check has to come before the fast
			// "len(b) bytes are available" returns below: a RESET_STREAM_AT may
			// arrive after a FIN frame was dequeued and currentFrameIsLast was
			// cached, and must not be mistaken for a clean EOF or a nil result.
			if s.cancelledRemotely && s.readPos+protocol.ByteCount(len(b)) > s.reliableSize {
				total := int(s.reliableSize - s.readPos)
				if total <= availableInCurrentFrame {
					copy(b[:total], s.currentFrame[s.readPosInFrame:s.readPosInFrame+total])
					return total, s.cancellationErrorLocked()
				}
				// only return once all remaining reliable data is contiguous
				if s.frameQueue.Peek(offset, b[availableInCurrentFrame:total]) == nil {
					copy(b[:availableInCurrentFrame], s.currentFrame[s.readPosInFrame:])
					return total, s.cancellationErrorLocked()
				}
			} else {
				if availableInCurrentFrame >= len(b) {
					copy(b, s.currentFrame[s.readPosInFrame:])
					return len(b), nil
				}

				// First peek, then copy.
				// This avoids copying data if there's not enough data in the queue.
				if err := s.frameQueue.Peek(offset, b[availableInCurrentFrame:]); err == nil {
					copy(b[:availableInCurrentFrame], s.currentFrame[s.readPosInFrame:])
					return len(b), nil
				}

				if s.currentFrameIsFinal() {
					copy(b[:availableInCurrentFrame], s.currentFrame[s.readPosInFrame:])
					return availableInCurrentFrame, io.EOF
				}

				// If the request extends beyond the stream's final offset,
				// return the data available with EOF (once it's all received).
				if !s.cancelledRemotely && s.readPos+protocol.ByteCount(len(b)) > s.finalOffset {
					total := int(s.finalOffset - s.readPos)
					needed := total - availableInCurrentFrame
					// only return once all available data is contiguous
					if needed <= 0 || s.frameQueue.Peek(offset, b[availableInCurrentFrame:total]) == nil {
						copy(b[:availableInCurrentFrame], s.currentFrame[s.readPosInFrame:])
						return total, io.EOF
					}
				}
			}
		}

		if !s.cancelledRemotely && (s.currentFrameIsLast || s.readPos >= s.finalOffset) {
			return 0, io.EOF
		}

		s.mutex.Unlock()
		if deadline.IsZero() {
			<-s.readChan
		} else {
			if deadlineTimer == nil {
				deadlineTimer = time.NewTimer(monotime.Until(deadline))
				defer deadlineTimer.Stop()
			} else {
				deadlineTimer.Reset(monotime.Until(deadline))
			}
			select {
			case <-s.readChan:
			case <-deadlineTimer.C:
			}
		}
		s.mutex.Lock()
		if s.currentFrame == nil || s.readPosInFrame >= len(s.currentFrame) {
			s.dequeueNextFrame()
		}
	}
}

func (s *ReceiveStream) dequeueNextFrame() {
	var offset protocol.ByteCount
	// We're done with the last frame. Release the buffer.
	if s.currentFrameDone != nil {
		done := s.currentFrameDone
		s.currentFrameDone = nil
		done()
	}
	offset, s.currentFrame, s.currentFrameDone = s.frameQueue.Pop()
	s.currentFrameIsLast = offset+protocol.ByteCount(len(s.currentFrame)) >= s.finalOffset && !s.cancelledRemotely
	s.readPosInFrame = 0
}

// CancelRead aborts receiving on this stream.
// It instructs the peer to stop transmitting stream data.
// [ReceiveStream.Read] will unblock immediately, and future calls to it will fail.
// When called multiple times or after [ReceiveStream.Read] returns [io.EOF], it is a no-op.
func (s *ReceiveStream) CancelRead(errorCode StreamErrorCode) {
	s.mutex.Lock()
	queuedNewControlFrame := s.cancelReadImpl(errorCode)
	completed := s.isNewlyCompleted()
	s.mutex.Unlock()

	if queuedNewControlFrame {
		s.sender.onHasStreamControlFrame(s.streamID, s)
	}
	if completed {
		s.flowController.Abandon()
		s.sender.onStreamCompleted(s.streamID)
	}
}

func (s *ReceiveStream) cancelReadImpl(errorCode qerr.StreamErrorCode) (queuedNewControlFrame bool) {
	if s.cancelledLocally { // duplicate call to CancelRead
		return false
	}
	if s.closeForShutdownErr != nil {
		return false
	}
	if s.errorRead {
		// Read already returned the final result (io.EOF or a cancellation
		// error). CancelRead after io.EOF is documented to be a no-op, and it
		// must not discard that result by changing cancelledLocally.
		return false
	}
	s.cancelledLocally = true
	s.releaseUnconsumedFramesLocked()
	if s.cancelledRemotely {
		// Read or Peek might be waiting for data up to the reliable size
		s.signalRead()
		return false
	}
	s.queuedStopSending = true
	s.cancelErr = &StreamError{StreamID: s.streamID, ErrorCode: errorCode, Remote: false}
	s.signalRead()
	return true
}

func (s *ReceiveStream) handleStreamFrame(frame *wire.StreamFrame, now monotime.Time) error {
	s.mutex.Lock()
	err := s.handleStreamFrameImpl(frame, now)
	completed := s.isNewlyCompleted()
	size, callback := s.takeReceiveFinalSizeCallback()
	s.mutex.Unlock()

	if completed {
		s.flowController.Abandon()
		s.sender.onStreamCompleted(s.streamID)
	}
	if callback != nil {
		callback(size)
	}
	return err
}

func (s *ReceiveStream) handleStreamFrameImpl(frame *wire.StreamFrame, now monotime.Time) error {
	if s.closeForShutdownErr != nil {
		frame.PutBack()
		return nil
	}
	maxOffset := frame.Offset + frame.DataLen()
	if err := s.flowController.UpdateHighestReceived(maxOffset, frame.Fin, now); err != nil {
		frame.PutBack()
		return err
	}
	if frame.Fin {
		s.finalOffset = maxOffset
	}
	if s.cancelledLocally || s.errorRead || (s.cancelledRemotely && s.isRemoteCancellationEffective()) {
		// The application cancelled reading, the final read result was already
		// consumed, or a remote reset is already effective, so this frame will
		// never be queued in the frame sorter. Return the pooled StreamFrame
		// buffer the parser handed us.
		frame.PutBack()
		return nil
	}
	if err := s.frameQueue.Push(frame.Data, frame.Offset, frame.PutBack); err != nil {
		// Push only takes ownership on success. On an error (e.g. too many
		// gaps) no DoneCb is installed, so return the frame buffer here.
		frame.PutBack()
		return err
	}
	s.signalRead()
	return nil
}

func (s *ReceiveStream) handleResetStreamFrame(frame *wire.ResetStreamFrame, now monotime.Time) error {
	s.mutex.Lock()
	err := s.handleResetStreamFrameImpl(frame, now)
	completed := s.isNewlyCompleted()
	size, callback := s.takeReceiveFinalSizeCallback()
	s.mutex.Unlock()

	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
	if callback != nil {
		callback(size)
	}
	return err
}

func (s *ReceiveStream) handleResetStreamFrameImpl(frame *wire.ResetStreamFrame, now monotime.Time) error {
	if s.closeForShutdownErr != nil {
		return nil
	}
	if err := s.flowController.UpdateHighestReceived(frame.FinalSize, true, now); err != nil {
		return err
	}
	s.finalOffset = frame.FinalSize

	// senders are allowed to reduce the reliable size, but frames might have been reordered
	if (!s.cancelledRemotely && s.reliableSize == 0) || frame.ReliableSize < s.reliableSize {
		s.reliableSize = frame.ReliableSize
	}
	if s.readPos >= s.reliableSize {
		// calling Abandon multiple times is a no-op
		s.flowController.Abandon()
	}
	// ignore duplicate RESET_STREAM frames for this stream (after checking their final offset)
	if s.cancelledRemotely {
		// A repeated RESET_STREAM_AT may lower the reliable size (even to 0)
		// after we already marked the stream remotely cancelled. Re-evaluate
		// effective cancellation so queued frames are released and blocked
		// readers wake up.
		if s.isRemoteCancellationEffective() {
			s.releaseUnconsumedFramesLocked()
			s.signalRead()
		}
		return nil
	}

	// don't save the error if the RESET_STREAM frames was received after CancelRead was called
	if s.cancelledLocally {
		return nil
	}
	s.cancelledRemotely = true
	// A FIN frame may already have been dequeued and cached as the clean end of
	// the stream. RESET_STREAM_AT is an abrupt termination even when it arrives
	// after that FIN, so the cached EOF decision is no longer valid.
	s.currentFrameIsLast = false
	s.cancelErr = &StreamError{StreamID: s.streamID, ErrorCode: frame.ErrorCode, Remote: true}
	s.signalRead()
	if s.isRemoteCancellationEffective() {
		s.releaseUnconsumedFramesLocked()
	}
	return nil
}

func (s *ReceiveStream) takeReceiveFinalSizeCallback() (int64, func(int64)) {
	if s.finalOffset == protocol.MaxByteCount {
		return 0, nil
	}
	callback := s.receiveFinalSizeCallback
	s.receiveFinalSizeCallback = nil
	return int64(s.finalOffset), callback
}

func (s *ReceiveStream) getControlFrame(now monotime.Time) (_ ackhandler.Frame, ok, hasMore bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if !s.queuedStopSending && !s.queuedMaxStreamData {
		return ackhandler.Frame{}, false, false
	}
	if s.queuedStopSending {
		s.queuedStopSending = false
		return ackhandler.Frame{
			Frame: &wire.StopSendingFrame{StreamID: s.streamID, ErrorCode: s.cancelErr.ErrorCode},
		}, true, s.queuedMaxStreamData
	}

	s.queuedMaxStreamData = false
	return ackhandler.Frame{
		Frame: &wire.MaxStreamDataFrame{
			StreamID:          s.streamID,
			MaximumStreamData: s.flowController.GetWindowUpdate(now),
		},
	}, true, false
}

// SetReadDeadline sets the deadline for future [ReceiveStream.Read] calls and
// any currently blocked call.
// A zero value for t means [ReceiveStream.Read] will not time out.
func (s *ReceiveStream) SetReadDeadline(t time.Time) error {
	s.mutex.Lock()
	s.deadline = monotime.FromTime(t)
	s.mutex.Unlock()
	s.signalRead()
	return nil
}

// CloseForShutdown closes a stream abruptly.
// It makes Read unblock (and return the error) immediately.
// The peer will NOT be informed about this: the stream is closed without sending a FIN or RESET.
func (s *ReceiveStream) closeForShutdown(err error) {
	s.mutex.Lock()
	s.closeForShutdownErr = err
	s.receiveFinalSizeCallback = nil
	s.releaseUnconsumedFramesLocked()
	s.mutex.Unlock()
	s.signalRead()
}

// releaseUnconsumedFramesLocked returns all data buffers that can no longer be
// read: the current popped frame and all frames still waiting in the sorter.
// The caller must hold s.mutex. It is called on local cancel, shutdown, and
// once a remote RESET has made the reliable prefix fully read.
//
// It only releases buffer ownership. It deliberately leaves
// currentFrameIsLast untouched: that flag still describes whether the stream
// reached its FIN. readImpl/peekImpl decide the final result from errorRead,
// eofRead and the cancellation state instead of treating a released frame as
// an end of stream.
func (s *ReceiveStream) releaseUnconsumedFramesLocked() {
	if s.currentFrameDone != nil {
		done := s.currentFrameDone
		s.currentFrameDone = nil
		done()
	}
	s.currentFrame = nil
	s.frameQueue.ReleaseAll()
}

// signalRead performs a non-blocking send on the readChan
func (s *ReceiveStream) signalRead() {
	select {
	case s.readChan <- struct{}{}:
	default:
	}
}
