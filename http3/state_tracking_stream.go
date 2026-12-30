package http3

import (
	"context"
	"errors"
	"os"
	"sync"

	"github.com/sagernet/quic-go"
)

// streamDatagramQueueLen bounds the inbound HTTP/3 DATAGRAM backlog for one
// request stream. The previous 32 was smaller than a 1024-datagram burst and
// dropped frames before the stream reader could run. 1024 accepts that burst,
// while the queue remains strictly bounded: at a 1200-byte payload the stored
// payload reaches about 1.23 MB per fully occupied stream (plus slice headers),
// so raising it further needs a new per-stream retained-memory measurement.
const streamDatagramQueueLen = 1024

// stateTrackingStream is an implementation of quic.Stream that delegates
// to an underlying stream
// it takes care of proxying send and receive errors onto an implementation of
// the errorSetter interface (intended to be occupied by a datagrammer)
// it is also responsible for clearing the stream based on its ID from its
// parent connection, this is done through the streamClearer interface when
// both the send and receive sides are closed
type stateTrackingStream struct {
	*quic.Stream

	sendDatagram func([]byte) error
	// sendDatagramOwnedFn is the owned counterpart. It is a separate field rather than an optional
	// interface on sendDatagram's type so the existing copying path stays exactly as it was.
	sendDatagramOwnedFn func(OwnedDatagramPayload) error
	// sendDatagramsOwnedFn is the batched owned send, a separate field for the same reason.
	sendDatagramsOwnedFn func([]OwnedDatagramPayload) error
	hasData              chan struct{}
	queue                [][]byte // TODO: use a ring buffer

	mx                sync.Mutex
	sendStreamDone    bool
	recvErr           error
	datagramsRejected bool
	cleared           bool

	clearer streamClearer
}

var _ datagramStream = &stateTrackingStream{}

type streamClearer interface {
	clearStream(quic.StreamID)
}

func newStateTrackingStream(s *quic.Stream, clearer streamClearer, sendDatagram func([]byte) error, sendDatagramOwnedFn func(OwnedDatagramPayload) error, sendDatagramsOwnedFn func([]OwnedDatagramPayload) error) *stateTrackingStream {
	t := &stateTrackingStream{
		Stream:               s,
		clearer:              clearer,
		sendDatagram:         sendDatagram,
		sendDatagramOwnedFn:  sendDatagramOwnedFn,
		sendDatagramsOwnedFn: sendDatagramsOwnedFn,
		hasData:              make(chan struct{}, 1),
	}

	context.AfterFunc(s.Context(), t.closeOnContextDone)

	return t
}

func (s *stateTrackingStream) maybeClearStreamLocked() {
	if s.cleared || !s.sendStreamDone || s.recvErr == nil || s.clearer == nil {
		return
	}
	s.cleared = true
	s.clearer.clearStream(s.StreamID())
}

func (s *stateTrackingStream) closeSend() {
	s.mx.Lock()
	defer s.mx.Unlock()

	// clear the stream the first time both the send
	// and receive are finished
	if !s.sendStreamDone {
		s.sendStreamDone = true
		s.maybeClearStreamLocked()
	}
}

func (s *stateTrackingStream) closeReceive(e error) {
	s.mx.Lock()
	defer s.mx.Unlock()

	// clear the stream the first time both the send
	// and receive are finished
	if s.recvErr == nil {
		s.recvErr = e
		s.signalHasDatagram()
		s.maybeClearStreamLocked()
	}
}

// closeOnContextDone handles terminal stream completion/cancellation. The
// underlying stream context is done when the connection is closed or the
// stream is canceled; no further ReceiveDatagram call can make progress with
// the request context. Discard datagrams queued but never consumed so the raw
// connection does not retain their payloads (or this stream) indefinitely.
// Normal reads before cancellation are untouched, and closeReceive from a
// graceful Read EOF still leaves already-queued datagrams drainable.
func (s *stateTrackingStream) closeOnContextDone() {
	cause := context.Cause(s.Context())
	if cause == nil {
		cause = context.Canceled
	}
	s.mx.Lock()
	s.queue = nil
	if s.recvErr == nil {
		s.recvErr = cause
	}
	s.signalHasDatagram()
	s.maybeClearStreamLocked()
	s.mx.Unlock()
	s.closeSend()
}

func (s *stateTrackingStream) Close() error {
	s.closeSend()
	return s.Stream.Close()
}

func (s *stateTrackingStream) CancelWrite(e quic.StreamErrorCode) {
	s.closeSend()
	s.Stream.CancelWrite(e)
}

func (s *stateTrackingStream) Write(b []byte) (int, error) {
	n, err := s.Stream.Write(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.closeSend()
	}
	return n, err
}

func (s *stateTrackingStream) TryWriteAll(b []byte) error {
	err := s.Stream.TryWriteAll(b)
	if err != nil && !errors.Is(err, quic.ErrWouldBlock) {
		s.closeSend()
	}
	return err
}

func (s *stateTrackingStream) CancelRead(e quic.StreamErrorCode) {
	s.closeReceive(&quic.StreamError{StreamID: s.StreamID(), ErrorCode: e})
	s.Stream.CancelRead(e)
}

func (s *stateTrackingStream) Read(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.closeReceive(err)
	}
	return n, err
}

func (s *stateTrackingStream) SendDatagram(b []byte) error {
	if err := context.Cause(s.Context()); err != nil {
		return err
	}
	return s.sendDatagram(b)
}

// sendDatagramOwned is the ownership-transferring counterpart of SendDatagram.
//
// The stream-error check comes FIRST, before any prefix is written, so a stream that has already
// failed returns without touching the caller's buffer. The caller then still owns a buffer in the
// exact layout it handed over.
func (s *stateTrackingStream) sendDatagramOwned(payload OwnedDatagramPayload) error {
	if s.Stream != nil {
		if err := context.Cause(s.Context()); err != nil {
			return err
		}
	}

	return s.sendDatagramOwnedFn(payload)
}

// sendDatagramsOwned is the batched counterpart. The stream-error check runs first and applies to
// the WHOLE batch, so a failed stream returns without touching any caller buffer -- which is what
// makes the batch all-or-nothing at this layer too.
func (s *stateTrackingStream) sendDatagramsOwned(payloads []OwnedDatagramPayload) error {
	if len(payloads) == 0 {
		return nil
	}
	if s.Stream != nil {
		if err := context.Cause(s.Context()); err != nil {
			return err
		}
	}

	return s.sendDatagramsOwnedFn(payloads)
}

func (s *stateTrackingStream) signalHasDatagram() {
	select {
	case s.hasData <- struct{}{}:
	default:
	}
}

// RejectDatagrams makes HTTP Datagrams received for this stream abort it.
func (s *stateTrackingStream) RejectDatagrams() {
	s.mx.Lock()
	s.datagramsRejected = true
	rcvdDatagram := len(s.queue) > 0
	s.queue = nil
	s.mx.Unlock()

	if rcvdDatagram {
		s.abortOnDatagram()
	}
}

// abortOnDatagram aborts the stream, unless the receive side is closed:
// datagrams received after that are dropped.
func (s *stateTrackingStream) abortOnDatagram() {
	// the callback runs synchronously if the final size is already known
	finalSizeKnown := make(chan struct{})
	s.SetReceiveFinalSizeCallback(func(int64) { close(finalSizeKnown) })
	select {
	case <-finalSizeKnown:
	default:
		s.CancelRead(quic.StreamErrorCode(ErrCodeDatagramError))
		s.CancelWrite(quic.StreamErrorCode(ErrCodeDatagramError))
	}
}

func (s *stateTrackingStream) enqueueDatagram(data []byte) {
	s.mx.Lock()
	if s.datagramsRejected && s.recvErr == nil {
		s.mx.Unlock()
		s.abortOnDatagram()
		return
	}
	defer s.mx.Unlock()

	if s.recvErr != nil {
		return
	}
	if len(s.queue) >= streamDatagramQueueLen {
		return
	}
	s.queue = append(s.queue, data)
	s.signalHasDatagram()
}

func (s *stateTrackingStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
start:
	s.mx.Lock()
	if len(s.queue) > 0 {
		data := s.queue[0]
		// Clear the slot before reslicing; see datagramQueue.Receive for why the pointer in the
		// backing array keeps the delivered payload reachable.
		s.queue[0] = nil
		s.queue = s.queue[1:]
		s.mx.Unlock()
		return data, nil
	}
	if receiveErr := s.recvErr; receiveErr != nil {
		s.mx.Unlock()
		return nil, receiveErr
	}
	s.mx.Unlock()

	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-s.hasData:
	}
	goto start
}

func (s *stateTrackingStream) QUICStream() *quic.Stream {
	return s.Stream
}
