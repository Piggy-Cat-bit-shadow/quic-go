package http3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/quic-go/qpack"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
	"github.com/sagernet/quic-go/quicvarint"
)

const maxQuarterStreamID = 1<<60 - 1

// invalidStreamID is a stream ID that is invalid. The first valid stream ID in QUIC is 0.
const invalidStreamID = quic.StreamID(-1)

// rawConn is an HTTP/3 connection.
// It provides HTTP/3 specific functionality by wrapping a quic.Conn,
// in particular handling of unidirectional HTTP/3 streams, SETTINGS and datagrams.
type rawConn struct {
	conn *quic.Conn

	logger *slog.Logger

	enableDatagrams bool

	decoder             *qpack.Decoder
	maxFieldSectionSize int // the SETTINGS_MAX_FIELD_SECTION_SIZE we send

	streamMx sync.Mutex
	streams  map[quic.StreamID]*stateTrackingStream

	rcvdControlStr      atomic.Bool
	rcvdQPACKEncoderStr atomic.Bool
	rcvdQPACKDecoderStr atomic.Bool
	controlStrHandler   func(*quic.ReceiveStream, *frameParser) // is called *after* the SETTINGS frame was parsed

	onStreamsEmpty func()

	settings         *Settings
	receivedSettings chan struct{}

	qlogger          qlogwriter.Recorder
	qloggerMx        sync.Mutex
	qloggerProducers int // the open connection, and goroutines and calls that may produce qlog events
}

func newRawConn(
	quicConn *quic.Conn,
	enableDatagrams bool,
	maxFieldSectionSize int,
	onStreamsEmpty func(),
	controlStrHandler func(*quic.ReceiveStream, *frameParser),
	qlogger qlogwriter.Recorder,
	logger *slog.Logger,
) *rawConn {
	c := &rawConn{
		conn:                quicConn,
		logger:              logger,
		enableDatagrams:     enableDatagrams,
		decoder:             qpack.NewDecoder(),
		maxFieldSectionSize: maxFieldSectionSize,
		receivedSettings:    make(chan struct{}),
		streams:             make(map[quic.StreamID]*stateTrackingStream),
		qlogger:             qlogger,
		qloggerProducers:    1,
		onStreamsEmpty:      onStreamsEmpty,
		controlStrHandler:   controlStrHandler,
	}
	if qlogger != nil {
		context.AfterFunc(quicConn.Context(), c.RemoveQlogProducer)
	}
	context.AfterFunc(quicConn.Context(), c.closeAllStreams)
	return c
}

// ReadRequestHeader reads and decodes the request header section of hf from r.
// A non-nil fields collects the decoded fields.
func (c *rawConn) ReadRequestHeader(r io.Reader, hf *headersFrame, fields *[]qpack.HeaderField) (_ *http.Request, scheme string, _ error) {
	b, err := c.readFieldSection(r, hf)
	if err != nil {
		return nil, "", err
	}
	return requestFromHeaders(c.decoder.Decode(b), c.maxFieldSectionSize, fields)
}

// ReadResponseHeader reads and decodes the response header section of hf from r.
// A non-nil fields collects the decoded fields.
func (c *rawConn) ReadResponseHeader(r io.Reader, hf *headersFrame, fields *[]qpack.HeaderField) (*http.Response, error) {
	b, err := c.readFieldSection(r, hf)
	if err != nil {
		return nil, err
	}
	rsp := &http.Response{}
	if err := updateResponseFromHeaders(rsp, c.decoder.Decode(b), c.maxFieldSectionSize, fields); err != nil {
		return nil, err
	}
	return rsp, nil
}

// ReadTrailer reads and decodes the trailer section of hf from r.
// A non-nil fields collects the decoded fields.
func (c *rawConn) ReadTrailer(r io.Reader, hf *headersFrame, fields *[]qpack.HeaderField) (http.Header, error) {
	b, err := c.readFieldSection(r, hf)
	if err != nil {
		return nil, err
	}
	return parseTrailers(c.decoder.Decode(b), c.maxFieldSectionSize, fields)
}

func (c *rawConn) readFieldSection(r io.Reader, hf *headersFrame) ([]byte, error) {
	if hf.Length > uint64(c.maxFieldSectionSize) {
		return nil, &fieldSectionReadError{fmt.Errorf("%w: %d bytes (max: %d)", errHeadersFrameTooLarge, hf.Length, c.maxFieldSectionSize)}
	}
	b, err := readHeaderBlock(r, hf.Length)
	if err != nil {
		return nil, &fieldSectionReadError{err}
	}
	return b, nil
}

func (c *rawConn) OpenUniStream() (*quic.SendStream, error) {
	return c.conn.OpenUniStream()
}

// openControlStream opens the control stream and sends the SETTINGS frame.
// It returns the control stream (needed by the server for sending GOAWAY later).
func (c *rawConn) openControlStream(settings *settingsFrame) (*quic.SendStream, error) {
	c.AddQlogProducer()
	defer c.RemoveQlogProducer()

	str, err := c.conn.OpenUniStream()
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, 64)
	b = quicvarint.Append(b, streamTypeControlStream)
	b = settings.Append(b)
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.StreamTypeSet{
			Initiator:  qlog.InitiatorLocal,
			StreamID:   str.StreamID(),
			StreamType: qlog.StreamTypeControl,
		})
		sf := qlog.SettingsFrame{
			MaxFieldSectionSize: settings.MaxFieldSectionSize,
			Datagram:            -1,
			ExtendedConnect:     -1,
			Other:               maps.Clone(settings.Other),
		}
		if settings.Datagram {
			sf.Datagram = 1
		}
		if settings.ExtendedConnect {
			sf.ExtendedConnect = 1
		}
		c.qlogger.RecordEvent(qlog.FrameCreated{
			StreamID: str.StreamID(),
			Raw:      qlog.RawInfo{Length: len(b), PayloadLength: qlog.OmitLength},
			Frame:    qlog.Frame{Frame: sf},
		})
	}
	if _, err := str.Write(b); err != nil {
		return nil, err
	}
	return str, nil
}

func (c *rawConn) TrackStream(str *quic.Stream) *stateTrackingStream {
	hstr := newStateTrackingStream(str, c,
		func(b []byte) error { return c.sendDatagram(str.StreamID(), b) },
		func(payload OwnedDatagramPayload) error { return c.sendDatagramOwned(str.StreamID(), payload) },
		func(payloads []OwnedDatagramPayload) error { return c.sendDatagramsOwned(str.StreamID(), payloads) })

	c.streamMx.Lock()
	c.streams[str.StreamID()] = hstr
	c.streamMx.Unlock()
	hstr.armContextCallback()
	if c.conn.Context().Err() != nil {
		// A terminal connection close may have swept the map before this
		// insertion became visible. Re-sweep if the context was already done.
		c.closeAllStreams()
	}
	return hstr
}

func (c *rawConn) UpdateStreamPriority(id quic.StreamID, urgency int8, incremental bool) {
	c.streamMx.Lock()
	str := c.streams[id]
	c.streamMx.Unlock()
	// A PRIORITY_UPDATE can arrive before its request stream. We deliberately ignore such reordered frames.
	if str != nil {
		str.SetPriority(urgency, incremental)
	}
}

// RejectDatagrams makes HTTP Datagrams received for the stream abort it.
func (c *rawConn) RejectDatagrams(id quic.StreamID) {
	c.streamMx.Lock()
	str := c.streams[id]
	c.streamMx.Unlock()
	if str != nil {
		str.RejectDatagrams()
	}
}

func (c *rawConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *rawConn) ConnectionState() quic.ConnectionState {
	return c.conn.ConnectionState()
}

func (c *rawConn) clearStream(id quic.StreamID) {
	c.streamMx.Lock()
	defer c.streamMx.Unlock()

	delete(c.streams, id)
	if len(c.streams) == 0 {
		c.onStreamsEmpty()
	}
}

func (c *rawConn) closeAllStreams() {
	c.streamMx.Lock()
	streams := make([]*stateTrackingStream, 0, len(c.streams))
	for _, stream := range c.streams {
		streams = append(streams, stream)
	}
	c.streamMx.Unlock()
	for _, stream := range streams {
		stream.closeForConnection()
	}
}

func (c *rawConn) HasActiveStreams() bool {
	c.streamMx.Lock()
	defer c.streamMx.Unlock()

	return len(c.streams) > 0
}

func (c *rawConn) CloseWithError(code quic.ApplicationErrorCode, msg string) error {
	err := c.conn.CloseWithError(code, msg)
	c.closeAllStreams()
	return err
}

func (c *rawConn) handleUnidirectionalStream(str *quic.ReceiveStream, isServer bool) {
	// HTTP/3 handles this stream, so the peer can replace it as soon as it completes.
	str.ReleaseStreamCredit()
	c.AddQlogProducer()
	defer c.RemoveQlogProducer()

	streamType, err := quicvarint.Read(quicvarint.NewReader(str))
	if err != nil {
		if c.logger != nil {
			c.logger.Debug("reading stream type on stream failed", "stream ID", str.StreamID(), "error", err)
		}
		return
	}
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.StreamTypeSet{
			Initiator:       qlog.InitiatorRemote,
			StreamID:        str.StreamID(),
			StreamType:      qlogStreamType(streamType),
			StreamTypeBytes: streamType,
		})
	}
	// We're only interested in the control stream here.
	switch streamType {
	case streamTypeControlStream:
	case streamTypeQPACKEncoderStream:
		if isFirst := c.rcvdQPACKEncoderStr.CompareAndSwap(false, true); !isFirst {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "duplicate QPACK encoder stream")
		}
		// Our QPACK implementation doesn't use the dynamic table yet.
		return
	case streamTypeQPACKDecoderStream:
		if isFirst := c.rcvdQPACKDecoderStr.CompareAndSwap(false, true); !isFirst {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "duplicate QPACK decoder stream")
		}
		// Our QPACK implementation doesn't use the dynamic table yet.
		return
	case streamTypePushStream:
		if isServer {
			// only the server can push
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "")
		} else {
			// we never increased the Push ID, so we don't expect any push streams
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
		}
		return
	default:
		str.CancelRead(quic.StreamErrorCode(ErrCodeStreamCreationError))
		return
	}
	// Only a single control stream is allowed.
	if isFirstControlStr := c.rcvdControlStr.CompareAndSwap(false, true); !isFirstControlStr {
		c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "duplicate control stream")
		return
	}
	c.handleControlStream(str)
}

func (c *rawConn) handleControlStream(str *quic.ReceiveStream) {
	fp := &frameParser{closeConn: c.conn.CloseWithError, r: str, streamID: str.StreamID()}
	f, err := fp.ParseNext(c.qlogger)
	if err != nil {
		if errors.Is(err, errPriorityUpdateForPush) {
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeMissingSettings), "")
			return
		}
		_, isStreamError := errors.AsType[*quic.StreamError](err)
		if err == io.EOF || isStreamError {
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeClosedCriticalStream), "")
			return
		}
		c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameError), "")
		return
	}
	sf, ok := f.(*settingsFrame)
	if !ok {
		c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeMissingSettings), "")
		return
	}
	c.settings = &Settings{
		EnableDatagrams:       sf.Datagram,
		EnableExtendedConnect: sf.ExtendedConnect,
		Other:                 sf.Other,
	}
	close(c.receivedSettings)
	if sf.Datagram {
		// If datagram support was enabled on our side as well as on the server side,
		// we can expect it to have been negotiated both on the transport and on the HTTP/3 layer.
		// Note: ConnectionState() will block until the handshake is complete (relevant when using 0-RTT).
		if c.enableDatagrams && !c.ConnectionState().SupportsDatagrams.Remote {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeSettingsError), "missing QUIC Datagram support")
			return
		}
		c.AddQlogProducer()
		go func() {
			defer c.RemoveQlogProducer()
			err := c.receiveDatagrams()
			if c.logger != nil {
				c.logger.Debug("receiving datagrams failed", "error", err)
			}
		}()
	}

	c.controlStrHandler(str, fp)
}

func (c *rawConn) sendDatagram(streamID quic.StreamID, b []byte) error {
	// TODO: this creates a lot of garbage and an additional copy
	data := make([]byte, 0, len(b)+8)
	quarterStreamID := uint64(streamID / 4)
	data = quicvarint.Append(data, uint64(streamID/4))
	data = append(data, b...)
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.DatagramCreated{
			QuarterStreamID: quarterStreamID,
			Raw: qlog.RawInfo{
				Length:        len(data),
				PayloadLength: len(b),
			},
		})
	}
	return c.conn.SendDatagram(data)
}

// OwnedDatagramPayload is a DATAGRAM payload whose ownership can move into the transport, and whose
// headroom http3 may use to prepend the quarter stream ID WITHOUT copying the payload.
//
// It is deliberately an interface of primitives rather than a concrete type, because the two things
// that meet here -- http3 and the caller's buffer type -- must not depend on each other. http3 never
// learns what kind of buffer it holds, and the caller never learns how HTTP/3 frames a datagram.
//
// # Contract
//
// Bytes returns the current payload. Prepend(n) must either return n bytes of writable space
// immediately BEFORE the current payload -- extending the payload to include them -- or return nil
// if it cannot. Advance(n) shrinks the payload from the front, undoing a Prepend.
//
// Release returns the payload to its owner and is called exactly once by quic-go, after the bytes
// are in an outgoing packet.
type OwnedDatagramPayload interface {
	quic.DatagramOwner
	Bytes() []byte
	Prepend(n int) []byte
	Advance(n int)
}

// sendDatagramOwned sends one HTTP Datagram while taking ownership of the payload.
//
// # Why the quarter stream ID is prepended in place
//
// The copying version builds `make([]byte, 0, len(b)+8)` and appends both the varint and the whole
// payload into it, so every datagram costs a packet-sized allocation AND a packet-sized copy. Here
// the varint is written into headroom the payload already has, and the payload itself is never
// touched.
//
// # The rollback is part of the contract, not politeness
//
// If the payload has no room for the prefix, or the QUIC layer refuses the datagram, the caller must
// get its buffer back EXACTLY as it handed it over. Callers act on those errors using the payload:
// the CONNECT-IP sender trims it to build an ICMP Packet Too Big, or hands it to the capsule
// fallback. Leaving a quarter stream ID glued to the front would hand them a buffer whose first
// bytes belong to HTTP/3.
//
// A payload with no headroom falls back to the copying path rather than failing, so a caller cannot
// lose datagrams merely because a buffer came from a pool with a different layout.
// transferOwnershipOnSuccess runs send, and releases the payload only when send succeeded.
//
// The rule it encodes is the whole ownership contract of the copying fallback: a nil error means the
// transport consumed the payload, so the caller must not release it and this function does; a non-nil
// error means ownership never left the caller, so nothing is released. Both halves are asserted by
// TestFallbackTransfersOwnershipExactlyOnce, which is why this is a function rather than two inline
// statements: the earlier inline shape had no test that could fail.
func transferOwnershipOnSuccess(payload OwnedDatagramPayload, send func() error) error {
	err := send()
	if err != nil {
		return err
	}
	payload.Release()
	return nil
}

func (c *rawConn) sendDatagramOwned(streamID quic.StreamID, payload OwnedDatagramPayload) error {
	prefixLen := quicvarint.Len(uint64(streamID / 4))
	header := payload.Prepend(prefixLen)
	if header == nil {
		// No headroom: take the copying path. The payload layout is unchanged, but ownership still
		// transfers on success: the caller treats a nil error as "the transport consumed it" and
		// does not release it. sendDatagram only copies bytes, so release here in that case.
		return transferOwnershipOnSuccess(payload, func() error {
			return c.sendDatagram(streamID, payload.Bytes())
		})
	}
	// Write the varint into exactly the headroom that was reserved. Append never reallocates here
	// because header has precisely Len(quarterStreamID) bytes of capacity, and the result is
	// discarded -- the bytes are already in place.
	_ = quicvarint.Append(header[:0], uint64(streamID/4))

	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.DatagramCreated{
			QuarterStreamID: uint64(streamID / 4),
			Raw: qlog.RawInfo{
				Length:        len(payload.Bytes()),
				PayloadLength: len(payload.Bytes()) - prefixLen,
			},
		})
	}

	// The bytes handed to QUIC include the prefix. On success ownership passes to the connection and
	// the caller must not touch the payload again, which is why the rollback runs only on error.
	err := c.conn.SendDatagramOwned(payload.Bytes(), payload)
	if err != nil {
		// Restore the caller's view: remove the quarter stream ID we just wrote.
		payload.Advance(prefixLen)
	}
	return err
}

// sendDatagramsOwned is the batched counterpart of sendDatagramOwned.
//
// # Why the prefixing cannot be interleaved with the sending
//
// The batch is all-or-nothing, and the quarter stream ID is written INTO each payload before it is
// handed over. If payloads were prefixed and sent one at a time, a failure part-way through would
// leave the already-sent payloads owned by the transport and the rest carrying a prefix the caller
// never asked for -- and the caller, having been told the batch failed, would legitimately reuse
// those buffers and put a stray quarter stream ID on the wire.
//
// So every payload is prefixed first, and if ANY single send fails the prefix is rolled back off
// every payload in the batch, restoring exactly the bytes the caller passed in.
//
// # "All-or-nothing" describes admission and ownership
//
// The transport validates the whole batch before queueing any frame. A non-nil return therefore
// means no frame of the batch was queued and the caller owns all of its buffers again, in the
// state it passed them, so it can retry or fall back to capsules without double-releasing.
// Admission still does not promise delivery: DATAGRAM delivery is best-effort by definition
// (RFC 9221). A batch larger than the transport's send-queue capacity (32 payloads) is rejected
// as a whole; callers with larger bursts have to split them into separately admitted batches.
func (c *rawConn) sendDatagramsOwned(streamID quic.StreamID, payloads []OwnedDatagramPayload) error {
	if len(payloads) == 0 {
		return nil
	}
	prefixLen := quicvarint.Len(uint64(streamID / 4))

	// A payload that cannot take the prefix makes the WHOLE batch take the copying route, so a batch
	// is never split across two ownership models.
	if !allPayloadsHaveHeadroom(payloads, prefixLen) {
		return sendDatagramsOwnedCopying(streamID, payloads, c.qlogger, c.conn.SendDatagramsOwned)
	}

	prefixPayloads(payloads, streamID)

	if c.qlogger != nil {
		for _, payload := range payloads {
			c.qlogger.RecordEvent(qlog.DatagramCreated{
				QuarterStreamID: uint64(streamID / 4),
				Raw: qlog.RawInfo{
					Length:        len(payload.Bytes()),
					PayloadLength: len(payload.Bytes()) - prefixLen,
				},
			})
		}
	}

	raw := make([][]byte, len(payloads))
	owners := make([]quic.DatagramOwner, len(payloads))
	for i, payload := range payloads {
		raw[i] = payload.Bytes()
		owners[i] = payload
	}
	err := c.conn.SendDatagramsOwned(raw, owners)
	if err != nil {
		// Roll the prefix back off EVERY payload, so the whole batch is the caller's again.
		clearPrefixes(payloads, prefixLen)
	}
	return err
}

// sendDatagramsOwnedCopying frames payloads that have no headroom into fresh
// slices and submits the copies as ONE owned batch.
//
// Calling SendDatagram in a loop was not an equivalent fallback. A refusal on
// the third payload meant the first two had already been queued, while the
// caller was told the batch failed and still owned every buffer. A retry or a
// capsule fallback at that point duplicated the first two datagrams. Passing
// copied payloads to SendDatagramsOwned keeps its all-or-nothing admission:
// on error it releases nothing and the caller retains every buffer unchanged;
// on acceptance it owns the batch and releases each original payload through
// the transport's normal lifecycle.
func sendDatagramsOwnedCopying(
	streamID quic.StreamID,
	payloads []OwnedDatagramPayload,
	qlogger qlogwriter.Recorder,
	send func([][]byte, []quic.DatagramOwner) error,
) error {
	quarterStreamID := uint64(streamID / 4)
	raw := make([][]byte, len(payloads))
	owners := make([]quic.DatagramOwner, len(payloads))
	for i, payload := range payloads {
		b := payload.Bytes()
		framed := make([]byte, 0, quicvarint.Len(quarterStreamID)+len(b))
		framed = quicvarint.Append(framed, quarterStreamID)
		framed = append(framed, b...)
		if qlogger != nil {
			qlogger.RecordEvent(qlog.DatagramCreated{
				QuarterStreamID: quarterStreamID,
				Raw: qlog.RawInfo{
					Length:        len(framed),
					PayloadLength: len(b),
				},
			})
		}
		raw[i] = framed
		owners[i] = payload
	}
	return send(raw, owners)
}

// allPayloadsHaveHeadroom reports whether EVERY payload can take an n-byte prefix.
//
// It leaves the payloads exactly as it found them. Prepend is the only way to ask the question, so
// it is called and then immediately undone. A batch that will take the copying route must reach
// that route with every buffer byte-identical to what the caller passed in, which is why this is a
// separate pass rather than being folded into the prefixing loop.
func allPayloadsHaveHeadroom(payloads []OwnedDatagramPayload, n int) bool {
	for _, payload := range payloads {
		if payload.Prepend(n) == nil {
			// Everything examined so far has been undone; nothing to restore.
			return false
		}
		payload.Advance(n)
	}
	return true
}

// prefixPayloads writes the quarter stream ID in front of every payload.
func prefixPayloads(payloads []OwnedDatagramPayload, streamID quic.StreamID) {
	n := quicvarint.Len(uint64(streamID / 4))
	for _, payload := range payloads {
		header := payload.Prepend(n)
		if header == nil {
			// Unreachable behind allPayloadsHaveHeadroom, but a nil slice must never be written to.
			continue
		}
		_ = quicvarint.Append(header[:0], uint64(streamID/4))
	}
}

// clearPrefixes removes an n-byte prefix from every payload.
//
// This rollback is what makes a failed batch usable: the caller gets all of its buffers back in
// exactly the layout it handed over, so it can retry, trim for a PTB, or fall back to capsules.
func clearPrefixes(payloads []OwnedDatagramPayload, n int) {
	if n == 0 {
		return
	}
	for _, payload := range payloads {
		payload.Advance(n)
	}
}

func (c *rawConn) receiveDatagrams() error {
	for {
		b, err := c.conn.ReceiveDatagram(context.Background())
		if err != nil {
			return err
		}
		quarterStreamID, n, err := quicvarint.Parse(b)
		if err != nil {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeDatagramError), "")
			return fmt.Errorf("could not read quarter stream id: %w", err)
		}
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.DatagramParsed{
				QuarterStreamID: quarterStreamID,
				Raw: qlog.RawInfo{
					Length:        len(b),
					PayloadLength: len(b) - n,
				},
			})
		}
		if quarterStreamID > maxQuarterStreamID {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeDatagramError), "")
			return fmt.Errorf("invalid quarter stream id: %w", err)
		}
		streamID := quic.StreamID(4 * quarterStreamID)
		c.streamMx.Lock()
		dg, ok := c.streams[streamID]
		c.streamMx.Unlock()
		if !ok {
			continue
		}
		dg.enqueueDatagram(b[n:])
	}
}

// ReceivedSettings returns a channel that is closed once the peer's SETTINGS frame was received.
// Settings can be optained from the Settings method after the channel was closed.
func (c *rawConn) ReceivedSettings() <-chan struct{} { return c.receivedSettings }

// Settings returns the settings received on this connection.
// It is only valid to call this function after the channel returned by ReceivedSettings was closed.
func (c *rawConn) Settings() *Settings { return c.settings }

// WaitForExtendedConnect blocks until the peer's SETTINGS were received.
// It returns an error if the peer didn't enable Extended CONNECT.
func (c *rawConn) WaitForExtendedConnect(ctx context.Context) error {
	connCtx := c.conn.Context()
	select {
	case <-c.receivedSettings:
	case <-connCtx.Done():
		return context.Cause(connCtx)
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	if !c.settings.EnableExtendedConnect {
		return errors.New("http3: server didn't enable Extended CONNECT")
	}
	return nil
}

// AddQlogProducer registers a goroutine or call that may produce qlog events.
// It returns false once the qlogger has been closed.
func (c *rawConn) AddQlogProducer() bool {
	c.qloggerMx.Lock()
	defer c.qloggerMx.Unlock()

	if c.qloggerProducers == 0 {
		return false
	}
	c.qloggerProducers++
	return true
}

// RemoveQlogProducer closes the qlogger when the last producer is removed.
func (c *rawConn) RemoveQlogProducer() {
	c.qloggerMx.Lock()
	defer c.qloggerMx.Unlock()

	if c.qloggerProducers == 0 {
		return
	}
	c.qloggerProducers--
	if c.qloggerProducers == 0 {
		// Closing might block until the trace was written. No producer can be added anymore.
		go c.qlogger.Close()
	}
}
