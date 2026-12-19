package http3

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
	"github.com/sagernet/quic-go/quicvarint"
)

// Tests for the in-place quarter-stream-ID prepend and its rollback.
//
// # What can go wrong here, and why these tests exist
//
// The owned path writes into the caller's buffer instead of copying it. That makes two mistakes
// possible which the copying path could not make:
//
//   - writing a prefix the buffer cannot hold, corrupting whatever precedes it;
//   - leaving the prefix in place when the send fails, so the caller receives a buffer whose first
//     bytes belong to HTTP/3.
//
// The second is the dangerous one. A CONNECT-IP caller that gets DatagramTooLargeError trims the
// buffer and builds an ICMP Packet Too Big from it; a caller that gets ErrDatagramUnsupported hands
// it to the capsule fallback. Either would silently transmit a corrupted packet if the rollback
// were missing, and neither would report anything unusual.

// testOwningPayload is a minimal OwnedDatagramPayload over a byte slice with a fixed headroom,
// mirroring what a pooled buffer offers.
type testOwningPayload struct {
	// storage holds headroom + payload.
	storage []byte
	// start is the index of the first payload byte.
	start int
	// headroom is how much room Prepend may use; it is capped by start.
	headroom int
	releases int
	// onRelease runs when the transport releases the payload.
	onRelease func()
}

func newTestOwningPayload(payload []byte, headroom int) *testOwningPayload {
	storage := make([]byte, headroom+len(payload))
	copy(storage[headroom:], payload)
	return &testOwningPayload{storage: storage, start: headroom, headroom: headroom}
}

func (p *testOwningPayload) Bytes() []byte { return p.storage[p.start:] }

func (p *testOwningPayload) Prepend(n int) []byte {
	if p.start < n {
		return nil
	}
	p.start -= n
	return p.storage[p.start : p.start+n]
}

func (p *testOwningPayload) Advance(n int) { p.start += n }

func (p *testOwningPayload) Release() {
	p.releases++
	if p.onRelease != nil {
		p.onRelease()
	}
}

// payloadBytes returns the payload as the caller would see it, for layout assertions.
func (p *testOwningPayload) payloadBytes() []byte { return p.storage[p.start:] }

// ---------------------------------------------------------------------------
// Quarter stream ID boundaries
// ---------------------------------------------------------------------------

// TestQuarterStreamIDPrependInPlaceAtEveryLengthClass covers §67: the varint length changes with the
// stream ID, and the in-place write must be correct at 1, 2, 4 and 8 bytes.
//
// A stream ID is a long-lived value. A connection that has served enough requests to need a
// multi-byte quarter stream ID must not silently start corrupting datagrams or falling back to the
// copying path.
func TestQuarterStreamIDPrependInPlaceAtEveryLengthClass(t *testing.T) {
	// Quarter stream IDs at each varint boundary, expressed as stream IDs (4x).
	for _, testCase := range []struct {
		name     string
		streamID uint64
		qsid     uint64
		wantLen  int
	}{
		{name: "1byte zero", streamID: 0, qsid: 0, wantLen: 1},
		{name: "1byte max", streamID: 63 * 4, qsid: 63, wantLen: 1},
		{name: "2byte min", streamID: 64 * 4, qsid: 64, wantLen: 2},
		{name: "2byte max", streamID: 16383 * 4, qsid: 16383, wantLen: 2},
		{name: "4byte min", streamID: 16384 * 4, qsid: 16384, wantLen: 4},
		{name: "8byte", streamID: (1 << 40) * 4, qsid: 1 << 40, wantLen: 8},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			payload := []byte("inner-packet-payload")
			// Give exactly the headroom the prefix needs, so any off-by-one is visible.
			owner := newTestOwningPayload(payload, testCase.wantLen)

			prefixLen := quicvarint.Len(uint64(testCase.streamID / 4))
			if prefixLen != testCase.wantLen {
				t.Fatalf("test expectation wrong: varint length is %d, test says %d",
					prefixLen, testCase.wantLen)
			}

			header := owner.Prepend(prefixLen)
			if header == nil {
				t.Fatal("Prepend should have succeeded with exactly enough headroom")
			}
			written := quicvarint.Append(header[:0], uint64(testCase.streamID/4))
			if len(written) != testCase.wantLen {
				t.Fatalf("wrote %d varint bytes, expected %d", len(written), testCase.wantLen)
			}

			// The buffer must now read as: quarter stream ID, then the untouched payload.
			full := owner.Bytes()
			gotQSID, consumed, err := quicvarint.Parse(full)
			if err != nil {
				t.Fatal(err)
			}
			if gotQSID != testCase.qsid {
				t.Fatalf("quarter stream ID round-trip: got %d want %d", gotQSID, testCase.qsid)
			}
			if consumed != testCase.wantLen {
				t.Fatalf("consumed %d bytes, expected %d", consumed, testCase.wantLen)
			}
			if string(full[consumed:]) != string(payload) {
				t.Fatalf("payload was damaged by the prepend: got %q want %q",
					full[consumed:], payload)
			}

			// And the rollback must restore the exact original layout.
			owner.Advance(consumed)
			if string(owner.Bytes()) != string(payload) {
				t.Fatalf("rollback left the buffer wrong: got %q want %q", owner.Bytes(), payload)
			}
			if owner.start != testCase.wantLen {
				t.Fatalf("rollback left start at %d, expected %d", owner.start, testCase.wantLen)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Headroom cases
// ---------------------------------------------------------------------------

// TestPrependSignalsInsufficientHeadroom covers §68: a buffer without room must say so rather than
// writing out of bounds.
//
// A nil return is what makes the copying fallback reachable, so the caller keeps working with a
// buffer from any pool layout.
func TestPrependSignalsInsufficientHeadroom(t *testing.T) {
	payload := []byte("payload")
	for _, headroom := range []int{0, 1, 2, 3, 4, 7} {
		owner := newTestOwningPayload(payload, headroom)
		need := 8
		if got := owner.Prepend(need); got != nil {
			t.Fatalf("headroom=%d: Prepend(%d) must return nil, got %d bytes", headroom, need, len(got))
		}
		// Crucially, a refused Prepend must not have moved the payload.
		if string(owner.Bytes()) != string(payload) {
			t.Fatalf("headroom=%d: a refused Prepend changed the payload: %q", headroom, owner.Bytes())
		}
		// And exactly enough headroom must succeed.
		exact := newTestOwningPayload(payload, need)
		if got := exact.Prepend(need); got == nil {
			t.Fatalf("exactly %d bytes of headroom should suffice", need)
		}
	}
}

// TestMaxQuarterStreamIDFitsInEightBytes pins the §55 concern: the largest quarter stream ID must
// still have a representable prefix, so a long-lived connection never loses the fast path for a
// reason it cannot see.
func TestMaxQuarterStreamIDFitsInEightBytes(t *testing.T) {
	const maxQuarterStreamID = 1<<60 - 1
	length := quicvarint.Len(maxQuarterStreamID)
	if length != 8 {
		t.Fatalf("the maximum quarter stream ID must encode in 8 bytes, got %d", length)
	}
	owner := newTestOwningPayload([]byte("x"), 8)
	if owner.Prepend(8) == nil {
		t.Fatal("8 bytes of headroom must accept the largest quarter stream ID")
	}
}

// ---------------------------------------------------------------------------
// Rollback on refusal
// ---------------------------------------------------------------------------

// TestSendDatagramOwnedFallsBackWithoutHeadroom proves a buffer with no room degrades to the copying
// path instead of failing.
//
// Losing datagrams because a buffer came from a differently-shaped pool would be a correctness bug
// dressed as an optimisation.
// TestFallbackTransfersOwnershipExactlyOnce covers the half of the copying fallback the test below
// cannot reach: WHO releases the payload, and how many times.
//
// The contract is asymmetric on purpose. sendDatagram only copies bytes, so on success the transport
// has consumed the payload and this side releases it exactly once - the caller would otherwise leak
// it, because a nil error tells the caller to stop touching it. On failure ownership never left the
// caller, so this side releases nothing and the caller still owns it.
//
// Before this test existed, the release lived in two inline statements with no assertion that could
// fail: deleting them left every test in this package green while leaking every no-headroom datagram.
func TestFallbackTransfersOwnershipExactlyOnce(t *testing.T) {
	t.Run("success releases exactly once", func(t *testing.T) {
		owner := newTestOwningPayload([]byte("no room"), 0)
		err := transferOwnershipOnSuccess(owner, func() error { return nil })
		if err != nil {
			t.Fatalf("the copying send succeeded but the transfer reported %v", err)
		}
		if owner.releases != 1 {
			t.Fatalf("a successful fallback must release the payload exactly once, got %d", owner.releases)
		}
	})

	t.Run("failure releases nothing", func(t *testing.T) {
		owner := newTestOwningPayload([]byte("no room"), 0)
		sentinel := errors.New("transport refused")
		err := transferOwnershipOnSuccess(owner, func() error { return sentinel })
		if !errors.Is(err, sentinel) {
			t.Fatalf("the transport error must reach the caller unchanged, got %v", err)
		}
		if owner.releases != 0 {
			t.Fatalf("a failed send must leave ownership with the caller, but the payload was released %d times", owner.releases)
		}
	})
}

func TestSendDatagramOwnedFallsBackWithoutHeadroom(t *testing.T) {
	// The copying path itself needs a real quic.Conn, so this test exercises the DECISION it depends
	// on: a payload with no headroom refuses the prepend, which is what routes the send to the
	// copying branch instead of failing.
	owner := newTestOwningPayload([]byte("no room"), 0)
	if owner.Prepend(quicvarint.Len(0)) != nil {
		t.Fatal("a payload with no headroom must refuse the prepend so the fallback is reachable")
	}
	// The fallback sends payload.Bytes() through the ordinary API. Assert the payload is what the
	// caller passed in, i.e. no prefix was written.
	if string(owner.Bytes()) != "no room" {
		t.Fatalf("fallback payload was modified: %q", owner.Bytes())
	}
}

// ---------------------------------------------------------------------------
// Batched owned send: rollback and atomicity
// ---------------------------------------------------------------------------

// TestSendDatagramsOwnedEmptyIsNoOp keeps the degenerate call from reaching the transport.
func TestSendDatagramsOwnedEmptyIsNoOp(t *testing.T) {
	stream := &stateTrackingStream{}
	stream.sendDatagramsOwnedFn = func([]OwnedDatagramPayload) error {
		t.Fatal("an empty batch must not reach the transport")
		return nil
	}
	if err := stream.sendDatagramsOwned(nil); err != nil {
		t.Fatal(err)
	}
}

// TestSendDatagramsOwnedPassesWholeBatchThrough proves the batch is forwarded intact and in order,
// so the ORDER of datagrams on the wire matches the order the caller handed them over.
func TestSendDatagramsOwnedPassesWholeBatchThrough(t *testing.T) {
	var got []string
	stream := &stateTrackingStream{}
	stream.sendDatagramsOwnedFn = func(payloads []OwnedDatagramPayload) error {
		for _, p := range payloads {
			got = append(got, string(p.Bytes()))
		}
		return nil
	}
	want := []string{"a", "b", "c", "d"}
	batch := make([]OwnedDatagramPayload, len(want))
	for i, w := range want {
		batch[i] = newTestOwningPayload([]byte(w), 8)
	}
	if err := stream.sendDatagramsOwned(batch); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d payloads, got %d", len(want), len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("payload %d out of order: got %q want %q", i, got[i], want[i])
		}
	}
}

// TestStreamSendDatagramsOwnedIsWiredToTheTransport guards the plumbing: if Stream.SendDatagramsOwned
// stopped reaching the datagram stream, every batch would be silently dropped.
func TestStreamSendDatagramsOwnedIsWiredToTheTransport(t *testing.T) {
	called := false
	stream := &stateTrackingStream{}
	stream.sendDatagramsOwnedFn = func([]OwnedDatagramPayload) error {
		called = true
		return nil
	}
	s := &Stream{datagramStream: stream}
	if err := s.SendDatagramsOwned([]OwnedDatagramPayload{newTestOwningPayload([]byte("x"), 8)}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("Stream.SendDatagramsOwned did not reach the datagram stream")
	}
}

// ---------------------------------------------------------------------------
// Batch prefix and rollback helpers
// ---------------------------------------------------------------------------

// TestClearPrefixesRestoresEveryPayload is the rollback that makes a failed batch usable.
//
// If only part of the batch were rolled back, the rest would keep a quarter stream ID glued to the
// front. The caller -- having been told the batch failed -- would legitimately reuse those buffers,
// and would transmit a packet with an HTTP/3 varint prepended to it. Nothing would report an error:
// the bytes would simply be wrong on the wire.
func TestClearPrefixesRestoresEveryPayload(t *testing.T) {
	const streamID = quic.StreamID(4 * 12345) // multi-byte quarter stream ID
	n := quicvarint.Len(uint64(streamID / 4))

	originals := []string{"first", "second", "third", "fourth"}
	payloads := make([]OwnedDatagramPayload, len(originals))
	for i, o := range originals {
		payloads[i] = newTestOwningPayload([]byte(o), 8)
	}

	prefixPayloads(payloads, streamID)
	// Each payload must now start with the varint.
	for i, p := range payloads {
		got := p.Bytes()
		if len(got) <= len(originals[i]) {
			t.Fatalf("payload %d was not prefixed", i)
		}
		if string(got[n:]) != originals[i] {
			t.Fatalf("payload %d: prefix corrupted the payload: %q", i, got)
		}
	}

	clearPrefixes(payloads, n)

	for i, p := range payloads {
		if got := string(p.Bytes()); got != originals[i] {
			t.Fatalf("payload %d was not fully restored: got %q want %q", i, got, originals[i])
		}
	}
}

// TestAllPayloadsHaveHeadroomLeavesPayloadsUntouched proves the probe pass is side-effect free.
//
// The check runs BEFORE the decision, so a batch that will take the copying route must reach it
// with every buffer exactly as the caller passed it in.
func TestAllPayloadsHaveHeadroomLeavesPayloadsUntouched(t *testing.T) {
	originals := []string{"aaa", "bbb", "ccc"}
	payloads := make([]OwnedDatagramPayload, len(originals))
	for i, o := range originals {
		payloads[i] = newTestOwningPayload([]byte(o), 8)
	}
	if !allPayloadsHaveHeadroom(payloads, 4) {
		t.Fatal("8 bytes of headroom must accept a 4-byte prefix")
	}
	for i, p := range payloads {
		if got := string(p.Bytes()); got != originals[i] {
			t.Fatalf("payload %d changed by the headroom probe: got %q want %q", i, got, originals[i])
		}
	}
}

// TestAllPayloadsHaveHeadroomIsAllOrNothing proves ONE payload without room rejects the whole batch,
// and that the rejection still leaves every already-probed payload untouched.
func TestAllPayloadsHaveHeadroomIsAllOrNothing(t *testing.T) {
	originals := []string{"has room", "no room"}
	payloads := []OwnedDatagramPayload{
		newTestOwningPayload([]byte(originals[0]), 8),
		newTestOwningPayload([]byte(originals[1]), 0), // no headroom
	}
	if allPayloadsHaveHeadroom(payloads, 4) {
		t.Fatal("a batch containing a payload without room must be rejected as a whole")
	}
	for i, p := range payloads {
		if got := string(p.Bytes()); got != originals[i] {
			t.Fatalf("payload %d changed by a failed probe: got %q want %q", i, got, originals[i])
		}
	}
}

// TestClearPrefixesZeroIsNoOp keeps the fallback route from shifting payloads it never prefixed.
func TestClearPrefixesZeroIsNoOp(t *testing.T) {
	p := newTestOwningPayload([]byte("untouched"), 8)
	clearPrefixes([]OwnedDatagramPayload{p}, 0)
	if got := string(p.Bytes()); got != "untouched" {
		t.Fatalf("a zero-length rollback must not move the payload, got %q", got)
	}
}

// TestSendDatagramsOwnedCopyingIsAtomicOnLastPayloadRefusal covers the
// no-headroom batch path. All three payloads take the copying route, the
// first two fit, and the third exceeds the transport's datagram limit. The
// fallback must submit ONE batch (so the transport can reject it without
// queueing the first two), keep every owner with the caller, and leave the
// original buffer layout untouched for retry or capsule fallback.
func TestSendDatagramsOwnedCopyingIsAtomicOnLastPayloadRefusal(t *testing.T) {
	const streamID = quic.StreamID(4 * 12345) // two-byte quarter-stream-ID prefix
	first := []byte("first-frame")
	second := []byte("second-frame")
	third := make([]byte, 1500) // exceeds the simulated 1400-byte limit once framed
	originals := [][]byte{first, second, third}
	payloads := make([]OwnedDatagramPayload, len(originals))
	for i, original := range originals {
		payloads[i] = newTestOwningPayload(original, 0)
	}

	tooLarge := errors.New("simulated datagram too large")
	const limit = 1400
	batchCalls, transmitted := 0, 0
	send := func(raw [][]byte, owners []quic.DatagramOwner) error {
		batchCalls++
		if len(raw) != len(originals) || len(owners) != len(originals) {
			t.Fatalf("fallback produced raw=%d owners=%d, want %d", len(raw), len(owners), len(originals))
		}
		for i, framed := range raw {
			gotQSID, consumed, err := quicvarint.Parse(framed)
			if err != nil {
				t.Fatalf("framed payload %d has no valid prefix: %v", i, err)
			}
			if gotQSID != uint64(streamID/4) {
				t.Fatalf("payload %d quarter stream ID=%d, want %d", i, gotQSID, streamID/4)
			}
			if string(framed[consumed:]) != string(originals[i]) {
				t.Fatalf("payload %d copy changed: got %q", i, framed[consumed:])
			}
			if len(framed) > limit {
				return fmt.Errorf("%w: payload %d is %d bytes", tooLarge, i, len(framed))
			}
		}
		// Only a fully admitted batch takes ownership. On the refusal above
		// nothing has been released, mirroring SendDatagramsOwned.
		transmitted += len(owners)
		for _, owner := range owners {
			owner.Release()
		}
		return nil
	}

	err := sendDatagramsOwnedCopying(streamID, payloads, nil, send)
	if !errors.Is(err, tooLarge) {
		t.Fatalf("batch error = %v, want %v", err, tooLarge)
	}
	if batchCalls != 1 {
		t.Fatalf("fallback made %d send calls for one batch, want exactly 1", batchCalls)
	}
	if transmitted != 0 {
		t.Fatalf("a refused batch transmitted %d frames", transmitted)
	}
	for i, owner := range payloads {
		p := owner.(*testOwningPayload)
		if p.releases != 0 {
			t.Fatalf("payload %d was released %d times after batch refusal", i, p.releases)
		}
		if p.start != 0 || string(p.Bytes()) != string(originals[i]) {
			t.Fatalf("payload %d changed after batch refusal: start=%d bytes=%q", i, p.start, p.Bytes())
		}
	}
}

// TestSendDatagramsOwnedCopyingTransfersAcceptedBatchOnce checks the other
// side of admission: accepted copies cause each original owner to release
// exactly once, while the originals themselves stay at their caller layout.
func TestSendDatagramsOwnedCopyingTransfersAcceptedBatchOnce(t *testing.T) {
	const streamID = quic.StreamID(4 * 1000)
	originals := [][]byte{[]byte("a"), []byte("bb"), []byte("ccc")}
	payloads := make([]OwnedDatagramPayload, len(originals))
	for i, original := range originals {
		payloads[i] = newTestOwningPayload(original, 0)
	}
	batchCalls := 0
	send := func(raw [][]byte, owners []quic.DatagramOwner) error {
		batchCalls++
		if len(raw) != len(originals) || len(owners) != len(originals) {
			t.Fatalf("fallback produced raw=%d owners=%d, want %d", len(raw), len(owners), len(originals))
		}
		for i, framed := range raw {
			gotQSID, consumed, err := quicvarint.Parse(framed)
			if err != nil || gotQSID != uint64(streamID/4) {
				t.Fatalf("payload %d prefix=(%d,%v), want %d: %v", i, gotQSID, err, streamID/4, err)
			}
			if string(framed[consumed:]) != string(originals[i]) {
				t.Fatalf("payload %d copy changed: got %q", i, framed[consumed:])
			}
		}
		for _, owner := range owners {
			owner.Release()
		}
		return nil
	}
	if err := sendDatagramsOwnedCopying(streamID, payloads, nil, send); err != nil {
		t.Fatalf("accepted batch returned %v", err)
	}
	if batchCalls != 1 {
		t.Fatalf("fallback made %d send calls, want exactly 1", batchCalls)
	}
	for i, owner := range payloads {
		p := owner.(*testOwningPayload)
		if p.releases != 1 {
			t.Fatalf("payload %d releases=%d, want 1", i, p.releases)
		}
		if p.start != 0 || string(p.Bytes()) != string(originals[i]) {
			t.Fatalf("payload %d original changed after copy transfer: start=%d bytes=%q", i, p.start, p.Bytes())
		}
	}
}

// captureDatagramQlog is a minimal qlogwriter.Recorder; only RecordEvent is
// observed. It is deliberately not goroutine-safe: the copying helper records
// on the calling goroutine, before it submits the batch.
type captureDatagramQlog struct {
	events []qlogwriter.Event
}

func (r *captureDatagramQlog) RecordEvent(event qlogwriter.Event) {
	r.events = append(r.events, event)
}

func (r *captureDatagramQlog) Close() error { return nil }

// TestSendDatagramsOwnedCopyingQlogAndCopiedBytesAreIndependent checks the
// copying path at its ownership hand-off point. The send function receives
// the newly allocated wires, and before it consumes them it overwrites the
// caller's buffers with poison. If the helper had passed the caller's
// buffers through instead of framing fresh copies, the wires would change
// underneath it. The qlog events must also describe the same datagrams the
// old per-payload sendDatagram recorded: one DatagramCreated per payload,
// with total length including the quarter-stream-ID prefix and payload
// length excluding it.
func TestSendDatagramsOwnedCopyingQlogAndCopiedBytesAreIndependent(t *testing.T) {
	const streamID = quic.StreamID(4 * 12345) // 2-byte quarter-stream-ID prefix
	prefixLen := quicvarint.Len(uint64(streamID / 4))
	originals := [][]byte{{}, []byte("one"), bytes.Repeat([]byte{0xab}, 17)}
	payloads := make([]OwnedDatagramPayload, len(originals))
	for i, original := range originals {
		payloads[i] = newTestOwningPayload(original, 0)
	}

	qlogger := &captureDatagramQlog{}
	captured := make([][]byte, len(originals))
	calls := 0
	send := func(raw [][]byte, owners []quic.DatagramOwner) error {
		calls++
		if len(raw) != len(originals) || len(owners) != len(originals) {
			t.Fatalf("framing produced raw=%d owners=%d, want %d", len(raw), len(owners), len(originals))
		}
		for i := range raw {
			owner := owners[i].(*testOwningPayload)
			if owner.releases != 0 {
				t.Fatalf("payload %d was released before the transport consumed its wire bytes", i)
			}
			want := append(quicvarint.Append(nil, uint64(streamID/4)), originals[i]...)
			if !bytes.Equal(raw[i], want) {
				t.Fatalf("wire %d = %x, want %x", i, raw[i], want)
			}
			if len(owner.Bytes()) > 0 && &raw[i][len(raw[i])-1] == &owner.Bytes()[len(owner.Bytes())-1] {
				t.Fatalf("wire %d aliases the caller's payload buffer", i)
			}
			captured[i] = append([]byte(nil), raw[i]...)
			// The transport still has to serialize raw[i]. Poisoning the
			// original must not be observable through the copy.
			for j := range owner.storage {
				owner.storage[j] = 0xEE
			}
			if !bytes.Equal(raw[i], want) {
				t.Fatalf("wire %d changed after the caller's buffer was poisoned: %x", i, raw[i])
			}
			owners[i].Release()
			if owner.releases != 1 {
				t.Fatalf("payload %d releases=%d after serialization, want 1", i, owner.releases)
			}
		}
		return nil
	}

	if err := sendDatagramsOwnedCopying(streamID, payloads, qlogger, send); err != nil {
		t.Fatalf("copying batch returned %v", err)
	}
	if calls != 1 {
		t.Fatalf("copying batch made %d send calls, want 1", calls)
	}
	for i := range captured {
		want := append(quicvarint.Append(nil, uint64(streamID/4)), originals[i]...)
		if !bytes.Equal(captured[i], want) {
			t.Fatalf("captured wire %d = %x, want %x", i, captured[i], want)
		}
	}
	if len(qlogger.events) != len(originals) {
		t.Fatalf("qlog recorded %d events, want one per payload (%d)", len(qlogger.events), len(originals))
	}
	for i, event := range qlogger.events {
		created, ok := event.(qlog.DatagramCreated)
		if !ok {
			t.Fatalf("qlog event %d has type %T, want qlog.DatagramCreated", i, event)
		}
		if created.QuarterStreamID != uint64(streamID/4) {
			t.Fatalf("qlog event %d quarter stream ID=%d, want %d", i, created.QuarterStreamID, streamID/4)
		}
		if created.Raw.Length != prefixLen+len(originals[i]) {
			t.Fatalf("qlog event %d raw length=%d, want %d", i, created.Raw.Length, prefixLen+len(originals[i]))
		}
		if created.Raw.PayloadLength != len(originals[i]) {
			t.Fatalf("qlog event %d payload length=%d, want %d", i, created.Raw.PayloadLength, len(originals[i]))
		}
	}
}

// TestSendDatagramsOwnedCopyingRefusalFromClosedConnectionPreservesCallerBuffers
// is the closed-connection side of the copying path: the transport refuses
// the one batch without transferring ownership. Zero owners may be released,
// every buffer must retain both its layout and its bytes so a capsule
// fallback can use it, and the framing must still have been submitted as one
// batch (not as a loop that could have partially queued earlier payloads).
func TestSendDatagramsOwnedCopyingRefusalFromClosedConnectionPreservesCallerBuffers(t *testing.T) {
	const streamID = quic.StreamID(4 * 12345)
	originals := [][]byte{[]byte("first"), []byte("second"), []byte("third")}
	payloads := make([]OwnedDatagramPayload, len(originals))
	for i, original := range originals {
		payloads[i] = newTestOwningPayload(original, 0)
	}
	closed := errors.New("connection closed while waiting for send-queue room")
	calls := 0
	send := func(raw [][]byte, owners []quic.DatagramOwner) error {
		calls++
		if len(raw) != len(originals) || len(owners) != len(originals) {
			t.Fatalf("framing produced raw=%d owners=%d, want %d", len(raw), len(owners), len(originals))
		}
		for i := range raw {
			gotQSID, consumed, err := quicvarint.Parse(raw[i])
			if err != nil || gotQSID != uint64(streamID/4) {
				t.Fatalf("wire %d prefix=(%d,%v), want %d: %v", i, gotQSID, err, streamID/4, err)
			}
			if !bytes.Equal(raw[i][consumed:], originals[i]) {
				t.Fatalf("wire %d payload=%q, want %q", i, raw[i][consumed:], originals[i])
			}
		}
		return closed
	}
	if err := sendDatagramsOwnedCopying(streamID, payloads, nil, send); !errors.Is(err, closed) {
		t.Fatalf("copying batch error=%v, want %v", err, closed)
	}
	if calls != 1 {
		t.Fatalf("copying batch made %d send calls, want 1", calls)
	}
	for i, owner := range payloads {
		p := owner.(*testOwningPayload)
		if p.releases != 0 {
			t.Fatalf("payload %d released %d times after the transport refused the batch", i, p.releases)
		}
		if p.start != 0 || !bytes.Equal(p.Bytes(), originals[i]) {
			t.Fatalf("payload %d changed after refusal: start=%d bytes=%x", i, p.start, p.Bytes())
		}
	}
}
