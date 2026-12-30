package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

// R262 adversarial review probe, test-only and not part of candidate commit.
// RequestStream.Close closes only the send direction. QUIC's Stream.Context is canceled on that
// write-side close, so attaching receive discard to it must not destroy receive-side datagrams
// while the response stream remains active.
func TestR262SendHalfCloseMustPreserveReceiveDatagrams(t *testing.T) {
	c := msSetup(t, 1)
	payload := []byte("r262-server-to-client-datagram-after-request-FIN")
	if err := c.reqs[0].Close(); err != nil {
		t.Fatalf("close request send side: %v", err)
	}
	select {
	case <-c.reqs[0].Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("request send-side context was not canceled by Close")
	}
	// Let the context AfterFunc callback run and remove the client stream if the candidate does so.
	time.Sleep(200 * time.Millisecond)
	clientRaw := c.reqs[0].conn
	clientRaw.streamMx.Lock()
	clientStreamsAfterClose := len(clientRaw.streams)
	clientRaw.streamMx.Unlock()

	if err := c.handles[0].stream.SendDatagram(payload); err != nil {
		t.Fatalf("server SendDatagram after client request FIN: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := c.reqs[0].ReceiveDatagram(ctx)
	t.Logf("R262_HALFCLOSE_PROBE client_streams_after_send_close=%d received_bytes=%d err=%v", clientStreamsAfterClose, len(got), err)
	if err != nil {
		t.Fatalf("receive-direction datagram lost after local send-side Close: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("received datagram=%q want %q", got, payload)
	}
}

// Candidate leaves closeReceive(e) non-discarding for every error. Explicit CancelRead calls
// closeReceive with a StreamError, not io.EOF, and does not cancel the send-side Context. Probe
// the two receive-close contracts directly on the production state object.
func TestR262ReceiveCloseQueueSemantics(t *testing.T) {
	canceled := &stateTrackingStream{hasData: make(chan struct{}, 1)}
	canceled.enqueueDatagram([]byte("r262-cancel-queued-payload"))
	canceled.closeReceive(errors.New("receive canceled"))
	t.Logf("R262_RECEIVE_CLOSE path=cancel_closeReceive queue_entries=%d payload_bytes=%d recvErr=%v", len(canceled.queue), func() int {
		n := 0
		for _, p := range canceled.queue {
			n += len(p)
		}
		return n
	}(), canceled.recvErr)
	if len(canceled.queue) != 0 {
		t.Errorf("explicit receive cancellation retained %d queued datagrams", len(canceled.queue))
	}
	eof := &stateTrackingStream{hasData: make(chan struct{}, 1)}
	eof.enqueueDatagram([]byte("r262-eof-queued-payload"))
	eof.closeReceive(io.EOF)
	t.Logf("R262_RECEIVE_CLOSE path=graceful_EOF queue_entries=%d recvErr=%v", len(eof.queue), eof.recvErr)
	if len(eof.queue) != 1 {
		t.Errorf("graceful Read EOF discarded queued datagrams: len=%d", len(eof.queue))
	}
}
