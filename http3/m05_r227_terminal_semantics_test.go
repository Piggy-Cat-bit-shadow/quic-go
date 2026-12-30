package http3

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func r227ClientQueue(req *RequestStream) (entries, payloadBytes int) {
	st, ok := req.str.datagramStream.(*stateTrackingStream)
	if !ok {
		return -1, -1
	}
	st.mx.Lock()
	defer st.mx.Unlock()
	for _, payload := range st.queue {
		payloadBytes += len(payload)
	}
	return len(st.queue), payloadBytes
}

func r227ReceiveAfterWriteHalfClose(t *testing.T, c *msClient, payload []byte) {
	t.Helper()
	if err := c.handles[0].stream.SendDatagram(payload); err != nil {
		t.Fatalf("server SendDatagram after client write half-close: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := c.reqs[0].ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("receive-direction datagram lost after write half-close: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("received datagram=%q want %q", got, payload)
	}
}

func TestR227M05WriteHalfCloseVariantsPreserveReceive(t *testing.T) {
	payload := []byte("r227-server-to-client-after-write-terminal")

	t.Run("RequestStream.Close", func(t *testing.T) {
		c := msSetup(t, 1)
		if err := c.reqs[0].Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-c.reqs[0].Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("send-side context not canceled")
		}
		time.Sleep(100 * time.Millisecond)
		r227ReceiveAfterWriteHalfClose(t, c, payload)
	})

	t.Run("CancelWrite", func(t *testing.T) {
		c := msSetup(t, 1)
		c.reqs[0].CancelWrite(0)
		select {
		case <-c.reqs[0].Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("send-side context not canceled")
		}
		time.Sleep(100 * time.Millisecond)
		r227ReceiveAfterWriteHalfClose(t, c, payload)
	})

	t.Run("PeerStopSending", func(t *testing.T) {
		c := msSetup(t, 1)
		c.handles[0].stream.CancelRead(0) // sends STOP_SENDING to client's send half
		select {
		case <-c.reqs[0].Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("client send-side context not canceled by peer STOP_SENDING")
		}
		time.Sleep(100 * time.Millisecond)
		r227ReceiveAfterWriteHalfClose(t, c, payload)
	})
}

func TestR227M05CancelReadDiscardsQueuedDatagrams(t *testing.T) {
	c := msSetup(t, 1)
	for i := 0; i < 3; i++ {
		if err := c.handles[0].stream.SendDatagram([]byte("r227-cancelread-queued")); err != nil {
			t.Fatalf("server SendDatagram %d: %v", i, err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		entries, payload := r227ClientQueue(c.reqs[0])
		if entries == 3 && payload == 3*len("r227-cancelread-queued") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("client queue did not fill before CancelRead: entries=%d bytes=%d", entries, payload)
		}
		time.Sleep(time.Millisecond)
	}
	c.reqs[0].CancelRead(0)
	entries, payload := r227ClientQueue(c.reqs[0])
	if entries != 0 || payload != 0 {
		t.Fatalf("CancelRead retained queue entries=%d bytes=%d", entries, payload)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := c.reqs[0].ReceiveDatagram(ctx); err == nil {
		t.Fatal("ReceiveDatagram succeeded after explicit CancelRead")
	}
	if err := c.reqs[0].Close(); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for {
		c.reqs[0].conn.streamMx.Lock()
		remaining := len(c.reqs[0].conn.streams)
		c.reqs[0].conn.streamMx.Unlock()
		if remaining == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("raw stream remained after CancelRead+Close: %d", remaining)
		}
		time.Sleep(time.Millisecond)
	}
}

// Rapidly cancel both directions after stream insertion and close the
// connection. This stresses the insert/arm/terminal-sweep ordering and ensures
// no stream entry survives because a completion callback ran too early.
func TestR227M05ImmediateCancelAndConnectionCloseNoStaleStreams(t *testing.T) {
	for iteration := 0; iteration < 8; iteration++ {
		c := msSetup(t, 1)
		c.reqs[0].CancelWrite(0)
		c.closeNow()
		if done := c.waitHandlers(3 * time.Second); done != 1 {
			t.Fatalf("iteration %d handlers done=%d", iteration, done)
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			clientOwned, serverOwned := r227RawStreamCounts(c)
			clientQueued, clientBytes := r227ClientQueue(c.reqs[0])
			_, _, serverQueued, serverBytes := r227QueueSnapshot(c.handles)
			if clientOwned == 0 && serverOwned == 0 && clientQueued == 0 && clientBytes == 0 && serverQueued == 0 && serverBytes == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("iteration %d stale state clientOwned=%d serverOwned=%d queues=%d/%d,%d/%d", iteration, clientOwned, serverOwned, clientQueued, clientBytes, serverQueued, serverBytes)
			}
			time.Sleep(time.Millisecond)
		}
	}
}
