package quic_test

// End-to-end ownership proof for Conn.SendDatagramsOwned over a real loopback
// QUIC connection. The unit tests in owned_datagram_test.go drive the queue in
// isolation; this test drives the whole path -- validation, batch admission,
// packetizer serialization, wire delivery, and the owner.Release call -- and
// checks all three observable outcomes:
//
//   - an accepted batch is delivered intact and every owner is released exactly
//     once, after the payload bytes have been serialized;
//   - a batch with an oversized last payload is refused atomically: the first
//     two datagrams never reach the peer, no owner is released, and the caller's
//     buffers are still intact for a retry or capsule fallback.
//
// This is the transport half of the http3 no-headroom copying fix: that path
// now hands copied payloads to exactly this API, so its admission behavior is
// what makes the HTTP/3 batch atomic.

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
)

type ownedBatchTestOwner struct {
	mu       sync.Mutex
	payload  []byte
	releases int
	snapshot []byte
	poison   byte
}

func (o *ownedBatchTestOwner) Release() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.releases++
	o.snapshot = append([]byte(nil), o.payload...)
	if o.poison != 0 {
		for i := range o.payload {
			o.payload[i] = o.poison
		}
	}
}

func (o *ownedBatchTestOwner) releaseCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.releases
}

func (o *ownedBatchTestOwner) releaseSnapshot() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]byte(nil), o.snapshot...)
}

func TestSendDatagramsOwnedLoopbackSuccessAndAtomicRefusal(t *testing.T) {
	certificate := testCertificate(t)
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"datagram-owned-integration-test"},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	type acceptResult struct {
		conn *quic.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, acceptErr := listener.Accept(ctx)
		accepted <- acceptResult{conn: conn, err: acceptErr}
	}()

	clientConn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, // loopback self-signed certificate
		NextProtos:         []string{"datagram-owned-integration-test"},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.CloseWithError(0, "") })

	var serverConn *quic.Conn
	select {
	case result := <-accepted:
		if result.err != nil {
			t.Fatalf("accept: %v", result.err)
		}
		serverConn = result.conn
	case <-ctx.Done():
		t.Fatalf("accept timed out: %v", context.Cause(ctx))
	}
	t.Cleanup(func() { _ = serverConn.CloseWithError(0, "") })

	select {
	case <-serverConn.HandshakeComplete():
	case <-ctx.Done():
		t.Fatalf("server handshake timed out: %v", context.Cause(ctx))
	}
	select {
	case <-clientConn.HandshakeComplete():
	case <-ctx.Done():
		t.Fatalf("client handshake timed out: %v", context.Cause(ctx))
	}

	// Happy path: three datagrams in one batch, all delivered in order, each
	// owner released exactly once with the original bytes observed at release.
	payloads := [][]byte{
		[]byte("first-owned-datagram"),
		[]byte("second-owned-datagram"),
		[]byte("third-owned-datagram"),
	}
	wantPayloads := make([][]byte, len(payloads))
	for i := range payloads {
		wantPayloads[i] = append([]byte(nil), payloads[i]...)
	}
	owners := make([]*ownedBatchTestOwner, len(payloads))
	interfaces := make([]quic.DatagramOwner, len(payloads))
	for i, payload := range payloads {
		owners[i] = &ownedBatchTestOwner{payload: payload, poison: 0xA5}
		interfaces[i] = owners[i]
	}
	if err := serverConn.SendDatagramsOwned(payloads, interfaces); err != nil {
		t.Fatalf("SendDatagramsOwned accepted batch: %v", err)
	}
	for i := range payloads {
		received, receiveErr := clientConn.ReceiveDatagram(ctx)
		if receiveErr != nil {
			t.Fatalf("client ReceiveDatagram %d: %v", i, receiveErr)
		}
		if string(received) != string(wantPayloads[i]) {
			t.Fatalf("received datagram %d = %q, want %q", i, received, wantPayloads[i])
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		released := 0
		for _, owner := range owners {
			if owner.releaseCount() > 0 {
				released++
			}
		}
		if released == len(owners) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d accepted owners were released", released, len(owners))
		}
		time.Sleep(time.Millisecond)
	}
	for i, owner := range owners {
		if got := owner.releaseCount(); got != 1 {
			t.Fatalf("accepted owner %d released %d times, want exactly 1", i, got)
		}
		if got := owner.releaseSnapshot(); string(got) != string(wantPayloads[i]) {
			t.Fatalf("owner %d observed %q at release, want %q", i, got, wantPayloads[i])
		}
	}

	// Atomic refusal: the first two payloads are valid, the third is larger
	// than one packet. The batch must be refused whole -- no owner released,
	// no buffer touched, and none of the earlier payloads reaches the peer.
	goodFirst := []byte("would-have-been-sent-first")
	goodSecond := []byte("would-have-been-sent-second")
	tooBig := make([]byte, 8*1024)
	refusedPayloads := [][]byte{goodFirst, goodSecond, tooBig}
	wantRefused := make([][]byte, len(refusedPayloads))
	for i := range refusedPayloads {
		wantRefused[i] = append([]byte(nil), refusedPayloads[i]...)
	}
	refusedOwners := make([]*ownedBatchTestOwner, len(refusedPayloads))
	refusedInterfaces := make([]quic.DatagramOwner, len(refusedPayloads))
	for i, payload := range refusedPayloads {
		refusedOwners[i] = &ownedBatchTestOwner{payload: payload, poison: 0xA5}
		refusedInterfaces[i] = refusedOwners[i]
	}
	err = serverConn.SendDatagramsOwned(refusedPayloads, refusedInterfaces)
	if err == nil {
		t.Fatal("a batch whose last payload is oversized must be refused")
	}
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("refused batch error = %v (%T), want *quic.DatagramTooLargeError", err, err)
	}
	for i, owner := range refusedOwners {
		if got := owner.releaseCount(); got != 0 {
			t.Fatalf("refused owner %d was released %d times, want 0", i, got)
		}
		if string(owner.payload) != string(wantRefused[i]) {
			t.Fatalf("refused owner %d payload changed after refusal", i)
		}
	}
	noDatagramCtx, noDatagramCancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer noDatagramCancel()
	if unexpected, receiveErr := clientConn.ReceiveDatagram(noDatagramCtx); receiveErr == nil {
		t.Fatalf("refused batch leaked a datagram to the peer: %q", unexpected)
	} else if !errors.Is(receiveErr, context.DeadlineExceeded) {
		t.Fatalf("waiting for a leaked datagram failed with %v, want deadline exceeded", receiveErr)
	}
}
