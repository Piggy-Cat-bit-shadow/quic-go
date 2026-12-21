package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"testing"
	"time"
)

// TestLoopbackResetAfterFINDequeuedReturnsRemoteError uses the public Stream
// API and a real QUIC connection to reproduce the reset-after-dequeue order:
// the sender writes 500 reliable bytes, marks the reliable boundary, writes
// 300 more bytes and closes (FIN). The receiver reads one byte, so the FIN
// frame becomes its current frame. The sender then calls CancelWrite after
// Close, which sends RESET_STREAM_AT with ReliableSize 500 after FIN. The
// receiver's next Read must deliver the remaining reliable data and the remote
// *StreamError (not io.EOF) in the same call.
func TestLoopbackResetAfterFINDequeuedReturnsRemoteError(t *testing.T) {
	alpn := "r23-reset-after-fin-dequeued"
	serverTLS := &tls.Config{Certificates: []tls.Certificate{r23TestCertificate(t)}, NextProtos: []string{alpn}}
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}}
	newConfig := func() *Config {
		return &Config{
			MaxIncomingStreams:               100,
			MaxIncomingUniStreams:            100,
			EnableStreamResetPartialDelivery: true,
		}
	}
	listener, err := ListenAddr("127.0.0.1:0", serverTLS, newConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	type acceptResult struct {
		conn *Conn
		err  error
	}
	serverConnCh := make(chan acceptResult, 1)
	go func() {
		conn, acceptErr := listener.Accept(ctx)
		serverConnCh <- acceptResult{conn: conn, err: acceptErr}
	}()
	clientConn, err := DialAddr(ctx, listener.Addr().String(), clientTLS, newConfig())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.CloseWithError(0, "") })
	var serverConn *Conn
	select {
	case result := <-serverConnCh:
		if result.err != nil {
			t.Fatalf("accept: %v", result.err)
		}
		serverConn = result.conn
	case <-ctx.Done():
		t.Fatalf("server accept timeout: %v", context.Cause(ctx))
	}
	t.Cleanup(func() { _ = serverConn.CloseWithError(0, "") })

	type streamResult struct {
		str *Stream
		err error
	}
	serverStreamCh := make(chan streamResult, 1)
	go func() {
		str, acceptErr := serverConn.AcceptStream(ctx)
		serverStreamCh <- streamResult{str: str, err: acceptErr}
	}()

	clientStream, err := clientConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	payload := make([]byte, 800)
	for i := range payload {
		payload[i] = byte(i)
	}
	if _, err := clientStream.Write(payload[:500]); err != nil {
		t.Fatalf("client Write(500): %v", err)
	}
	clientStream.SetReliableBoundary()
	if _, err := clientStream.Write(payload[500:]); err != nil {
		t.Fatalf("client Write(300): %v", err)
	}
	if err := clientStream.Close(); err != nil {
		t.Fatalf("client Close: %v", err)
	}

	var serverStream *Stream
	select {
	case result := <-serverStreamCh:
		if result.err != nil {
			t.Fatalf("AcceptStream: %v", result.err)
		}
		serverStream = result.str
	case <-ctx.Done():
		t.Fatal("AcceptStream timeout")
	}
	if err := serverStream.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 1)
	if n, err := io.ReadFull(serverStream, first); n != 1 || err != nil {
		t.Fatalf("server read first byte: n=%d err=%v", n, err)
	}
	if first[0] != payload[0] {
		t.Fatalf("first byte = %d, want %d", first[0], payload[0])
	}

	// The FIN frame is now the current frame and currentFrameIsLast was cached
	// as true. CancelWrite after Close sends RESET_STREAM_AT with the reliable
	// boundary at 500. Wait until the receiver handled the reset frame.
	clientStream.CancelWrite(7)
	deadline := time.Now().Add(10 * time.Second)
	for {
		serverStream.receiveStr.mutex.Lock()
		cancelledRemotely := serverStream.receiveStr.cancelledRemotely
		serverStream.receiveStr.mutex.Unlock()
		if cancelledRemotely {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("receiver never observed RESET_STREAM_AT after FIN")
		}
		time.Sleep(time.Millisecond)
	}

	rest := make([]byte, 4096)
	n, err := serverStream.Read(rest)
	// The sender may coalesce both writes into one 800-byte FIN frame (after
	// reading one byte, 799 remain) or send 500 + 300-byte frames (only the
	// first 500-byte frame is current; 499 remain). In both cases the late
	// RESET_STREAM_AT makes the current frame non-final and the reliable
	// boundary effective in the same Read.
	t.Logf("Read after late RESET_STREAM_AT: n=%d err=%v (%T)", n, err, err)
	if n != 499 && n != 799 {
		t.Fatalf("Read after late RESET_STREAM_AT: n=%d, want 499 or 799", n)
	}
	if !bytes.Equal(rest[:n], payload[1:1+n]) {
		t.Fatal("Read after late RESET_STREAM_AT returned different payload")
	}
	if err == io.EOF {
		t.Fatalf("Read after late RESET_STREAM_AT returned io.EOF, want remote *StreamError code 7")
	}
	var streamErr *StreamError
	if !errors.As(err, &streamErr) || streamErr == nil || !streamErr.Remote || streamErr.ErrorCode != 7 {
		t.Fatalf("Read after late RESET_STREAM_AT: error = %v (%T), want remote *StreamError code 7", err, err)
	}
	if n, err := serverStream.Read(make([]byte, 16)); n != 0 || err != streamErr {
		t.Fatalf("second Read after late RESET_STREAM_AT: n=%d err=%v, want 0 %v", n, err, streamErr)
	}
	if n, err := serverStream.Peek(make([]byte, 16)); n != 0 || err != streamErr {
		t.Fatalf("Peek after late RESET_STREAM_AT: n=%d err=%v, want 0 %v", n, err, streamErr)
	}

	// The connection survives the stream-local reset: a later stream works.
	serverAcceptCh := make(chan streamResult, 1)
	go func() {
		str, acceptErr := serverConn.AcceptStream(ctx)
		serverAcceptCh <- streamResult{str: str, err: acceptErr}
	}()
	nextClient, err := clientConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream after reset: %v", err)
	}
	if _, err := nextClient.Write([]byte("next-stream")); err != nil {
		t.Fatalf("write next stream: %v", err)
	}
	if err := nextClient.Close(); err != nil {
		t.Fatalf("close next stream: %v", err)
	}
	var nextServer *Stream
	select {
	case result := <-serverAcceptCh:
		if result.err != nil {
			t.Fatalf("accept next stream: %v", result.err)
		}
		nextServer = result.str
	case <-ctx.Done():
		t.Fatal("next stream accept timeout")
	}
	nextPayload, err := io.ReadAll(nextServer)
	if err != nil || string(nextPayload) != "next-stream" {
		t.Fatalf("next stream payload = %q err=%v, want %q", nextPayload, err, "next-stream")
	}
	_ = nextServer.Close()
	_ = nextClient.Close()
}
