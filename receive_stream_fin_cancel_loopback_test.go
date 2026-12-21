package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"
)

// TestLoopbackCompleteFINThenCancelReadKeepsEOF exercises the public QUIC
// Stream API over a real loopback connection: the server reads the client's
// complete FIN to io.EOF, calls CancelRead (the documented no-op), then reads
// and peeks again. Both must stay io.EOF, the send direction must still be
// usable for the acknowledgement, and a second stream on the same connection
// must work.
func TestLoopbackCompleteFINThenCancelReadKeepsEOF(t *testing.T) {
	alpn := "r23-complete-fin-then-cancel"
	serverTLS := &tls.Config{Certificates: []tls.Certificate{r23TestCertificate(t)}, NextProtos: []string{alpn}}
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}}
	quicConfig := func() *Config {
		return &Config{MaxIncomingStreams: 100, MaxIncomingUniStreams: 100}
	}
	listener, err := ListenAddr("127.0.0.1:0", serverTLS, quicConfig())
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
	clientConn, err := DialAddr(ctx, listener.Addr().String(), clientTLS, quicConfig())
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

	payload := []byte("raw QUIC complete FIN payload")
	serverResult := make(chan error, 1)
	go func() {
		serverResult <- func() error {
			str, err := serverConn.AcceptStream(ctx)
			if err != nil {
				return fmt.Errorf("server AcceptStream: %w", err)
			}
			got, err := io.ReadAll(str)
			if err != nil {
				return fmt.Errorf("server io.ReadAll to EOF: %w", err)
			}
			if string(got) != string(payload) {
				return fmt.Errorf("server payload = %q, want %q", got, payload)
			}
			str.CancelRead(1)
			if n, readErr := str.Read(make([]byte, 16)); n != 0 || readErr != io.EOF {
				return fmt.Errorf("server Read after complete FIN + CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, readErr, readErr)
			}
			if n, readErr := str.Peek(make([]byte, 16)); n != 0 || readErr != io.EOF {
				return fmt.Errorf("server Peek after complete FIN + CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, readErr, readErr)
			}
			str.CancelRead(2)
			if n, readErr := str.Read(make([]byte, 16)); n != 0 || readErr != io.EOF {
				return fmt.Errorf("server Read after duplicate CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, readErr, readErr)
			}
			if _, err := str.Write([]byte("ack")); err != nil {
				return fmt.Errorf("server Write after CancelRead: %w", err)
			}
			if err := str.Close(); err != nil {
				return fmt.Errorf("server Close after CancelRead: %w", err)
			}
			return nil
		}()
	}()

	clientStream, err := clientConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("client OpenStreamSync: %v", err)
	}
	if _, err := clientStream.Write(payload); err != nil {
		t.Fatalf("client Write: %v", err)
	}
	if err := clientStream.Close(); err != nil {
		t.Fatalf("client Close (FIN): %v", err)
	}
	if err := clientStream.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("client SetReadDeadline: %v", err)
	}
	ack := make([]byte, 3)
	if _, err := io.ReadFull(clientStream, ack); err != nil {
		t.Fatalf("client ReadFull(ack): %v", err)
	}
	if err := clientStream.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("client clear ReadDeadline: %v", err)
	}
	if string(ack) != "ack" {
		t.Fatalf("client acknowledgement = %q, want %q", ack, "ack")
	}
	select {
	case resultErr := <-serverResult:
		if resultErr != nil {
			t.Fatal(resultErr)
		}
	case <-ctx.Done():
		t.Fatalf("server stream exchange timeout: %v", context.Cause(ctx))
	}

	// The connection is reusable: a second stream still transfers data and EOF.
	secondClient, err := clientConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open second stream: %v", err)
	}
	if _, err := secondClient.Write([]byte("second-stream")); err != nil {
		t.Fatalf("write second stream: %v", err)
	}
	if err := secondClient.Close(); err != nil {
		t.Fatalf("close second stream: %v", err)
	}
	secondServer, err := serverConn.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept second stream: %v", err)
	}
	secondPayload, err := io.ReadAll(secondServer)
	if err != nil {
		t.Fatalf("read second stream: %v", err)
	}
	if string(secondPayload) != "second-stream" {
		t.Fatalf("second stream payload = %q, want %q", secondPayload, "second-stream")
	}
	// Cancelling a stream that hit EOF without a preceding local cancel is
	// also a no-op, and it must not affect the other stream or connection.
	secondServer.CancelRead(1)
	if n, readErr := secondServer.Read(make([]byte, 8)); n != 0 || readErr != io.EOF {
		t.Fatalf("second stream Read after complete FIN + CancelRead: n=%d err=%v (%T), want 0 io.EOF", n, readErr, readErr)
	}
	if err := secondServer.Close(); err != nil {
		t.Fatalf("close second stream send side: %v", err)
	}
	if _, err := io.ReadAll(secondClient); err != nil {
		t.Fatalf("second client ReadAll after server FIN: %v", err)
	}

	// A blocked receiver on the live connection unblocks with a valid local
	// StreamError when CancelRead is called.
	thirdClient, err := clientConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open third stream: %v", err)
	}
	if _, err := thirdClient.Write([]byte("x")); err != nil {
		t.Fatalf("write third stream: %v", err)
	}
	thirdServer, err := serverConn.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept third stream: %v", err)
	}
	blockedCh := make(chan error, 1)
	go func() {
		total := 0
		for {
			n, readErr := thirdServer.Read(make([]byte, 16))
			total += n
			if readErr == nil {
				continue
			}
			var streamErr *StreamError
			if total != 1 || !errors.As(readErr, &streamErr) || streamErr == nil || streamErr.Remote || streamErr.ErrorCode != 7 {
				blockedCh <- fmt.Errorf("blocked Read after CancelRead: total=%d err=%v (%T), want total=1 and local *StreamError code 7", total, readErr, readErr)
				return
			}
			blockedCh <- nil
			return
		}
	}()
	// Give the ReceiveStream's Read time to register on the read channel before
	// cancelling. This timing is only a scheduling hint; the real assertion is
	// the result below (a lost wakeup would time out).
	time.Sleep(20 * time.Millisecond)
	thirdServer.CancelRead(7)
	select {
	case resultErr := <-blockedCh:
		if resultErr != nil {
			t.Fatal(resultErr)
		}
	case <-ctx.Done():
		t.Fatalf("blocked third stream Read was not unblocked: %v", context.Cause(ctx))
	}
	_ = thirdClient.Close()
	_ = thirdServer.Close()
}
