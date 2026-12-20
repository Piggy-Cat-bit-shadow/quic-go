package quic_test

// Round-25 real loopback coverage for TLS session resumption / 0-RTT:
// ticket write into the client session cache, 0-RTT acceptance with early
// stream data, 0-RTT rejection with Err0RTTRejected + NextConnection retry, and
// the cache-expiry fallback to a full handshake.

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
)

type countingSessionCache struct {
	mu      sync.Mutex
	inner   tls.ClientSessionCache
	gets    int
	hits    int
	puts    int
	expired atomic.Bool
}

func newCountingSessionCache(capacity int) *countingSessionCache {
	return &countingSessionCache{inner: tls.NewLRUClientSessionCache(capacity)}
}

func (c *countingSessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	c.gets++
	c.mu.Unlock()
	if c.expired.Load() {
		return nil, false
	}
	state, ok := c.inner.Get(key)
	if ok {
		c.mu.Lock()
		c.hits++
		c.mu.Unlock()
	}
	return state, ok
}

func (c *countingSessionCache) Put(key string, state *tls.ClientSessionState) {
	c.mu.Lock()
	c.puts++
	c.mu.Unlock()
	c.inner.Put(key, state)
}

func (c *countingSessionCache) counts() (gets, hits, puts int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gets, c.hits, c.puts
}

func waitForSessionTicket(t *testing.T, cache *countingSessionCache) {
	t.Helper()
	waitForSessionTicketCount(t, cache, 1)
}

func waitForSessionTicketCount(t *testing.T, cache *countingSessionCache, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, _, puts := cache.counts()
		if puts >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("server session ticket never reached the client session cache")
		}
		time.Sleep(time.Millisecond)
	}
}

func waitForHandshake(t *testing.T, ctx context.Context, conns ...*quic.Conn) {
	t.Helper()
	for _, conn := range conns {
		select {
		case <-conn.HandshakeComplete():
		case <-ctx.Done():
			t.Fatalf("handshake timeout: %v", context.Cause(ctx))
		}
	}
}

func sessionTestConfigs(t *testing.T, cache tls.ClientSessionCache) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	certificate := testCertificate(t)
	alpn := "round25-session-test"
	serverTLS = &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{alpn}}
	clientTLS = &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "localhost",
		NextProtos:         []string{alpn},
		ClientSessionCache: cache,
	}
	return serverTLS, clientTLS
}

func TestSessionResumptionAcceptedEarlyDataLoopback(t *testing.T) {
	cache := newCountingSessionCache(4)
	serverTLS, clientTLS := sessionTestConfigs(t, cache)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	listener, err := quic.ListenAddrEarly("127.0.0.1:0", serverTLS, &quic.Config{Allow0RTT: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	accepted := make(chan *quic.Conn, 4)
	acceptErr := make(chan error, 1)
	go func() {
		for {
			conn, acceptError := listener.Accept(ctx)
			if acceptError != nil {
				acceptErr <- acceptError
				return
			}
			accepted <- conn
		}
	}()
	acceptOne := func() *quic.Conn {
		t.Helper()
		select {
		case conn := <-accepted:
			return conn
		case err := <-acceptErr:
			t.Fatalf("accept: %v", err)
		case <-ctx.Done():
			t.Fatalf("accept timeout: %v", context.Cause(ctx))
		}
		return nil
	}

	// First, full handshake: server issues a 0-RTT-enabled session ticket.
	firstClient, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLS, &quic.Config{})
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	firstServer := acceptOne()
	waitForHandshake(t, ctx, firstClient, firstServer)
	waitForSessionTicket(t, cache)
	if firstClient.ConnectionState().Used0RTT {
		t.Fatal("first full handshake must not report Used0RTT")
	}
	_ = firstClient.CloseWithError(0, "")
	_ = firstServer.CloseWithError(0, "")

	// Second connection resumes the session and sends early stream data.
	secondClient, err := quic.DialAddrEarly(ctx, listener.Addr().String(), clientTLS, &quic.Config{})
	if err != nil {
		t.Fatalf("second DialEarly (resumption): %v", err)
	}
	t.Cleanup(func() { _ = secondClient.CloseWithError(0, "") })
	secondServer := acceptOne()
	t.Cleanup(func() { _ = secondServer.CloseWithError(0, "") })

	earlyStream, err := secondClient.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open early stream: %v", err)
	}
	earlyPayload := []byte("round25-accepted-0rtt-early-data")
	if _, err := earlyStream.Write(earlyPayload); err != nil {
		t.Fatalf("write early data: %v", err)
	}
	earlyServerStream, err := secondServer.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("server accept early stream: %v", err)
	}
	buf := make([]byte, len(earlyPayload))
	if _, err := io.ReadFull(earlyServerStream, buf); err != nil {
		t.Fatalf("server read early data: %v", err)
	}
	if string(buf) != string(earlyPayload) {
		t.Fatalf("early data=%q, want %q", buf, earlyPayload)
	}

	waitForHandshake(t, ctx, secondClient, secondServer)
	waitForSessionTicketCount(t, cache, 2) // a resumed handshake issues a fresh ticket
	if !secondClient.ConnectionState().Used0RTT {
		t.Fatal("client did not report Used0RTT after accepted resumption")
	}
	if !secondServer.ConnectionState().Used0RTT {
		t.Fatal("server did not report Used0RTT after accepting early data")
	}
	_, hits, puts := cache.counts()
	if hits == 0 || puts < 2 {
		t.Fatalf("session cache did not provide a resumed session / ticket: hits=%d puts=%d", hits, puts)
	}
}

func TestSessionResumptionRejectedEarlyDataAndNextConnection(t *testing.T) {
	cache := newCountingSessionCache(4)
	serverTLS, clientTLS := sessionTestConfigs(t, cache)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var reject0RTT atomic.Bool
	serverConfig := &quic.Config{
		GetConfigForClient: func(*quic.ClientInfo) (*quic.Config, error) {
			return &quic.Config{Allow0RTT: !reject0RTT.Load()}, nil
		},
	}
	listener, err := quic.ListenAddrEarly("127.0.0.1:0", serverTLS, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	accepted := make(chan *quic.Conn, 4)
	acceptErr := make(chan error, 1)
	go func() {
		for {
			conn, acceptError := listener.Accept(ctx)
			if acceptError != nil {
				acceptErr <- acceptError
				return
			}
			accepted <- conn
		}
	}()
	acceptOne := func() *quic.Conn {
		t.Helper()
		select {
		case conn := <-accepted:
			return conn
		case err := <-acceptErr:
			t.Fatalf("accept: %v", err)
		case <-ctx.Done():
			t.Fatalf("accept timeout: %v", context.Cause(ctx))
		}
		return nil
	}

	firstClient, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLS, &quic.Config{})
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	firstServer := acceptOne()
	waitForHandshake(t, ctx, firstClient, firstServer)
	waitForSessionTicket(t, cache)
	_ = firstClient.CloseWithError(0, "")
	_ = firstServer.CloseWithError(0, "")

	reject0RTT.Store(true)
	secondClient, err := quic.DialAddrEarly(ctx, listener.Addr().String(), clientTLS, &quic.Config{})
	if err != nil {
		t.Fatalf("second DialEarly (rejected 0RTT): %v", err)
	}
	t.Cleanup(func() { _ = secondClient.CloseWithError(0, "") })
	secondServer := acceptOne()
	t.Cleanup(func() { _ = secondServer.CloseWithError(0, "") })

	earlyStream, earlyOpenErr := secondClient.OpenStreamSync(ctx)
	rejectedEarlyPayload := []byte("round25-rejected-early")
	if earlyOpenErr == nil {
		_, _ = earlyStream.Write(rejectedEarlyPayload)
	} else if !errors.Is(earlyOpenErr, quic.Err0RTTRejected) {
		t.Fatalf("early OpenStreamSync error=%v, want nil or Err0RTTRejected", earlyOpenErr)
	}
	waitForHandshake(t, ctx, secondClient, secondServer)
	if secondClient.ConnectionState().Used0RTT {
		t.Fatal("client reported Used0RTT after the server rejected early data")
	}
	if earlyStream != nil {
		readDone := make(chan error, 1)
		go func() {
			buf := make([]byte, 8)
			_, readErr := earlyStream.Read(buf)
			readDone <- readErr
		}()
		select {
		case readErr := <-readDone:
			if !errors.Is(readErr, quic.Err0RTTRejected) {
				t.Fatalf("early stream after rejection Read error=%v, want Err0RTTRejected", readErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("early stream Read did not return Err0RTTRejected after rejection")
		}
	}
	if _, err := secondClient.OpenStreamSync(ctx); !errors.Is(err, quic.Err0RTTRejected) {
		t.Fatalf("OpenStreamSync before NextConnection error=%v, want Err0RTTRejected", err)
	}
	if _, err := secondClient.NextConnection(ctx); err != nil {
		t.Fatalf("NextConnection after rejection: %v", err)
	}

	// After NextConnection the same connection is usable again.
	retryStream, err := secondClient.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream after NextConnection: %v", err)
	}
	// Application-level replay of the data rejected in 0-RTT, on a fresh 1-RTT
	// stream after NextConnection.
	if _, err := retryStream.Write(rejectedEarlyPayload); err != nil {
		t.Fatalf("write after NextConnection: %v", err)
	}
	retryServerStream, err := secondServer.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("server accept retry stream: %v", err)
	}
	retryBuf := make([]byte, len(rejectedEarlyPayload))
	if _, err := io.ReadFull(retryServerStream, retryBuf); err != nil {
		t.Fatalf("server read retry stream: %v", err)
	}
	if string(retryBuf) != string(rejectedEarlyPayload) {
		t.Fatalf("retry data=%q", retryBuf)
	}
}

func TestSessionCacheExpiryFallsBackToFullHandshake(t *testing.T) {
	cache := newCountingSessionCache(4)
	serverTLS, clientTLS := sessionTestConfigs(t, cache)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	listener, err := quic.ListenAddrEarly("127.0.0.1:0", serverTLS, &quic.Config{Allow0RTT: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan *quic.Conn, 4)
	go func() {
		for {
			conn, acceptError := listener.Accept(ctx)
			if acceptError != nil {
				return
			}
			accepted <- conn
		}
	}()
	acceptOne := func() *quic.Conn {
		t.Helper()
		select {
		case conn := <-accepted:
			return conn
		case <-ctx.Done():
			t.Fatalf("accept timeout: %v", context.Cause(ctx))
		}
		return nil
	}

	firstClient, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLS, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	firstServer := acceptOne()
	waitForHandshake(t, ctx, firstClient, firstServer)
	waitForSessionTicket(t, cache)
	_ = firstClient.CloseWithError(0, "")
	_ = firstServer.CloseWithError(0, "")

	// Simulate the session cache evicting/expiring the ticket.
	cache.expired.Store(true)
	secondClient, err := quic.DialAddrEarly(ctx, listener.Addr().String(), clientTLS, &quic.Config{})
	if err != nil {
		t.Fatalf("DialEarly with expired cache: %v", err)
	}
	secondServer := acceptOne()
	waitForHandshake(t, ctx, secondClient, secondServer)
	if secondClient.ConnectionState().Used0RTT {
		t.Fatal("expired session cache must fall back to a full handshake")
	}
	stream, err := secondClient.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream after fallback: %v", err)
	}
	if _, err := stream.Write([]byte("round25-full-handshake-fallback")); err != nil {
		t.Fatalf("write after fallback: %v", err)
	}
	serverStream, err := secondServer.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("server accept after fallback: %v", err)
	}
	buf := make([]byte, len("round25-full-handshake-fallback"))
	if _, err := io.ReadFull(serverStream, buf); err != nil {
		t.Fatalf("server read after fallback: %v", err)
	}
	if string(buf) != "round25-full-handshake-fallback" {
		t.Fatalf("fallback data=%q", buf)
	}
	_ = secondClient.CloseWithError(0, "")
	_ = secondServer.CloseWithError(0, "")
}

func waitConnClosed(t *testing.T, ctx context.Context, conns ...*quic.Conn) {
	t.Helper()
	for _, conn := range conns {
		select {
		case <-conn.Context().Done():
		case <-ctx.Done():
			t.Fatalf("connection close timeout: %v", context.Cause(ctx))
		}
	}
}

// TestSessionResumptionRepeatedCloseAndCacheReplacement repeatedly resumes on
// one loopback server, uses early data before the handshake completes, closes
// both endpoints, and waits for both contexts to be released. The client
// session cache has capacity 1 so every fresh ticket replaces the previous
// one; a new ticket must be stored before the next cycle so the next DialEarly
// can resume with Used0RTT again.
func TestSessionResumptionRepeatedCloseAndCacheReplacement(t *testing.T) {
	cache := newCountingSessionCache(1)
	serverTLS, clientTLS := sessionTestConfigs(t, cache)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	listener, err := quic.ListenAddrEarly("127.0.0.1:0", serverTLS, &quic.Config{Allow0RTT: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan *quic.Conn, 16)
	go func() {
		for {
			conn, acceptError := listener.Accept(ctx)
			if acceptError != nil {
				return
			}
			accepted <- conn
		}
	}()
	acceptOne := func() *quic.Conn {
		t.Helper()
		select {
		case conn := <-accepted:
			return conn
		case <-ctx.Done():
			t.Fatalf("accept timeout: %v", context.Cause(ctx))
		}
		return nil
	}

	firstClient, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLS, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	firstServer := acceptOne()
	waitForHandshake(t, ctx, firstClient, firstServer)
	waitForSessionTicket(t, cache)
	_ = firstClient.CloseWithError(0, "first closed")
	_ = firstServer.CloseWithError(0, "first closed")
	waitConnClosed(t, ctx, firstClient, firstServer)

	const cycles = 8
	for cycle := 0; cycle < cycles; cycle++ {
		_, _, putsBefore := cache.counts()
		client, err := quic.DialAddrEarly(ctx, listener.Addr().String(), clientTLS, &quic.Config{})
		if err != nil {
			t.Fatalf("cycle %d: DialEarly: %v", cycle, err)
		}
		server := acceptOne()
		payload := []byte{byte('A' + cycle)}
		stream, err := client.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("cycle %d: open early stream: %v", cycle, err)
		}
		if _, err := stream.Write(payload); err != nil {
			t.Fatalf("cycle %d: write early data: %v", cycle, err)
		}
		serverStream, err := server.AcceptStream(ctx)
		if err != nil {
			t.Fatalf("cycle %d: server accept early stream: %v", cycle, err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(serverStream, buf); err != nil {
			t.Fatalf("cycle %d: server read early data: %v", cycle, err)
		}
		if string(buf) != string(payload) {
			t.Fatalf("cycle %d: early data=%q want %q", cycle, buf, payload)
		}
		waitForHandshake(t, ctx, client, server)
		if !client.ConnectionState().Used0RTT || !server.ConnectionState().Used0RTT {
			t.Fatalf("cycle %d: resumption did not report Used0RTT on both endpoints", cycle)
		}
		waitForSessionTicketCount(t, cache, putsBefore+1)
		_ = client.CloseWithError(0, "cycle closed")
		_ = server.CloseWithError(0, "cycle closed")
		waitConnClosed(t, ctx, client, server)
	}
	_, hits, puts := cache.counts()
	if hits < cycles || puts < cycles+1 {
		t.Fatalf("repeated resumption cache usage: hits=%d puts=%d, want hits>=%d puts>=%d", hits, puts, cycles, cycles+1)
	}
}
