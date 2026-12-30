package http3

// Round-10 real HTTP/3 loopback: GOAWAY on the old connection, a new
// connection taking over the pool entry for the same host, the old
// connection's last held stream failing as that connection closes, and the
// stale cleanup for the old client running only AFTER the new client is in
// the pool. The stale cleanup must not delete the new pool entry: the next
// request must reuse the new connection rather than dial a third one.

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
)

func TestGOAWAYLastOldStreamExitDoesNotEvictReplacementPoolEntry(t *testing.T) {
	certificate := ownedHTTP3TestCertificate(t)
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{NextProtoH3},
	}
	clientTLS := &tls.Config{
		InsecureSkipVerify: true, // loopback self-signed certificate
		NextProtos:         []string{NextProtoH3},
	}

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.Listen(udpConn, serverTLS, &quic.Config{})
	if err != nil {
		_ = udpConn.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	t.Cleanup(func() {
		_ = listener.Close()
		_ = udpConn.Close()
	})

	holdStarted := make(chan struct{}, 1)
	holdRelease := make(chan struct{})
	var releaseHoldOnce sync.Once
	releaseHold := func() { releaseHoldOnce.Do(func() { close(holdRelease) }) }
	defer releaseHold()

	handler := http.NewServeMux()
	handler.HandleFunc("/hold", func(w http.ResponseWriter, r *http.Request) {
		select {
		case holdStarted <- struct{}{}:
		default:
		}
		<-holdRelease
		_, _ = w.Write([]byte("held"))
	})
	handler.HandleFunc("/fast", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fast-ok"))
	})

	oldServer := &Server{TLSConfig: serverTLS, Handler: handler}
	newServer := &Server{TLSConfig: serverTLS, Handler: handler}
	t.Cleanup(func() { _ = oldServer.Close() })
	t.Cleanup(func() { _ = newServer.Close() })

	var connCount atomic.Int32
	var connsMu sync.Mutex
	var acceptedConns []*quic.Conn
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, acceptErr := listener.Accept(ctx)
			if acceptErr != nil {
				return
			}
			connsMu.Lock()
			acceptedConns = append(acceptedConns, conn)
			connsMu.Unlock()
			n := connCount.Add(1)
			if n == 1 {
				go func() { _ = oldServer.ServeQUICConn(conn) }()
			} else {
				go func() { _ = newServer.ServeQUICConn(conn) }()
			}
		}
	}()
	t.Cleanup(func() {
		<-acceptDone
	})

	transport := &Transport{
		TLSClientConfig: clientTLS,
		QUICConfig:      &quic.Config{},
	}
	t.Cleanup(func() { _ = transport.Close() })

	baseURL := "https://" + listener.Addr().String()
	hostname := authorityAddr(hostnameFromURL(mustParseURL(t, baseURL+"/hold")))
	poolEntry := func() *roundTripperWithCount {
		transport.mutex.Lock()
		defer transport.mutex.Unlock()
		return transport.clients[hostname]
	}

	type roundTripResult struct {
		resp *http.Response
		err  error
	}
	aDone := make(chan roundTripResult, 1)
	go func() {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/hold", nil)
		if reqErr != nil {
			aDone <- roundTripResult{err: reqErr}
			return
		}
		resp, roundTripErr := transport.RoundTrip(req)
		aDone <- roundTripResult{resp: resp, err: roundTripErr}
	}()

	select {
	case <-holdStarted:
	case <-ctx.Done():
		t.Fatalf("old connection's /hold request never reached the server: %v", context.Cause(ctx))
	}
	oldClient := poolEntry()
	if oldClient == nil {
		t.Fatal("the first request did not install a pool entry")
	}
	// Inspecting the pool entry's transport/ClientConn fields here needs the
	// same happens-before edge a normal request gets from <-cl.dialing. The
	// getClient goroutine writes conn, dialErr and clientConn before closing
	// dialing; newClientConn's writes happen before that as well.
	select {
	case <-oldClient.dialing:
	case <-ctx.Done():
		t.Fatalf("old connection's dial did not finish: %v", context.Cause(ctx))
	}
	oldClientConn, ok := oldClient.clientConn.(*ClientConn)
	if !ok {
		t.Fatalf("pool entry has clientConn type %T, want *ClientConn", oldClient.clientConn)
	}

	shutdownResult := make(chan error, 1)
	go func() { shutdownResult <- oldServer.Shutdown(ctx) }()
	select {
	case <-oldClientConn.goAwayCtx.Done():
	case <-ctx.Done():
		t.Fatalf("old connection never observed GOAWAY: %v", context.Cause(ctx))
	}

	// A new request cannot open a stream on the old connection. The transport
	// removes the old pool entry (identity matches at this point), retries on
	// a fresh connection, and that fresh entry becomes the pool target.
	reqB, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/fast", nil)
	if err != nil {
		t.Fatal(err)
	}
	respB, err := transport.RoundTrip(reqB)
	if err != nil {
		t.Fatalf("post-GOAWAY takeover request: %v", err)
	}
	bodyB, err := io.ReadAll(respB.Body)
	_ = respB.Body.Close()
	if err != nil || string(bodyB) != "fast-ok" {
		t.Fatalf("takeover response body=%q err=%v", bodyB, err)
	}
	newClient := poolEntry()
	if newClient == nil || newClient == oldClient {
		t.Fatalf("new connection did not replace the old pool entry: old=%p new=%p", oldClient, newClient)
	}
	if got := connCount.Load(); got != 2 {
		t.Fatalf("after takeover the server saw %d connections, want 2", got)
	}

	// Close the OLD HTTP/3 connection while its last held stream is still
	// pending. The held request then fails through Transport.doRoundTripOpt's
	// stale-client cleanup path, now that newClient is already in the pool.
	connsMu.Lock()
	if len(acceptedConns) < 2 {
		connsMu.Unlock()
		t.Fatalf("server accepted %d connections, want at least 2", len(acceptedConns))
	}
	oldQUICConn := acceptedConns[0]
	connsMu.Unlock()

	oldCloseResult := make(chan error, 1)
	go func() { oldCloseResult <- oldServer.Close() }()
	select {
	case <-oldQUICConn.Context().Done():
	case <-ctx.Done():
		t.Fatalf("old connection did not close: %v", context.Cause(ctx))
	}
	releaseHold()

	var aResult roundTripResult
	select {
	case aResult = <-aDone:
	case <-ctx.Done():
		t.Fatalf("held old request did not return: %v", context.Cause(ctx))
	}
	if aResult.err == nil {
		_ = aResult.resp.Body.Close()
		t.Fatal("the held old request succeeded after its connection was closed; stale cleanup was not exercised")
	}
	select {
	case err := <-oldCloseResult:
		if err != nil && err != http.ErrServerClosed {
			t.Fatalf("old server Close: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("old server Close did not return: %v", context.Cause(ctx))
	}
	select {
	case err := <-shutdownResult:
		if err != nil && err != http.ErrServerClosed {
			t.Fatalf("old server Shutdown: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("old server Shutdown did not return: %v", context.Cause(ctx))
	}

	if got := poolEntry(); got != newClient {
		t.Fatalf("old client's stale cleanup evicted the replacement pool entry: entry=%p want %p", got, newClient)
	}

	// The next request must reuse the takeover connection. If stale cleanup
	// had deleted it, this would dial a third connection.
	reqC, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/fast", nil)
	if err != nil {
		t.Fatal(err)
	}
	respC, err := transport.RoundTrip(reqC)
	if err != nil {
		t.Fatalf("request after stale cleanup: %v", err)
	}
	bodyC, err := io.ReadAll(respC.Body)
	_ = respC.Body.Close()
	if err != nil || !bytes.Equal(bodyC, []byte("fast-ok")) {
		t.Fatalf("post-cleanup response body=%q err=%v", bodyC, err)
	}
	if got := connCount.Load(); got != 2 {
		t.Fatalf("stale cleanup forced a third connection: server saw %d connections, want 2", got)
	}
	if got := poolEntry(); got != newClient {
		t.Fatalf("pool entry changed after post-cleanup request: got=%p want=%p", got, newClient)
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
