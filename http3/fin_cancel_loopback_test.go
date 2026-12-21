package http3

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
)

func recoverReadCall(fn func() (int, error)) (n int, err error, panicked any, stack []byte) {
	defer func() {
		if r := recover(); r != nil {
			panicked = r
			stack = debug.Stack()
			n, err = 0, nil
		}
	}()
	n, err = fn()
	return n, err, panicked, stack
}

func setupFINHTTP3Loopback(t *testing.T, handler http.Handler) (*Transport, string) {
	t.Helper()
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
	server := &Server{TLSConfig: serverTLS, Handler: handler}
	acceptCtx, acceptCancel := context.WithCancel(context.Background())
	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			conn, acceptErr := listener.Accept(acceptCtx)
			if acceptErr != nil {
				return
			}
			go func() { _ = server.ServeQUICConn(conn) }()
		}
	}()
	transport := &Transport{
		TLSClientConfig: clientTLS,
		QUICConfig:      &quic.Config{},
	}
	t.Cleanup(func() {
		_ = transport.Close()
		acceptCancel()
		_ = listener.Close()
		_ = udpConn.Close()
		acceptWG.Wait()
		_ = server.Close()
	})
	return transport, "https://" + listener.Addr().String()
}

func getHTTP3Body(t *testing.T, ctx context.Context, transport *Transport, rawURL string) ([]byte, *http.Response) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip(%s): %v", rawURL, err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll(%s): %v", rawURL, err)
	}
	return body, resp
}

// TestHTTP3LoopbackCompleteFINThenCancelReadDoesNotPanic drives the exact
// socket-level path of the production crash with a real client, server, QUIC
// connection and HTTP/3 stream:
//
//	read the complete response body to io.EOF
//	-> resp.Body.Close() (http3 body.Close -> CancelRead)
//	-> resp.Body.Read() again (http3 Stream.Read -> QUIC stream)
//
// At the old pin the last Read receives a typed-nil *quic.StreamError and
// maybeReplaceError panics at error.go:61. After the fix it must return
// io.EOF (or n>0 with io.EOF) without panicking, the body Close must be safe
// and the same HTTP/3 connection must serve a following stream.
func TestHTTP3LoopbackCompleteFINThenCancelReadDoesNotPanic(t *testing.T) {
	payload := []byte("complete HTTP/3 FIN response payload")
	nextPayload := []byte("next-request-ok")
	mux := http.NewServeMux()
	mux.HandleFunc("/stream-fin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(payload)
		if f, ok := w.(http.Flusher); ok {
			f.Flush() // send headers and body with no Content-Length, then FIN on handler return
		}
	})
	mux.HandleFunc("/content-length-fin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
		_, _ = w.Write(payload)
	})
	mux.HandleFunc("/next", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(nextPayload)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})
	transport, baseURL := setupFINHTTP3Loopback(t, mux)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for _, path := range []string{"/stream-fin", "/content-length-fin"} {
		t.Run(path, func(t *testing.T) {
			body, resp := getHTTP3Body(t, ctx, transport, baseURL+path)
			if !bytes.Equal(body, payload) {
				t.Fatalf("response body = %q, want %q", body, payload)
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatalf("resp.Body.Close: %v", err)
			}
			// Production order: EOF read, body.Close() -> CancelRead, Read again.
			n, readErr, panicked, stack := recoverReadCall(func() (int, error) {
				return resp.Body.Read(make([]byte, 32))
			})
			if panicked != nil {
				t.Logf("Read after complete FIN + body.Close panicked: %v\n%s", panicked, stack)
				t.Fatalf("Read after complete FIN + body.Close panicked: %v", panicked)
			}
			if n != 0 || readErr != io.EOF {
				t.Fatalf("Read after complete FIN + body.Close: n=%d err=%v (%T), want 0 io.EOF", n, readErr, readErr)
			}
			// Duplicate Close and another Read must remain stable EOF.
			if err := resp.Body.Close(); err != nil {
				t.Fatalf("second resp.Body.Close: %v", err)
			}
			n, readErr, panicked, stack = recoverReadCall(func() (int, error) {
				return resp.Body.Read(make([]byte, 32))
			})
			if panicked != nil {
				t.Logf("Read after duplicate body.Close panicked: %v\n%s", panicked, stack)
				t.Fatalf("Read after duplicate body.Close panicked: %v", panicked)
			}
			if n != 0 || readErr != io.EOF {
				t.Fatalf("Read after duplicate body.Close: n=%d err=%v (%T), want 0 io.EOF", n, readErr, readErr)
			}
		})
	}

	hostKey := authorityAddr(hostnameFromURL(mustParseURL(t, baseURL+"/next")))
	transport.mutex.Lock()
	entryBefore := transport.clients[hostKey]
	transport.mutex.Unlock()
	if entryBefore == nil {
		t.Fatal("the completed requests did not leave a reusable HTTP/3 client entry")
	}
	nextBody, nextResp := getHTTP3Body(t, ctx, transport, baseURL+"/next")
	if !bytes.Equal(nextBody, nextPayload) {
		t.Fatalf("follow-up response body = %q, want %q", nextBody, nextPayload)
	}
	if err := nextResp.Body.Close(); err != nil {
		t.Fatalf("follow-up body.Close: %v", err)
	}
	if n, readErr, panicked, stack := recoverReadCall(func() (int, error) {
		return nextResp.Body.Read(make([]byte, 32))
	}); panicked != nil || n != 0 || readErr != io.EOF {
		t.Logf("follow-up Read after body.Close stack:\n%s", stack)
		t.Fatalf("follow-up Read after body.Close: n=%d err=%v (%T) panic=%v, want 0 io.EOF no panic", n, readErr, readErr, panicked)
	}
	transport.mutex.Lock()
	entryAfter := transport.clients[hostKey]
	transport.mutex.Unlock()
	if entryAfter != entryBefore {
		t.Fatal("follow-up request did not reuse the same HTTP/3 transport entry")
	}
}

// TestHTTP3LoopbackCancelMidResponseReturnsValidError checks the other side of
// the contract: cancelling a partially read response must surface the real
// local StreamError converted to *http3.Error (remote=false, error code
// preserved, original error in the unwrap chain) and must not break the
// connection for the next stream.
func TestHTTP3LoopbackCancelMidResponseReturnsValidError(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	partial := []byte("partial-response-body")
	mux := http.NewServeMux()
	mux.HandleFunc("/partial", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(partial)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("/next", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("next-ok"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})
	transport, baseURL := setupFINHTTP3Loopback(t, mux)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/partial", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(resp.Body, head); err != nil {
		t.Fatalf("ReadFull of the initial response bytes: %v", err)
	}
	if string(head) != string(partial[:4]) {
		t.Fatalf("initial response bytes = %q, want %q", head, partial[:4])
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("resp.Body.Close after partial read: %v", err)
	}
	n, readErr, panicked, stack := recoverReadCall(func() (int, error) {
		return resp.Body.Read(make([]byte, 32))
	})
	if panicked != nil {
		t.Logf("Read after partial body.Close panicked: %v\n%s", panicked, stack)
		t.Fatalf("Read after partial body.Close panicked: %v", panicked)
	}
	if n != 0 {
		t.Fatalf("Read after partial body.Close returned n=%d, want 0", n)
	}
	if readErr == nil || errorHasNilDynamicValue(readErr) {
		t.Fatalf("Read after partial body.Close returned %v (%T), want a valid non-nil error", readErr, readErr)
	}
	var h3Err *Error
	if !errors.As(readErr, &h3Err) {
		t.Fatalf("Read after partial body.Close returned %T (%v), want *http3.Error", readErr, readErr)
	}
	if h3Err.Remote || h3Err.ErrorCode != ErrCodeRequestCanceled {
		t.Fatalf("converted Error = {Remote:%v ErrorCode:%#x}, want {false ErrCodeRequestCanceled(%#x)}",
			h3Err.Remote, uint64(h3Err.ErrorCode), uint64(ErrCodeRequestCanceled))
	}
	var streamErr *quic.StreamError
	if !errors.As(readErr, &streamErr) || streamErr == nil {
		t.Fatalf("errors.As did not find a non-nil *quic.StreamError in %v", readErr)
	}
	if streamErr.Remote || streamErr.ErrorCode != quic.StreamErrorCode(ErrCodeRequestCanceled) {
		t.Fatalf("wrapped StreamError = {Remote:%v ErrorCode:%d}, want {false %d}",
			streamErr.Remote, streamErr.ErrorCode, quic.StreamErrorCode(ErrCodeRequestCanceled))
	}

	nextBody, nextResp := getHTTP3Body(t, ctx, transport, baseURL+"/next")
	if string(nextBody) != "next-ok" {
		t.Fatalf("follow-up response body = %q, want %q", nextBody, "next-ok")
	}
	_ = nextResp.Body.Close()
	unblock()
}

// TestHTTP3LoopbackRequestUploadThenServerBodyCloseRead exercises the write
// path and the server-side receive stream: the client uploads a complete
// request body, the server handler reads it to EOF, calls Body.Close (which
// calls CancelRead on the request's QUIC receive stream) and reads once more.
// Both that server-side read and the client's post-Close response read must
// stay EOF without a panic; a following request must reuse the connection.
func TestHTTP3LoopbackRequestUploadThenServerBodyCloseRead(t *testing.T) {
	type serverReadResult struct {
		body     string
		readErr  error
		n        int
		extraErr error
		panicked any
		stack    []byte
	}
	results := make(chan serverReadResult, 4)
	upload := "upload-body-complete-fin"
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		result := serverReadResult{}
		got, readErr := io.ReadAll(r.Body)
		result.body, result.readErr = string(got), readErr
		if readErr == nil {
			_ = r.Body.Close()
			result.n, result.extraErr, result.panicked, result.stack = recoverReadCall(func() (int, error) {
				return r.Body.Read(make([]byte, 8))
			})
		}
		results <- result
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("echo:" + string(got)))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})
	mux.HandleFunc("/next", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("next-ok"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})
	transport, baseURL := setupFINHTTP3Loopback(t, mux)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/echo", strings.NewReader(upload))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip(POST): %v", err)
	}
	echoBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll(echo response): %v", err)
	}
	if string(echoBody) != "echo:"+upload {
		t.Fatalf("echo response body = %q, want %q", echoBody, "echo:"+upload)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("echo response Body.Close: %v", err)
	}
	if n, readErr, panicked, stack := recoverReadCall(func() (int, error) {
		return resp.Body.Read(make([]byte, 16))
	}); panicked != nil || n != 0 || readErr != io.EOF {
		t.Logf("client echo Read after Close stack:\n%s", stack)
		t.Fatalf("client echo Read after Close: n=%d err=%v (%T) panic=%v, want 0 io.EOF no panic", n, readErr, readErr, panicked)
	}

	var result serverReadResult
	select {
	case result = <-results:
	case <-ctx.Done():
		t.Fatalf("server handler result timed out: %v", context.Cause(ctx))
	}
	if result.panicked != nil {
		t.Logf("server request-body Read after complete FIN + Close panicked: %v\n%s", result.panicked, result.stack)
		t.Fatalf("server request-body Read after complete FIN + Close panicked: %v", result.panicked)
	}
	if result.readErr != nil || result.body != upload {
		t.Fatalf("server request body: readErr=%v body=%q, want %q", result.readErr, result.body, upload)
	}
	if result.n != 0 || result.extraErr != io.EOF {
		t.Fatalf("server request-body Read after Close: n=%d err=%v (%T), want 0 io.EOF", result.n, result.extraErr, result.extraErr)
	}

	hostKey := authorityAddr(hostnameFromURL(mustParseURL(t, baseURL+"/next")))
	transport.mutex.Lock()
	entryBefore := transport.clients[hostKey]
	transport.mutex.Unlock()
	nextBody, nextResp := getHTTP3Body(t, ctx, transport, baseURL+"/next")
	if string(nextBody) != "next-ok" {
		t.Fatalf("follow-up response body = %q, want %q", nextBody, "next-ok")
	}
	_ = nextResp.Body.Close()
	transport.mutex.Lock()
	entryAfter := transport.clients[hostKey]
	transport.mutex.Unlock()
	if entryBefore == nil || entryAfter != entryBefore {
		t.Fatal("follow-up request did not reuse the same HTTP/3 transport entry after the upload")
	}
}
