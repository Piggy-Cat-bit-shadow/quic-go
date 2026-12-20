package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

func r23TestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(23),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func countReturnedFrame(returned []*wire.StreamFrame, want *wire.StreamFrame) int {
	count := 0
	for _, frame := range returned {
		if frame == want {
			count++
		}
	}
	return count
}

// TestLongLivedConnectionCancelledReceiveStreamsReleaseQueuedBuffers runs a
// real loopback QUIC connection as the carrier and repeatedly materializes
// real server-side incoming unidirectional ReceiveStreams in that connection's
// stream map. Each stream is fed out-of-order, pooled STREAM frames without
// consuming them, then locally CancelRead'ed or remotely RESET with the
// carrier connection still alive. The observer must see every queued pooled
// frame returned exactly once, and the heap sample with every stream object
// retained must not keep those frame buffers alive.
//
// The out-of-order frames are injected through the real ReceiveStream handler
// (rather than client SendStream, whose frames cannot be arbitrarily
// reordered); stream IDs and flow controllers are those of the live server
// connection.
func TestLongLivedConnectionCancelledReceiveStreamsReleaseQueuedBuffers(t *testing.T) {
	const (
		iterations      = 160
		syntheticFrames = 3
	)
	certificate := r23TestCertificate(t)
	alpn := "r23-receive-stream-stress"
	serverTLS := &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{alpn}}
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}}
	quicConfig := func() *Config {
		return &Config{
			MaxIncomingStreams:             5000,
			MaxIncomingUniStreams:          5000,
			InitialStreamReceiveWindow:     1 << 20,
			MaxStreamReceiveWindow:         1 << 20,
			InitialConnectionReceiveWindow: 16 << 20,
			MaxConnectionReceiveWindow:     16 << 20,
		}
	}
	listener, err := ListenAddr("127.0.0.1:0", serverTLS, quicConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	type acceptConnResult struct {
		conn *Conn
		err  error
	}
	serverConnCh := make(chan acceptConnResult, 1)
	go func() {
		conn, acceptErr := listener.Accept(ctx)
		serverConnCh <- acceptConnResult{conn: conn, err: acceptErr}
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

	recorder := observeFramePutBacks(t)
	runtime.GC()
	runtime.GC()
	var beforeHeap runtime.MemStats
	runtime.ReadMemStats(&beforeHeap)

	retainedStreams := make([]*ReceiveStream, 0, iterations)
	var lastFrames []*wire.StreamFrame
	for iteration := 0; iteration < iterations; iteration++ {
		id := protocol.FirstIncomingUniStreamServer + protocol.StreamID(iteration*4)
		stream, err := serverConn.streamsMap.incomingUniStreams.GetOrOpenStream(id)
		if err != nil {
			t.Fatalf("iteration %d: create receive stream %d: %v", iteration, id, err)
		}
		if stream == nil {
			t.Fatalf("iteration %d: receive stream %d was not created", iteration, id)
		}
		retainedStreams = append(retainedStreams, stream)

		now := monotime.Now()
		lastFrames = lastFrames[:0]
		for s := 0; s < syntheticFrames; s++ {
			frame := wire.GetStreamFrame()
			frame.StreamID = id
			frame.Offset = protocol.ByteCount(2000 + s*2000)
			frame.Data = frame.Data[:800]
			for i := range frame.Data {
				frame.Data[i] = byte(iteration + s + i)
			}
			frame.Fin = false
			frame.DataLenPresent = true
			stream.mutex.Lock()
			pushErr := stream.handleStreamFrameImpl(frame, now)
			stream.mutex.Unlock()
			if pushErr != nil {
				t.Fatalf("iteration %d frame %d: queue out-of-order frame: %v", iteration, s, pushErr)
			}
			lastFrames = append(lastFrames, frame)
		}

		stream.mutex.Lock()
		queued := len(stream.frameQueue.queue)
		stream.mutex.Unlock()
		if queued != syntheticFrames {
			t.Fatalf("iteration %d: queued %d frames before cancel, want %d", iteration, queued, syntheticFrames)
		}
		recorder.reset()

		if iteration%2 == 0 {
			stream.mutex.Lock()
			stream.cancelReadImpl(0)
			stream.mutex.Unlock()
		} else {
			if err := stream.handleResetStreamFrame(&wire.ResetStreamFrame{
				StreamID: id, ErrorCode: 0, FinalSize: 6800, ReliableSize: 0,
			}, now); err != nil {
				t.Fatalf("iteration %d: RESET_STREAM: %v", iteration, err)
			}
		}

		returned := recorder.snapshot()
		for s, frame := range lastFrames {
			if got := countReturnedFrame(returned, frame); got != 1 {
				t.Fatalf("iteration %d: queued pooled frame %d was returned %d times, want exactly 1", iteration, s, got)
			}
		}
		stream.mutex.Lock()
		stillQueued := len(stream.frameQueue.queue)
		stream.mutex.Unlock()
		if stillQueued != 0 {
			t.Fatalf("iteration %d: %d queued frame buffers survived cancel/reset", iteration, stillQueued)
		}

		recorder.reset()
		lastFrames = lastFrames[:0]
	}

	// The carrier connection must still be alive and usable.
	if clientConn.Context().Err() != nil || serverConn.Context().Err() != nil {
		t.Fatal("carrier connection died during cancelled-stream stress")
	}
	acceptedCh := make(chan *Stream, 1)
	go func() {
		str, acceptErr := serverConn.AcceptStream(ctx)
		if acceptErr == nil {
			acceptedCh <- str
		}
	}()
	aliveStream, err := clientConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream after stress: %v", err)
	}
	if _, err := aliveStream.Write([]byte("carrier-alive")); err != nil {
		t.Fatalf("write after stress: %v", err)
	}
	var aliveServerStream *Stream
	select {
	case aliveServerStream = <-acceptedCh:
	case <-ctx.Done():
		t.Fatal("accept after stress timed out")
	}
	buf := make([]byte, len("carrier-alive"))
	if _, err := aliveServerStream.Read(buf); err != nil {
		t.Fatalf("read after stress: %v", err)
	}
	if string(buf) != "carrier-alive" {
		t.Fatalf("carrier payload=%q", buf)
	}
	if _, err := aliveServerStream.Write([]byte("pong")); err != nil {
		t.Fatalf("write pong: %v", err)
	}
	pong := make([]byte, 4)
	if _, err := aliveStream.Read(pong); err != nil || string(pong) != "pong" {
		t.Fatalf("read pong=%q err=%v", pong, err)
	}

	// Keep all ReceiveStream objects alive while sampling the heap: with the
	// fix their frameSorters no longer reference the queued pooled buffers.
	runtime.GC()
	runtime.GC()
	var afterHeap runtime.MemStats
	runtime.ReadMemStats(&afterHeap)
	t.Logf("retained %d receive streams; HeapAlloc before=%d after=%d delta=%d bytes",
		len(retainedStreams), beforeHeap.HeapAlloc, afterHeap.HeapAlloc,
		int64(afterHeap.HeapAlloc)-int64(beforeHeap.HeapAlloc))
	if len(retainedStreams) != iterations {
		t.Fatalf("retained %d receive streams, want %d", len(retainedStreams), iterations)
	}
}
