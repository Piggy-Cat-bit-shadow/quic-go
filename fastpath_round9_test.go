package quic_test

// Round-9 loopback coverage for the PacketCodec / PacketInterceptor fast path.
// A one-to-one codec adds a four-byte prefix to every QUIC packet on the wire.
// Both peers must frame and unframe every handshake and 1-RTT datagram, the
// interceptor must see the raw datagrams before decoding, and the public
// Transport.WriteTo must bypass the codec as documented.

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
)

var f03CodecPrefix = []byte{0xF0, 0x03, 0xAA, 0x55}

type f03PrefixCodec struct {
	encodes atomic.Int64
	decodes atomic.Int64
}

func (c *f03PrefixCodec) Encode(b []byte, write func(datagram []byte) error) error {
	c.encodes.Add(1)
	datagram := make([]byte, 0, len(f03CodecPrefix)+len(b))
	datagram = append(datagram, f03CodecPrefix...)
	datagram = append(datagram, b...)
	return write(datagram)
}

func (c *f03PrefixCodec) Decode(b []byte, addr net.Addr) ([]byte, bool) {
	if !bytes.HasPrefix(b, f03CodecPrefix) {
		return nil, false
	}
	c.decodes.Add(1)
	return b[len(f03CodecPrefix):], true
}

func (c *f03PrefixCodec) Overhead() int        { return len(f03CodecPrefix) }
func (c *f03PrefixCodec) MaxDatagramSize() int { return 0 }
func (c *f03PrefixCodec) OneToOne() bool       { return true }

func TestPacketCodecAndInterceptorLoopback(t *testing.T) {
	certificate := testCertificate(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	serverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = serverUDP.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = serverUDP.Close()
		_ = clientUDP.Close()
	})

	serverCodec := &f03PrefixCodec{}
	clientCodec := &f03PrefixCodec{}
	var intercepted atomic.Int64
	serverTransport := &quic.Transport{
		Conn:        serverUDP,
		PacketCodec: serverCodec,
		PacketInterceptor: func(b []byte, addr net.Addr, info quic.PacketInfo) bool {
			intercepted.Add(1)
			return false
		},
	}
	listener, err := serverTransport.Listen(testTLSConfig(certificate, true), &quic.Config{})
	if err != nil {
		t.Fatalf("listen with codec: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	clientTransport := &quic.Transport{Conn: clientUDP, PacketCodec: clientCodec}
	clientConn, err := clientTransport.Dial(ctx, listener.Addr(), testTLSConfig(certificate, false), &quic.Config{})
	if err != nil {
		t.Fatalf("dial with codec: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.CloseWithError(0, "") })

	type acceptResult struct {
		conn *quic.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, acceptErr := listener.Accept(ctx)
		accepted <- acceptResult{conn: conn, err: acceptErr}
	}()
	var serverConn *quic.Conn
	select {
	case result := <-accepted:
		if result.err != nil {
			t.Fatalf("accept with codec: %v", result.err)
		}
		serverConn = result.conn
	case <-ctx.Done():
		t.Fatalf("accept timed out: %v", context.Cause(ctx))
	}
	t.Cleanup(func() { _ = serverConn.CloseWithError(0, "") })

	echoDone := make(chan error, 1)
	go func() {
		str, acceptErr := serverConn.AcceptStream(ctx)
		if acceptErr != nil {
			echoDone <- acceptErr
			return
		}
		data, readErr := io.ReadAll(str)
		if readErr != nil {
			echoDone <- readErr
			return
		}
		if _, writeErr := str.Write(data); writeErr != nil {
			echoDone <- writeErr
			return
		}
		echoDone <- str.Close()
	}()

	stream, err := clientConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream with codec: %v", err)
	}
	payload := bytes.Repeat([]byte("round9-codec-echo-"), 128)
	if _, err := stream.Write(payload); err != nil {
		t.Fatalf("write with codec: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("close stream with codec: %v", err)
	}
	got, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("read echo with codec: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("codec echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	select {
	case err := <-echoDone:
		if err != nil {
			t.Fatalf("server echo with codec: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("server echo did not finish: %v", context.Cause(ctx))
	}

	if serverCodec.encodes.Load() == 0 || serverCodec.decodes.Load() == 0 {
		t.Fatalf("server codec was not used on both directions: encodes=%d decodes=%d",
			serverCodec.encodes.Load(), serverCodec.decodes.Load())
	}
	if clientCodec.encodes.Load() == 0 || clientCodec.decodes.Load() == 0 {
		t.Fatalf("client codec was not used on both directions: encodes=%d decodes=%d",
			clientCodec.encodes.Load(), clientCodec.decodes.Load())
	}
	if intercepted.Load() == 0 {
		t.Fatal("PacketInterceptor never saw a datagram")
	}

	// Transport.WriteTo bypasses PacketCodec: the peer must receive the exact
	// bytes with no codec prefix.
	rawSink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rawSink.Close()
	rawPayload := []byte("round9-unframed-write-to")
	if _, err := serverTransport.WriteTo(rawPayload, rawSink.LocalAddr()); err != nil {
		t.Fatalf("Transport.WriteTo: %v", err)
	}
	_ = rawSink.SetReadDeadline(time.Now().Add(2 * time.Second))
	rawBuf := make([]byte, 2048)
	n, _, err := rawSink.ReadFromUDP(rawBuf)
	if err != nil {
		t.Fatalf("raw sink read: %v", err)
	}
	if !bytes.Equal(rawBuf[:n], rawPayload) {
		t.Fatalf("Transport.WriteTo was codec-framed: got %x, want %x", rawBuf[:n], rawPayload)
	}
}
