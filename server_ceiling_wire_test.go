package quic_test

// Wire-level proof for the SERVER half of InitialPacketSizeCeiling.
//
// The unit test next to prepareServerConfig only shows that the resolved Config
// field is clamped. This test starts a real listener over loopback, completes a
// QUIC handshake with a real client, and records the UDP payload lengths the
// server writes to its socket. It covers both ways a server obtains its Config:
//
//   - the listener's own Config, and
//   - the per-client Config returned by Config.GetConfigForClient.
//
// In both cases the requested InitialPacketSize is 1400 and the ceiling is
// 1232. Once the client's transport parameters are known the server may send
// full-size 1-RTT packets; with the ceiling applied those packets must stop at
// 1232 bytes. Without the server-side clamp the same write produces 1400-byte
// datagrams, so checking the lengths recorded at the socket (rather than the
// resolved field) is what makes this test able to catch the original bug.

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
)

const (
	serverCeilingTestALPN      = "server-ceiling-wire-test"
	serverCeilingTestRequested = 1400
	serverCeilingTestCeiling   = 1232
)

// serverCeilingPacketConn records the length of every UDP payload written by
// the server. Embedding net.PacketConn hides the underlying *net.UDPConn's
// SyscallConn method from quic-go, so each packet is written through this
// WriteTo (no GSO coalescing) and len(p) is the actual datagram length.
type serverCeilingPacketConn struct {
	net.PacketConn

	mu    sync.Mutex
	sizes []int
}

func (c *serverCeilingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.sizes = append(c.sizes, len(p))
	c.mu.Unlock()
	return c.PacketConn.WriteTo(p, addr)
}

func (c *serverCeilingPacketConn) snapshot() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]int(nil), c.sizes...)
}

func TestServerInitialPacketSizeCeilingReachesTheWire(t *testing.T) {
	for _, testCase := range []struct {
		name        string
		viaCallback bool
	}{
		{name: "listener config"},
		{name: "GetConfigForClient config", viaCallback: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			runServerCeilingWireTest(t, testCase.viaCallback)
		})
	}
}

func runServerCeilingWireTest(t *testing.T, viaCallback bool) {
	t.Helper()

	certificate := testCertificate(t)
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen loopback UDP: %v", err)
	}
	recorder := &serverCeilingPacketConn{PacketConn: udpConn}

	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{serverCeilingTestALPN},
	}
	serverConfig := &quic.Config{
		InitialPacketSize:        serverCeilingTestRequested,
		InitialPacketSizeCeiling: serverCeilingTestCeiling,
		EnableDatagrams:          true,
	}
	var callbackCalls atomic.Int32
	if viaCallback {
		serverConfig = &quic.Config{
			EnableDatagrams: true,
			GetConfigForClient: func(info *quic.ClientInfo) (*quic.Config, error) {
				callbackCalls.Add(1)
				return &quic.Config{
					InitialPacketSize:        serverCeilingTestRequested,
					InitialPacketSizeCeiling: serverCeilingTestCeiling,
					EnableDatagrams:          true,
				}, nil
			},
		}
	}

	listener, err := quic.Listen(recorder, tlsConf, serverConfig)
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("start listener: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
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
		NextProtos:         []string{serverCeilingTestALPN},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("dial listener: %v", err)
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
		t.Fatalf("server never accepted the connection: %v", context.Cause(ctx))
	}
	t.Cleanup(func() { _ = serverConn.CloseWithError(0, "") })
	if viaCallback && callbackCalls.Load() == 0 {
		t.Fatal("GetConfigForClient was never called; the callback config path was not exercised")
	}

	select {
	case <-serverConn.HandshakeComplete():
	case <-ctx.Done():
		t.Fatalf("server handshake never completed: %v", context.Cause(ctx))
	}

	// The first server datagram is the Initial/Handshake flight. A server
	// Initial flight has to be padded to at least 1200 bytes, and it may not
	// exceed the ceiling. (Before the client's transport parameters arrive the
	// server caps its own packets at 1200, so this first write is a ceiling
	// sanity check rather than the discriminating measurement.)
	before := recorder.snapshot()
	if len(before) == 0 {
		t.Fatal("the server wrote no datagram before the handshake completed")
	}
	// The first write is usually the padded Initial/Handshake flight, but a tiny
	// ACK can be written ahead of it depending on scheduling. Check every
	// pre-handshake datagram against the ceiling, and require that the padded
	// Initial flight was actually observed rather than assuming it was index 0.
	sawPaddedInitial := false
	for _, size := range before {
		if size > serverCeilingTestCeiling {
			t.Fatalf("server emitted a %d-byte datagram during the handshake; ceiling is %d (all: %v)",
				size, serverCeilingTestCeiling, before)
		}
		if size >= 1200 {
			sawPaddedInitial = true
		}
	}
	if !sawPaddedInitial {
		t.Fatalf("no pre-handshake server datagram was padded to at least 1200 bytes (all: %v)", before)
	}

	// Send a burst that is much larger than one full-size packet, so the server
	// has to emit max-size 1-RTT packets after learning the client's transport
	// parameters. These packets are where an unclamped InitialPacketSize=1400
	// would show up on the wire.
	const payloadSize = 16 * 1024
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte(i)
	}
	type readResult struct {
		got []byte
		err error
	}
	readDone := make(chan readResult, 1)
	go func() {
		stream, acceptErr := clientConn.AcceptStream(ctx)
		if acceptErr != nil {
			readDone <- readResult{err: acceptErr}
			return
		}
		got, readErr := io.ReadAll(stream)
		readDone <- readResult{got: got, err: readErr}
	}()

	stream, err := serverConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open server stream: %v", err)
	}
	if _, err := stream.Write(payload); err != nil {
		t.Fatalf("write server payload: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("close server stream: %v", err)
	}

	select {
	case result := <-readDone:
		if result.err != nil {
			t.Fatalf("client read: %v", result.err)
		}
		if !bytes.Equal(result.got, payload) {
			t.Fatalf("client received %d bytes that differ from the %d-byte payload", len(result.got), len(payload))
		}
	case <-ctx.Done():
		t.Fatalf("client never received the large payload: %v", context.Cause(ctx))
	}

	all := recorder.snapshot()
	if len(all) < len(before)+2 {
		t.Fatalf("expected several datagrams after the handshake, got before=%v after=%v", before, all)
	}
	tail := all[len(before):]
	maxSize, fullSize := 0, 0
	for _, size := range tail {
		if size > serverCeilingTestCeiling {
			t.Fatalf("server emitted a %d-byte UDP datagram after the handshake; ceiling is %d (before=%v after=%v)",
				size, serverCeilingTestCeiling, before, all)
		}
		if size > maxSize {
			maxSize = size
		}
		if size == serverCeilingTestCeiling {
			fullSize++
		}
	}
	// The packets must actually use the capacity below the ceiling. A server
	// that simply stopped at the 1200-byte minimum would satisfy "<= 1232" but
	// would not prove that the clamped preference reaches the packetizer.
	if maxSize != serverCeilingTestCeiling || fullSize < 2 {
		t.Fatalf("server big-payload datagrams max=%d full=%d, want max=%d and at least 2 full-size packets (tail=%v all=%v)",
			maxSize, fullSize, serverCeilingTestCeiling, tail, all)
	}
	t.Logf("%s: pre-handshake datagrams=%v; post-handshake datagrams=%v; full-size=%d",
		map[bool]string{false: "listener config", true: "GetConfigForClient config"}[viaCallback],
		before, tail, fullSize)
}
