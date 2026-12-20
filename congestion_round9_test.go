package quic_test

// Round-9 proof for the injected congestion-controller state feedback. The
// production call sites install a congestion controller after DialEarly
// returns. This loopback exercises that exact ordering, then checks the
// feedback contract from congestion/interface.go against real ACKs:
// packet numbers reported to the controller are connection-global and
// strictly increasing, and no ack/loss/neuter report refers to a packet the
// controller did not see sent.

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

type f03CongestionRecorder struct {
	mu sync.Mutex

	sent      map[congestion.PacketNumber]bool
	sentOrder []congestion.PacketNumber
	acked     []congestion.PacketNumber
	exAcked   []congestion.PacketNumber
	exLost    []congestion.PacketNumber
	neutered  []congestion.PacketNumber
	badReport []congestion.PacketNumber

	// pending mirrors the controller's view of ack-eliciting bytes in flight.
	// OnPacketSent adds, OnPacketAcked / OnCongestionEvent(lostBytes>0) /
	// OnPacketNeutered remove. When it returns to zero every sent send-buffer
	// has been settled back to the caller/controller.
	pending              map[congestion.PacketNumber]congestion.ByteCount
	pendingBytes         congestion.ByteCount
	unexpectedSettlement []congestion.PacketNumber
	invalidFeedback      []string
	sawAckedSentTime     bool
	sawLostFeedback      bool

	lastMaxDatagramSize congestion.ByteCount
	appLimitedCalls     int
}

func newF03CongestionRecorder() *f03CongestionRecorder {
	return &f03CongestionRecorder{
		sent:    make(map[congestion.PacketNumber]bool),
		pending: make(map[congestion.PacketNumber]congestion.ByteCount),
	}
}

func (r *f03CongestionRecorder) recordReport(number congestion.PacketNumber, isSent bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !isSent || !r.sent[number] {
		r.badReport = append(r.badReport, number)
	}
}

func (r *f03CongestionRecorder) SetRTTStatsProvider(congestion.RTTStatsProvider) {}
func (r *f03CongestionRecorder) TimeUntilSend(congestion.ByteCount) monotime.Time {
	return monotime.Now()
}
func (r *f03CongestionRecorder) HasPacingBudget(monotime.Time) bool { return true }
func (r *f03CongestionRecorder) CanSend(congestion.ByteCount) bool  { return true }
func (r *f03CongestionRecorder) MaybeExitSlowStart()                {}
func (r *f03CongestionRecorder) OnRetransmissionTimeout(bool)       {}
func (r *f03CongestionRecorder) InSlowStart() bool                  { return true }
func (r *f03CongestionRecorder) InRecovery() bool                   { return false }
func (r *f03CongestionRecorder) GetCongestionWindow() congestion.ByteCount {
	return 1 << 20
}
func (r *f03CongestionRecorder) SetMaxDatagramSize(size congestion.ByteCount) {
	r.mu.Lock()
	r.lastMaxDatagramSize = size
	r.mu.Unlock()
}
func (r *f03CongestionRecorder) OnAppLimited(congestion.ByteCount) {
	r.mu.Lock()
	r.appLimitedCalls++
	r.mu.Unlock()
}
func (r *f03CongestionRecorder) OnPacketSent(
	_ monotime.Time,
	_ congestion.ByteCount,
	packetNumber congestion.PacketNumber,
	bytesSent congestion.ByteCount,
	isRetransmittable bool,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent[packetNumber] = true
	r.sentOrder = append(r.sentOrder, packetNumber)
	if isRetransmittable {
		r.pending[packetNumber] = bytesSent
		r.pendingBytes += bytesSent
	}
}
func (r *f03CongestionRecorder) OnPacketAcked(
	number congestion.PacketNumber,
	ackedBytes congestion.ByteCount,
	_ congestion.ByteCount,
	_ monotime.Time,
) {
	r.recordReport(number, true)
	r.mu.Lock()
	r.acked = append(r.acked, number)
	if ackedBytes <= 0 {
		r.invalidFeedback = append(r.invalidFeedback, "OnPacketAcked with non-positive ackedBytes")
	}
	if pending, ok := r.pending[number]; ok {
		r.pendingBytes -= pending
		delete(r.pending, number)
	} else {
		r.unexpectedSettlement = append(r.unexpectedSettlement, number)
	}
	r.mu.Unlock()
}
func (r *f03CongestionRecorder) OnCongestionEvent(number congestion.PacketNumber, lostBytes congestion.ByteCount, _ congestion.ByteCount) {
	// Losses through the base interface may repeat an Ex event; only the
	// "number was sent at all" property is checked here.
	r.recordReport(number, true)
	r.mu.Lock()
	if lostBytes > 0 {
		r.sawLostFeedback = true
		if pending, ok := r.pending[number]; ok {
			r.pendingBytes -= pending
			delete(r.pending, number)
		} else {
			r.unexpectedSettlement = append(r.unexpectedSettlement, number)
		}
	}
	r.mu.Unlock()
}
func (r *f03CongestionRecorder) OnCongestionEventEx(
	_ congestion.ByteCount,
	_ monotime.Time,
	acked []congestion.AckedPacketInfo,
	lost []congestion.LostPacketInfo,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range acked {
		if !r.sent[p.PacketNumber] {
			r.badReport = append(r.badReport, p.PacketNumber)
		}
		if p.BytesAcked <= 0 {
			r.invalidFeedback = append(r.invalidFeedback, "AckedPacketInfo with non-positive BytesAcked")
		}
		if !p.SentTime.IsZero() {
			r.sawAckedSentTime = true
		}
		if p.PacketNumber <= 0 {
			r.invalidFeedback = append(r.invalidFeedback, "AckedPacketInfo with non-positive PacketNumber")
		}
		r.exAcked = append(r.exAcked, p.PacketNumber)
	}
	for _, p := range lost {
		if !r.sent[p.PacketNumber] {
			r.badReport = append(r.badReport, p.PacketNumber)
		}
		if p.BytesLost <= 0 {
			r.invalidFeedback = append(r.invalidFeedback, "LostPacketInfo with non-positive BytesLost")
		}
		r.sawLostFeedback = true
		r.exLost = append(r.exLost, p.PacketNumber)
	}
}
func (r *f03CongestionRecorder) OnPacketNeutered(packetNumber congestion.PacketNumber) {
	r.recordReport(packetNumber, true)
	r.mu.Lock()
	r.neutered = append(r.neutered, packetNumber)
	if pending, ok := r.pending[packetNumber]; ok {
		r.pendingBytes -= pending
		delete(r.pending, packetNumber)
	}
	r.mu.Unlock()
}
func (r *f03CongestionRecorder) OnPacketsLost(congestion.PacketNumber) {}

func TestInjectedCongestionControllerFeedbackLoopback(t *testing.T) {
	certificate := testCertificate(t)
	listener, err := quic.ListenAddr("127.0.0.1:0", testTLSConfig(certificate, true), &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	clientConn, err := quic.DialAddr(ctx, listener.Addr().String(), testTLSConfig(certificate, false), &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientConn.CloseWithError(0, "") })
	serverConn, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverConn.CloseWithError(0, "") })

	// Production installs the controller right after DialEarly returns. At
	// this point handshake packets have already been sent and are not reported
	// to the injected controller; later ACKs must only refer to packets sent
	// after installation.
	recorder := newF03CongestionRecorder()
	clientConn.SetCongestionControl(recorder)
	if recorder.lastMaxDatagramSize == 0 {
		t.Fatal("SetCongestionControl did not seed the controller with a max datagram size")
	}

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
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("round9-injected-congestion-"), 512)
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(stream)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	select {
	case err := <-echoDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("server echo did not finish")
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		recorder.mu.Lock()
		acked := len(recorder.acked)
		recorder.mu.Unlock()
		if acked > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the injected controller received no ACK feedback")
		}
		time.Sleep(time.Millisecond)
	}

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.badReport) != 0 {
		t.Fatalf("controller was told about packets it never saw sent: %v", recorder.badReport)
	}
	for i := 1; i < len(recorder.sentOrder); i++ {
		if recorder.sentOrder[i] <= recorder.sentOrder[i-1] {
			t.Fatalf("injected controller packet numbers are not strictly increasing: %v", recorder.sentOrder)
		}
	}
	if len(recorder.exAcked) == 0 {
		t.Fatalf("CongestionControlEx received no acked-packet event (sent=%d acked=%d)", len(recorder.sentOrder), len(recorder.acked))
	}
}

// f03LossyPacketConn is the controlled fault injector for the loss/reorder
// fixture. Once armed it drops the first large (stream-bearing) client
// datagram and delays the second one past the following datagrams, then lets
// everything else through. The dropped WriteTo reports success exactly as a
// real loss does: the QUIC stack still believes the bytes left the socket
// until its loss detection reports the packet.
type f03LossyPacketConn struct {
	net.PacketConn
	armed        atomic.Bool
	dropped      atomic.Bool
	delayed      atomic.Bool
	droppedCount atomic.Int32
	delayedCount atomic.Int32
	delayedDone  chan struct{}
}

func (c *f03LossyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.armed.Load() && len(p) > 800 {
		if !c.dropped.Swap(true) {
			c.droppedCount.Add(1)
			return len(p), nil
		}
		if !c.delayed.Swap(true) {
			c.delayedCount.Add(1)
			held := append([]byte(nil), p...) // WriteTo returns before the delayed send
			go func() {
				time.Sleep(30 * time.Millisecond)
				_, _ = c.PacketConn.WriteTo(held, addr)
				close(c.delayedDone)
			}()
			return len(p), nil
		}
	}
	return c.PacketConn.WriteTo(p, addr)
}

func TestInjectedCongestionControllerLossAndReorderingFeedback(t *testing.T) {
	certificate := testCertificate(t)
	listener, err := quic.ListenAddr("127.0.0.1:0", testTLSConfig(certificate, true), &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	lossy := &f03LossyPacketConn{PacketConn: clientUDP, delayedDone: make(chan struct{})}
	clientTransport := &quic.Transport{Conn: lossy}
	t.Cleanup(func() {
		_ = clientTransport.Close()
		_ = clientUDP.Close()
	})
	clientConn, err := clientTransport.Dial(ctx, listener.Addr(), testTLSConfig(certificate, false), &quic.Config{
		// DPLPMTUD probe packets are deliberately not reported to congestion
		// controllers on loss, so they are not part of this fixture's pending
		// send-buffer settlement.
		DisablePathMTUDiscovery: true,
	})
	if err != nil {
		t.Fatalf("dial lossy client: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.CloseWithError(0, "") })
	serverConn, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverConn.CloseWithError(0, "") })

	recorder := newF03CongestionRecorder()
	clientConn.SetCongestionControl(recorder)

	go func() {
		for {
			str, acceptErr := serverConn.AcceptStream(ctx)
			if acceptErr != nil {
				return
			}
			go func(str *quic.Stream) {
				data, readErr := io.ReadAll(str)
				if readErr != nil {
					return
				}
				_, _ = str.Write(data)
				_ = str.Close()
			}(str)
		}
	}()

	// Arm the fault injector only after the controller is installed and the
	// connection is past the handshake, so only 1-RTT stream packets are hit.
	lossy.armed.Store(true)
	stream, err := clientConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("round10-loss-reorder-"), 2048) // ~49 KiB, many packets
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("read after controlled loss/reorder: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("loss/reorder echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	if !lossy.dropped.Load() || !lossy.delayed.Load() {
		t.Fatalf("fault injector did not hit both controls: dropped=%v delayed=%v",
			lossy.dropped.Load(), lossy.delayed.Load())
	}
	// Let the delayed datagram actually reach the live connection (after
	// higher-numbered packets), so the scenario is reordering and not merely
	// a second loss.
	select {
	case <-lossy.delayedDone:
	case <-ctx.Done():
		t.Fatalf("delayed datagram was never forwarded: %v", context.Cause(ctx))
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		recorder.mu.Lock()
		settled := len(recorder.pending) == 0 && recorder.pendingBytes == 0
		fedBack := len(recorder.exLost) > 0 && len(recorder.exAcked) > 0 && recorder.sawLostFeedback
		recorder.mu.Unlock()
		if settled && fedBack {
			break
		}
		if time.Now().After(deadline) {
			recorder.mu.Lock()
			t.Fatalf("loss/reorder feedback did not settle: sent=%d pending=%v pendingBytes=%d exLost=%v exAcked=%d unexpected=%v invalid=%v",
				len(recorder.sentOrder), recorder.pending, recorder.pendingBytes,
				recorder.exLost, len(recorder.exAcked), recorder.unexpectedSettlement, recorder.invalidFeedback)
			recorder.mu.Unlock()
		}
		time.Sleep(5 * time.Millisecond)
	}

	recorder.mu.Lock()
	if len(recorder.badReport) != 0 {
		t.Fatalf("loss/reorder reported packets never sent to the controller: %v", recorder.badReport)
	}
	if len(recorder.invalidFeedback) != 0 {
		t.Fatalf("invalid congestion feedback objects: %v", recorder.invalidFeedback)
	}
	if len(recorder.unexpectedSettlement) != 0 {
		t.Fatalf("feedback settled a packet that was not outstanding in the fixture: %v", recorder.unexpectedSettlement)
	}
	if !recorder.sawAckedSentTime {
		t.Fatal("AckedPacketInfo did not carry SentTime")
	}
	if len(recorder.exLost) == 0 || len(recorder.exAcked) == 0 || !recorder.sawLostFeedback {
		t.Fatalf("expected both lost and acked feedback after controlled loss/reorder: lost=%d acked=%d",
			len(recorder.exLost), len(recorder.exAcked))
	}
	for i := 1; i < len(recorder.sentOrder); i++ {
		if recorder.sentOrder[i] <= recorder.sentOrder[i-1] {
			t.Fatalf("loss/reorder sent packet numbers are not strictly increasing: %v", recorder.sentOrder)
		}
	}
	recorder.mu.Unlock()

	// The send buffers and congestion bookkeeping must be reusable for new
	// traffic after the loss/reorder has been fully settled.
	stream2, err := clientConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload2 := []byte("after-controlled-loss-and-reorder")
	if _, err := stream2.Write(payload2); err != nil {
		t.Fatal(err)
	}
	if err := stream2.Close(); err != nil {
		t.Fatal(err)
	}
	got2, err := io.ReadAll(stream2)
	if err != nil {
		t.Fatalf("follow-up request after loss/reorder: %v", err)
	}
	if !bytes.Equal(got2, payload2) {
		t.Fatalf("follow-up echo=%q, want %q", got2, payload2)
	}
}
