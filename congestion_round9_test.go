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
	"sync"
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

	lastMaxDatagramSize congestion.ByteCount
	appLimitedCalls     int
}

func newF03CongestionRecorder() *f03CongestionRecorder {
	return &f03CongestionRecorder{sent: make(map[congestion.PacketNumber]bool)}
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
	_ congestion.ByteCount,
	_ bool,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent[packetNumber] = true
	r.sentOrder = append(r.sentOrder, packetNumber)
}
func (r *f03CongestionRecorder) OnPacketAcked(
	number congestion.PacketNumber,
	_ congestion.ByteCount,
	_ congestion.ByteCount,
	_ monotime.Time,
) {
	r.recordReport(number, true)
	r.mu.Lock()
	r.acked = append(r.acked, number)
	r.mu.Unlock()
}
func (r *f03CongestionRecorder) OnCongestionEvent(number congestion.PacketNumber, _ congestion.ByteCount, _ congestion.ByteCount) {
	// Losses through the base interface may repeat an Ex event; only the
	// "number was sent at all" property is checked here.
	r.recordReport(number, true)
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
		r.exAcked = append(r.exAcked, p.PacketNumber)
	}
	for _, p := range lost {
		if !r.sent[p.PacketNumber] {
			r.badReport = append(r.badReport, p.PacketNumber)
		}
		r.exLost = append(r.exLost, p.PacketNumber)
	}
}
func (r *f03CongestionRecorder) OnPacketNeutered(packetNumber congestion.PacketNumber) {
	r.recordReport(packetNumber, true)
	r.mu.Lock()
	r.neutered = append(r.neutered, packetNumber)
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
