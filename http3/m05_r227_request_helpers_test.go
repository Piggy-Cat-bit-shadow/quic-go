package http3

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
)

// New r262 TASKBOOK M05 probe: actual HTTP/3 client/server over UDP loopback,
// EXTENDED CONNECT connect-udp request stream, RFC9297 HTTP Datagrams.
// No production source changes; no synthetic queue or scripted client.

type h3m05Gate struct {
	*net.UDPConn
	stalled   atomic.Bool
	release   chan struct{}
	resumeOne sync.Once
}

func (g *h3m05Gate) stall() { g.stalled.Store(true) }
func (g *h3m05Gate) resume() {
	g.stalled.Store(false)
	g.resumeOne.Do(func() { close(g.release) })
}
func (g *h3m05Gate) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		if !g.stalled.Load() {
			return g.UDPConn.ReadFrom(p)
		}
		select {
		case <-g.release:
		}
	}
}

func h3m05Cert() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func h3m05Stats(ds []time.Duration) (min, p50, p95, p99, max time.Duration) {
	if len(ds) == 0 {
		return
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	at := func(p float64) time.Duration {
		i := int(math.Ceil(p*float64(len(ds)))) - 1
		if i < 0 {
			i = 0
		}
		if i >= len(ds) {
			i = len(ds) - 1
		}
		return ds[i]
	}
	return ds[0], at(.50), at(.95), at(.99), ds[len(ds)-1]
}

func h3m05Payload(seq, size int) []byte {
	p := make([]byte, size)
	binary.BigEndian.PutUint64(p[:8], uint64(seq))
	binary.BigEndian.PutUint64(p[8:16], uint64(time.Now().UnixNano()))
	for i := 16; i < size; i++ {
		p[i] = byte(seq + i)
	}
	return p
}

func h3m05QueueLen(s *Stream) int {
	st, ok := s.datagramStream.(*stateTrackingStream)
	if !ok {
		return -1
	}
	st.mx.Lock()
	defer st.mx.Unlock()
	return len(st.queue)
}

type h3m05HandlerState struct {
	streams  chan *Stream
	received chan []byte
	start    chan struct{}
	proto    chan string
}

func h3m05Handler(state *h3m05HandlerState) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		streamer, ok := w.(HTTPStreamer)
		if !ok {
			http.Error(w, "not streamer", http.StatusInternalServerError)
			return
		}
		settingser, ok := w.(Settingser)
		if !ok {
			http.Error(w, "not settingser", http.StatusInternalServerError)
			return
		}
		select {
		case <-settingser.ReceivedSettings():
		case <-r.Context().Done():
			return
		}
		state.proto <- r.Method + " " + r.Proto
		s := streamer.HTTPStream()
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		state.streams <- s
		if state.start != nil {
			select {
			case <-state.start:
			case <-r.Context().Done():
				return
			}
		}
		for {
			d, err := s.ReceiveDatagram(r.Context())
			if err != nil {
				return
			}
			state.received <- d
		}
	})
}

type h3m05Client struct {
	conn     *ClientConn
	tr       *Transport
	request  *RequestStream
	serverS  *Stream
	state    *h3m05HandlerState
	gate     *h3m05Gate
	settings *Settings
	proto    string
	status   int
}

func h3m05Setup(t *testing.T, gatePause bool) *h3m05Client {
	t.Helper()
	state := &h3m05HandlerState{streams: make(chan *Stream, 1), received: make(chan []byte, 2048), proto: make(chan string, 1)}
	if gatePause {
		state.start = make(chan struct{})
	}
	cert := h3m05Cert()
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{NextProtoH3}}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	gate := &h3m05Gate{UDPConn: udp, release: make(chan struct{})}
	server := &Server{Handler: h3m05Handler(state), EnableDatagrams: true, TLSConfig: serverTLS, QUICConfig: &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 30 * time.Second}}
	go func() { _ = server.Serve(gate) }()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	t.Cleanup(func() {
		gate.resume()
		_ = server.Close()
		_ = gate.Close()
		cancel()
	})
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{NextProtoH3}}
	qc, err := quic.DialAddrEarly(ctx, gate.LocalAddr().String(), clientTLS, &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("quic dial: %v", err)
	}
	tr := &Transport{EnableDatagrams: true, DisableCompression: true, TLSClientConfig: clientTLS, QUICConfig: &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second}}
	c := tr.NewClientConn(qc)
	t.Cleanup(func() {
		_ = c.CloseWithError(0, "")
		_ = tr.Close()
	})
	select {
	case <-c.ReceivedSettings():
	case <-ctx.Done():
		t.Fatal("no HTTP/3 settings")
	}
	rs, err := c.OpenRequestStream(ctx)
	if err != nil {
		t.Fatalf("open request stream: %v", err)
	}
	u := &url.URL{Scheme: "https", Host: gate.LocalAddr().String(), Path: "/m05-real-h3"}
	req := &http.Request{Method: http.MethodConnect, URL: u, Host: gate.LocalAddr().String(), Proto: "connect-udp", Header: http.Header{}}
	if err := rs.SendRequestHeader(req); err != nil {
		t.Fatalf("send extended CONNECT: %v", err)
	}
	resp, err := rs.ReadResponse()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var ss *Stream
	select {
	case ss = <-state.streams:
	case <-time.After(5 * time.Second):
		t.Fatal("server handler did not obtain stream")
	}
	return &h3m05Client{conn: c, tr: tr, request: rs, serverS: ss, state: state, gate: gate, settings: c.Settings(), proto: <-state.proto, status: resp.StatusCode}
}

func TestTaskbookM05RealHTTP3RequestStreamProbe(t *testing.T) {
	t.Run("paced-extended-connect-datagrams", func(t *testing.T) {
		c := h3m05Setup(t, false)
		const n, size = 256, 1000
		t.Logf("M05_REAL_H3 setup status=%d method_proto=%q enable_datagrams=%v enable_extended_connect=%v", c.status, c.proto, c.settings.EnableDatagrams, c.settings.EnableExtendedConnect)
		if c.status != 200 || !c.settings.EnableDatagrams || !c.settings.EnableExtendedConnect {
			t.Fatalf("H3 datagram setup failed: status=%d settings=%+v", c.status, c.settings)
		}
		calls := make([]time.Duration, 0, n)
		for i := 0; i < n; i++ {
			p := h3m05Payload(i, size)
			s := time.Now()
			err := c.request.SendDatagram(p)
			calls = append(calls, time.Since(s))
			if err != nil {
				t.Fatalf("H3 SendDatagram seq%d: %v", i, err)
			}
			time.Sleep(100 * time.Microsecond)
		}
		lat := make([]time.Duration, 0, n)
		bytes := 0
		for i := 0; i < n; i++ {
			select {
			case d := <-c.state.received:
				bytes += len(d)
				if len(d) != size {
					t.Fatalf("delivered H3 payload got %dB want%dB", len(d), size)
				}
				sent := int64(binary.BigEndian.Uint64(d[8:16]))
				lat = append(lat, time.Since(time.Unix(0, sent)))
			case <-time.After(8 * time.Second):
				t.Fatalf("timed out after %d/%d H3 datagrams", i, n)
			}
		}
		cmin, cp50, cp95, cp99, cmax := h3m05Stats(calls)
		lmin, lp50, lp95, lp99, lmax := h3m05Stats(lat)
		t.Logf("M05_REAL_H3 phase=paced method_proto=%q payload=%d offered=%d send_nil=%d app_delivered=%d app_bytes=%d h3_server_per_stream_queue_remaining=%d h3_server_core_receive_drops=%d h3_client_core_receive_drops=%d send_call_min=%s p50=%s p95=%s p99=%s max=%s delivery_min=%s p50=%s p95=%s p99=%s max=%s", c.proto, size, n, len(calls), n, bytes, h3m05QueueLen(c.serverS), c.serverS.conn.conn.DroppedDatagrams(), c.request.conn.conn.DroppedDatagrams(), cmin, cp50, cp95, cp99, cmax, lmin, lp50, lp95, lp99, lmax)
	})

	t.Run("paused-server-network-backpressure", func(t *testing.T) {
		c := h3m05Setup(t, false)
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		const n, size = 128, 1100
		c.gate.stall()
		time.Sleep(5 * time.Millisecond)
		var started, returned, failed atomic.Int64
		durs := make([]time.Duration, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(seq int) {
				defer wg.Done()
				started.Add(1)
				s := time.Now()
				err := c.request.SendDatagram(h3m05Payload(seq, size))
				durs[seq] = time.Since(s)
				if err != nil {
					failed.Add(1)
				}
				returned.Add(1)
			}(i)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && (!(started.Load() == n && returned.Load() < n)) {
			time.Sleep(time.Millisecond)
		}
		midReturned := returned.Load()
		blocked := started.Load() - midReturned
		if blocked == 0 {
			t.Fatalf("no public H3 SendDatagram backpressure observed: started=%d returned=%d", started.Load(), returned.Load())
		}
		time.Sleep(250 * time.Millisecond)
		heldReturned := returned.Load()
		heldBlocked := n - heldReturned
		runtime.GC()
		runtime.ReadMemStats(&m1)
		c.gate.resume()
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(12 * time.Second):
			t.Fatalf("H3 SendDatagram did not unblock after peer resume: returned=%d", returned.Load())
		}
		delivered, bytes := 0, 0
		waitUntil := time.Now().Add(8 * time.Second)
		for delivered < n && time.Now().Before(waitUntil) {
			select {
			case d := <-c.state.received:
				delivered++
				bytes += len(d)
			case <-time.After(100 * time.Millisecond):
			}
		}
		cmin, cp50, cp95, cp99, cmax := h3m05Stats(durs)
		liveGrow := int64(m1.HeapAlloc) - int64(m0.HeapAlloc)
		t.Logf("M05_REAL_H3 phase=paused-peer-network method_proto=%q payload=%d offered=%d started=%d_returned_before_resume=%d_blocked_before_resume=%d_returned_at_full_hold=%d_blocked_at_full_hold=%d returned_final=%d failed=%d app_delivered=%d app_bytes=%d h3_server_queue_len_final=%d core_receive_drops_server=%d client=%d send_call_min=%s p50=%s p95=%s p99=%s max=%s gc_live_heap_before=%d_during_hold_afterGC=%d_growth=%d num_gc_delta=%d", c.proto, size, n, started.Load(), midReturned, blocked, heldReturned, heldBlocked, returned.Load(), failed.Load(), delivered, bytes, h3m05QueueLen(c.serverS), c.serverS.conn.conn.DroppedDatagrams(), c.request.conn.conn.DroppedDatagrams(), cmin, cp50, cp95, cp99, cmax, m0.HeapAlloc, m1.HeapAlloc, liveGrow, m1.NumGC-m0.NumGC)
		if failed.Load() != 0 || delivered != n {
			t.Fatalf("paused H3 flow: failed=%d delivered=%d/%d", failed.Load(), delivered, n)
		}
	})

	for _, count := range []int{512, 1200} {
		t.Run(fmt.Sprintf("burst-slow-app-%d", count), func(t *testing.T) {
			c := h3m05Setup(t, true)
			const size = 1000
			calls := make([]time.Duration, 0, count)
			for i := 0; i < count; i++ {
				s := time.Now()
				err := c.request.SendDatagram(h3m05Payload(i, size))
				calls = append(calls, time.Since(s))
				if err != nil {
					t.Fatalf("burst SendDatagram seq%d: %v", i, err)
				}
			}
			waitUntil := time.Now().Add(10 * time.Second)
			observedQueue, observedMax := 0, 0
			for time.Now().Before(waitUntil) {
				observedQueue = h3m05QueueLen(c.serverS)
				if observedQueue > observedMax {
					observedMax = observedQueue
				}
				if observedQueue+int(c.serverS.conn.conn.DroppedDatagrams()) >= count {
					break
				}
				time.Sleep(time.Millisecond)
			}
			time.Sleep(150 * time.Millisecond)
			atRelease := h3m05QueueLen(c.serverS)
			if observedMax < atRelease {
				observedMax = atRelease
			}
			coreDropped := int(c.serverS.conn.conn.DroppedDatagrams())
			close(c.state.start)
			delivered, bytes := 0, 0
			deliveryDeadline := time.Now().Add(8 * time.Second)
			for delivered < atRelease && time.Now().Before(deliveryDeadline) {
				select {
				case d := <-c.state.received:
					delivered++
					bytes += len(d)
				case <-time.After(100 * time.Millisecond):
				}
			}
			time.Sleep(30 * time.Millisecond)
			cmin, cp50, cp95, cp99, cmax := h3m05Stats(calls)
			t.Logf("M05_REAL_H3 phase=burst-slow-app method_proto=%q payload=%d offered_to_public_SendDatagram=%d send_nil=%d queued_observed_before_app_read=%d observed_per_stream_queue_max=%d app_read_released_after_hold=150ms_plus_settle delivered_to_handler=%d bytes=%d_h3_per_stream_cap=%d missing_vs_offered=%d h3_server_queue_remaining=%d_after_read h3_server_core_receive_drops=%d h3_client_receive_drops=%d send_call_min=%s p50=%s p95=%s p99=%s max=%s", c.proto, size, count, len(calls), atRelease, observedMax, delivered, bytes, streamDatagramQueueLen, count-delivered-coreDropped, h3m05QueueLen(c.serverS), coreDropped, c.request.conn.conn.DroppedDatagrams(), cmin, cp50, cp95, cp99, cmax)
			if count == 512 && (delivered != 512 || coreDropped != 0) {
				t.Fatalf("512 H3 burst expected full delivery: delivered=%d coreDropped=%d", delivered, coreDropped)
			}
			if count == 1200 && (atRelease != streamDatagramQueueLen || delivered != streamDatagramQueueLen) {
				t.Fatalf("1200 H3 burst expected observable per-stream cap fill: queued=%d delivered=%d", atRelease, delivered)
			}
		})
	}
}
