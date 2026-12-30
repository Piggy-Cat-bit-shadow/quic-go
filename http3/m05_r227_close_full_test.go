package http3

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
)

// r262 extension at tested dependency c3023. Test-only probe of multiple real
// RFC9297 request streams on ONE real HTTP/3 UDP-loopback connection. It measures
// public SendDatagram calls, process CPU (GetProcessTimes, includes the whole Go
// test process and sampler), observable per-stream queue occupancy, and whole-
// process Go heap after explicit GC. No production/pinned API was invented.

type msHandle struct {
	stream    *Stream
	allow     chan struct{}
	delivered atomic.Int64
	bytes     atomic.Int64
	done      chan struct{}
	doneOnce  sync.Once
}

func (h *msHandle) finish() { h.doneOnce.Do(func() { close(h.done) }) }

type msState struct{ handles chan *msHandle }

func msHandler(state *msState) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		streamer, ok := w.(HTTPStreamer)
		if !ok {
			http.Error(w, "not streamer", 500)
			return
		}
		settingser, ok := w.(Settingser)
		if !ok {
			http.Error(w, "not settingser", 500)
			return
		}
		select {
		case <-settingser.ReceivedSettings():
		case <-r.Context().Done():
			return
		}
		h := &msHandle{stream: streamer.HTTPStream(), allow: make(chan struct{}), done: make(chan struct{})}
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		state.handles <- h
		defer h.finish()
		select {
		case <-h.allow:
		case <-r.Context().Done():
			return
		}
		for {
			d, err := h.stream.ReceiveDatagram(r.Context())
			if err != nil {
				return
			}
			h.delivered.Add(1)
			h.bytes.Add(int64(len(d)))
		}
	})
}

type msClient struct {
	conn     *ClientConn
	tr       *Transport
	server   *Server
	gate     *h3m05Gate
	cancel   context.CancelFunc
	reqs     []*RequestStream
	handles  []*msHandle
	closeOne sync.Once
}

func msSetup(t *testing.T, streams int) *msClient {
	return msSetupWithIdleTimeout(t, streams, 0)
}

func msSetupWithIdleTimeout(t *testing.T, streams int, idleTimeout time.Duration) *msClient {
	t.Helper()
	state := &msState{handles: make(chan *msHandle, streams)}
	cert := h3m05Cert()
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{NextProtoH3}}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	gate := &h3m05Gate{UDPConn: udp, release: make(chan struct{})}
	server := &Server{Handler: msHandler(state), EnableDatagrams: true, IdleTimeout: idleTimeout, TLSConfig: serverTLS, QUICConfig: &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 30 * time.Second}}
	go func() { _ = server.Serve(gate) }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{NextProtoH3}}
	qc, err := quic.DialAddrEarly(ctx, gate.LocalAddr().String(), clientTLS, &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		_ = server.Close()
		_ = gate.Close()
		cancel()
		t.Fatalf("quic dial: %v", err)
	}
	tr := &Transport{EnableDatagrams: true, DisableCompression: true, TLSClientConfig: clientTLS, QUICConfig: &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second}}
	c := tr.NewClientConn(qc)
	result := &msClient{conn: c, tr: tr, server: server, gate: gate, cancel: cancel}
	select {
	case <-c.ReceivedSettings():
	case <-ctx.Done():
		t.Fatal("no HTTP/3 settings")
	}
	if !c.Settings().EnableDatagrams || !c.Settings().EnableExtendedConnect {
		t.Fatalf("missing H3 datagram/extended CONNECT settings: %+v", c.Settings())
	}
	u := &url.URL{Scheme: "https", Host: gate.LocalAddr().String(), Path: "/m05-multistream"}
	for i := 0; i < streams; i++ {
		rs, openErr := c.OpenRequestStream(ctx)
		if openErr != nil {
			result.closeNow()
			t.Fatalf("open request stream %d: %v", i, openErr)
		}
		req := &http.Request{Method: http.MethodConnect, URL: u, Host: gate.LocalAddr().String(), Proto: "connect-udp", Header: http.Header{}}
		if sendErr := rs.SendRequestHeader(req); sendErr != nil {
			result.closeNow()
			t.Fatalf("send extended CONNECT %d: %v", i, sendErr)
		}
		resp, respErr := rs.ReadResponse()
		if respErr != nil || resp.StatusCode != http.StatusOK {
			result.closeNow()
			t.Fatalf("read response %d: resp=%v err=%v", i, resp, respErr)
		}
		result.reqs = append(result.reqs, rs)
		select {
		case h := <-state.handles:
			// Server and client own distinct rawConn wrappers over the same
			// QUIC connection. Within each side every request must share its
			// first wrapper (and therefore the single physical connection).
			if len(result.handles) > 0 && (h.stream.conn != result.handles[0].stream.conn || rs.conn != result.reqs[0].conn) {
				t.Fatal("request streams are not on the same connection per peer")
			}
			result.handles = append(result.handles, h)
		case <-time.After(5 * time.Second):
			result.closeNow()
			t.Fatalf("server handler did not obtain stream %d", i)
		}
	}
	t.Cleanup(result.closeNow)
	return result
}

func (c *msClient) closeNow() {
	c.closeOne.Do(func() {
		c.cancel()
		_ = c.conn.CloseWithError(0, "")
		_ = c.tr.Close()
		_ = c.server.Close()
		_ = c.gate.Close()
	})
}

func (c *msClient) waitHandlers(timeout time.Duration) int {
	deadline := time.After(timeout)
	closed := 0
	for _, h := range c.handles {
		select {
		case <-h.done:
			closed++
		case <-deadline:
			return closed
		}
	}
	return closed
}

func msQueue(h *msHandle) (count, payloadBytes int) {
	st, ok := h.stream.datagramStream.(*stateTrackingStream)
	if !ok {
		return -1, -1
	}
	st.mx.Lock()
	defer st.mx.Unlock()
	for _, p := range st.queue {
		payloadBytes += len(p)
	}
	return len(st.queue), payloadBytes
}

func msWaitDelivered(t *testing.T, c *msClient, want int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		all := true
		for _, h := range c.handles {
			if h.delivered.Load() < want {
				all = false
				break
			}
		}
		if all {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("delivery timeout want=%d each", want)
		}
		time.Sleep(time.Millisecond)
	}
}

func msStartSampling(c *msClient) func() []int {
	maxima := make([]atomic.Int32, len(c.handles))
	stop := make(chan struct{})
	done := make(chan struct{})
	sample := func() {
		for i, h := range c.handles {
			n, _ := msQueue(h)
			for {
				old := maxima[i].Load()
				if int32(n) <= old || maxima[i].CompareAndSwap(old, int32(n)) {
					break
				}
			}
		}
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(100 * time.Microsecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				sample()
				return
			case <-ticker.C:
				sample()
			}
		}
	}()
	return func() []int {
		close(stop)
		<-done
		result := make([]int, len(maxima))
		for i := range maxima {
			result[i] = int(maxima[i].Load())
		}
		return result
	}
}

func r227QueueSnapshot(handles []*msHandle) (queues, payloads []int, totalQueued, totalBytes int) {
	queues = make([]int, 0, len(handles))
	payloads = make([]int, 0, len(handles))
	for _, h := range handles {
		n, b := msQueue(h)
		queues = append(queues, n)
		payloads = append(payloads, b)
		totalQueued += n
		totalBytes += b
	}
	return
}

func r227DeliveredTotal(handles []*msHandle) int64 {
	var total int64
	for _, h := range handles {
		total += h.delivered.Load()
	}
	return total
}

func r227RawStreamCounts(c *msClient) (clientOwned, serverOwned int) {
	c.reqs[0].conn.streamMx.Lock()
	clientOwned = len(c.reqs[0].conn.streams)
	c.reqs[0].conn.streamMx.Unlock()
	c.handles[0].stream.conn.streamMx.Lock()
	serverOwned = len(c.handles[0].stream.conn.streams)
	c.handles[0].stream.conn.streamMx.Unlock()
	return
}

// r227 new M05 boundary: 16 simultaneous real HTTP/3 request streams on one
// real QUIC connection; fill every per-stream receive queue to the observed
// cap while consumers are withheld, then close the connection without drain.
func TestR227M05FullQueueCloseWithoutDrain(t *testing.T) {
	const streams, offeredPer, size = 16, 1200, 1000
	c := msSetup(t, streams)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	goroutinesBefore := runtime.NumGoroutine()
	calls := make([]time.Duration, 0, streams*offeredPer)
	sendAccepted := 0
	for stream := 0; stream < streams; stream++ {
		for i := 0; i < offeredPer; i++ {
			begin := time.Now()
			err := c.reqs[stream].SendDatagram(h3m05Payload(stream*100000+i, size))
			calls = append(calls, time.Since(begin))
			if err != nil {
				t.Fatalf("full-close stream%d seq%d SendDatagram: %v", stream, i, err)
			}
			sendAccepted++
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			n, _ := msQueue(c.handles[stream])
			if n >= streamDatagramQueueLen {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("full-close stream%d queue did not reach cap: last=%d cap=%d serverCore=%d", stream, n, streamDatagramQueueLen, c.handles[0].stream.conn.conn.DroppedDatagrams())
			}
			time.Sleep(100 * time.Microsecond)
		}
	}
	time.Sleep(100 * time.Millisecond)
	queuesAtClose, payloadsAtClose, totalQueuedAtClose, totalPayloadAtClose := r227QueueSnapshot(c.handles)
	deliveredAtClose := r227DeliveredTotal(c.handles)
	serverCore := int(c.handles[0].stream.conn.conn.DroppedDatagrams())
	clientCore := int(c.reqs[0].conn.conn.DroppedDatagrams())
	clientOwnedBefore, serverOwnedBefore := r227RawStreamCounts(c)
	runtime.GC()
	var during runtime.MemStats
	runtime.ReadMemStats(&during)
	closeStart := time.Now()
	c.closeNow()
	closedHandlers := c.waitHandlers(3 * time.Second)
	closeDuration := time.Since(closeStart)
	time.Sleep(50 * time.Millisecond)
	queuesAfterClose, payloadsAfterClose, totalQueuedAfterClose, totalPayloadAfterClose := r227QueueSnapshot(c.handles)
	clientOwnedAfter, serverOwnedAfter := r227RawStreamCounts(c)
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	goroutinesAfter := runtime.NumGoroutine()
	cmin, p50, p95, p99, cmax := h3m05Stats(calls)
	t.Logf("M05_NEXT_CLOSE_FULL phase=full_undrained_connection_close streams=%d offered_per_stream=%d payload_size=%d send_nil=%d offered_total=%d delivered_before_close=%d queues_at_close=%v payloads_at_close=%v total_queued_at_close=%d total_payload_at_close=%d h3_cap_per_stream=%d core_recv_drops_server=%d core_recv_drops_client=%d raw_streams_before_client=%d raw_streams_before_server=%d send_call_min=%s p50=%s p95=%s p99=%s max=%s close_duration=%s handlers_done_after_close=%d raw_streams_after_client=%d raw_streams_after_server=%d queues_after_close=%v payloads_after_close=%v total_queued_after_close=%d total_payload_after_close=%d goroutines_before=%d goroutines_after=%d heap_before_gc=%d heap_full_gc=%d heap_after_close_gc=%d growth_full_vs_before=%d delta_close_vs_full=%d delta_close_vs_before=%d num_gc_before=%d num_gc_full=%d num_gc_after_close=%d forced_gc_snapshots=3", streams, offeredPer, size, sendAccepted, streams*offeredPer, deliveredAtClose, queuesAtClose, payloadsAtClose, totalQueuedAtClose, totalPayloadAtClose, streamDatagramQueueLen, serverCore, clientCore, clientOwnedBefore, serverOwnedBefore, cmin, p50, p95, p99, cmax, closeDuration, closedHandlers, clientOwnedAfter, serverOwnedAfter, queuesAfterClose, payloadsAfterClose, totalQueuedAfterClose, totalPayloadAfterClose, goroutinesBefore, goroutinesAfter, before.HeapAlloc, during.HeapAlloc, after.HeapAlloc, int64(during.HeapAlloc)-int64(before.HeapAlloc), int64(after.HeapAlloc)-int64(during.HeapAlloc), int64(after.HeapAlloc)-int64(before.HeapAlloc), before.NumGC, during.NumGC, after.NumGC)
	if sendAccepted != streams*offeredPer {
		t.Fatalf("send accepted=%d want %d", sendAccepted, streams*offeredPer)
	}
	if deliveredAtClose != 0 {
		t.Fatalf("consumers were withheld but delivered=%d", deliveredAtClose)
	}
	for stream, n := range queuesAtClose {
		if n != streamDatagramQueueLen || payloadsAtClose[stream] != n*size {
			t.Fatalf("stream%d at close queue=%d payload=%d want %d/%d", stream, n, payloadsAtClose[stream], streamDatagramQueueLen, streamDatagramQueueLen*size)
		}
	}
	if totalQueuedAtClose != streams*streamDatagramQueueLen || totalPayloadAtClose != streams*streamDatagramQueueLen*size {
		t.Fatalf("aggregate at close queued=%d payload=%d", totalQueuedAtClose, totalPayloadAtClose)
	}
	if closedHandlers != streams {
		t.Fatalf("handlers done after close=%d want %d", closedHandlers, streams)
	}
	if clientOwnedAfter != 0 || serverOwnedAfter != 0 {
		t.Fatalf("raw connections retained streams after close: client=%d server=%d", clientOwnedAfter, serverOwnedAfter)
	}
	if totalQueuedAfterClose != 0 || totalPayloadAfterClose != 0 {
		t.Fatalf("queued entries retained after undrained close: %v bytes=%v total=%d/%d", queuesAfterClose, payloadsAfterClose, totalQueuedAfterClose, totalPayloadAfterClose)
	}
}

// Control for the terminal-discard fix: data already being consumed before
// connection close must still be delivered normally; only the final close is
// allowed to discard anything left behind.
func TestR227M05DrainedBeforeClosePreserved(t *testing.T) {
	const streams, perStream, size = 4, 300, 1000
	c := msSetup(t, streams)
	for _, h := range c.handles {
		close(h.allow)
	}
	for i := 0; i < perStream; i++ {
		for stream := 0; stream < streams; stream++ {
			if err := c.reqs[stream].SendDatagram(h3m05Payload(stream*100000+i, size)); err != nil {
				t.Fatalf("drain-control stream%d seq%d SendDatagram: %v", stream, i, err)
			}
		}
	}
	msWaitDelivered(t, c, perStream, 10*time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, _, queued, payload := r227QueueSnapshot(c.handles)
		if queued == 0 && payload == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("drain-control queues did not empty: queued=%d payload=%d", queued, payload)
		}
		time.Sleep(time.Millisecond)
	}
	if delivered := r227DeliveredTotal(c.handles); delivered != streams*perStream {
		t.Fatalf("drain-control delivered=%d want %d", delivered, streams*perStream)
	}
	beforeClient, beforeServer := r227RawStreamCounts(c)
	c.closeNow()
	closedHandlers := c.waitHandlers(3 * time.Second)
	time.Sleep(50 * time.Millisecond)
	afterClient, afterServer := r227RawStreamCounts(c)
	afterQueues, afterPayloads, afterQueued, afterPayload := r227QueueSnapshot(c.handles)
	t.Logf("M05_NEXT_DRAIN_CONTROL streams=%d per_stream=%d delivered=%d before_close_raw_client=%d before_close_raw_server=%d handlers_done=%d after_close_raw_client=%d after_close_raw_server=%d queues_after_close=%v payloads_after_close=%v total_queued_after_close=%d total_payload_after_close=%d", streams, perStream, r227DeliveredTotal(c.handles), beforeClient, beforeServer, closedHandlers, afterClient, afterServer, afterQueues, afterPayloads, afterQueued, afterPayload)
	if delivered := r227DeliveredTotal(c.handles); delivered != streams*perStream {
		t.Fatalf("drain-control post-close delivered=%d want %d", delivered, streams*perStream)
	}
	if closedHandlers != streams {
		t.Fatalf("drain-control handlers done=%d want %d", closedHandlers, streams)
	}
	if afterClient != 0 || afterServer != 0 {
		t.Fatalf("drain-control raw streams retained after close: client=%d server=%d", afterClient, afterServer)
	}
	if afterQueued != 0 || afterPayload != 0 {
		t.Fatalf("drain-control queue retained after close: %d/%d", afterQueued, afterPayload)
	}
}
