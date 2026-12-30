package http3

import (
	"testing"
	"time"
	"unsafe"
)

// r227RawServerConn recovers the receiver captured by the method-value
// onStreamsEmpty stored in rawConn. The closure is {code pointer, receiver}.
func r227RawServerConn(c *msClient) *RawServerConn {
	fn := c.handles[0].stream.conn.onStreamsEmpty
	funcValue := *(*unsafe.Pointer)(unsafe.Pointer(&fn))
	return *(**RawServerConn)(unsafe.Add(funcValue, unsafe.Sizeof(uintptr(0))))
}

func r227IdleClosed(server *RawServerConn) bool {
	server.idleTimerMx.Lock()
	defer server.idleTimerMx.Unlock()
	return server.idleTimerClosed
}

func TestR227M05IdleTimerTerminalCloseNeverRearms(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		close func(*msClient, *RawServerConn) error
	}{
		{
			name: "RawServerConn.CloseWithError",
			close: func(_ *msClient, server *RawServerConn) error {
				return server.CloseWithError(0, "r227 explicit terminal close")
			},
		},
		{
			name: "underlying QUIC connection CloseWithError",
			close: func(_ *msClient, server *RawServerConn) error {
				return server.rawConn.conn.CloseWithError(0, "r227 underlying terminal close")
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			for iteration := 0; iteration < 4; iteration++ {
				c := msSetupWithIdleTimeout(t, 1, time.Hour)
				server := r227RawServerConn(c)
				if server.idleTimer == nil || server.idleTimeout != time.Hour {
					t.Fatalf("iteration %d idle timer not configured: %+v", iteration, server.idleTimeout)
				}
				if server.idleTimer.Stop() {
					t.Fatalf("iteration %d timer was running with an active request stream", iteration)
				}
				if err := testCase.close(c, server); err != nil {
					t.Fatalf("iteration %d close: %v", iteration, err)
				}
				if done := c.waitHandlers(3 * time.Second); done != 1 {
					t.Fatalf("iteration %d handler not done: %d", iteration, done)
				}
				deadline := time.Now().Add(3 * time.Second)
				for {
					clientOwned, serverOwned := r227RawStreamCounts(c)
					if clientOwned == 0 && serverOwned == 0 && r227IdleClosed(server) {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("iteration %d terminal cleanup incomplete: client=%d server=%d idleClosed=%v", iteration, clientOwned, serverOwned, r227IdleClosed(server))
					}
					time.Sleep(time.Millisecond)
				}
				// Late stream cleanup after terminal closure must also be inert.
				server.onStreamsEmpty()
				if server.idleTimer.Stop() {
					t.Fatalf("iteration %d terminal close left idle timer running/rearmed", iteration)
				}
				t.Logf("R227_IDLE_TERMINAL case=%s iteration=%d idle_closed=%v idle_timeout=%s stream_map_empty=true timer_stopped=true", testCase.name, iteration, r227IdleClosed(server), server.idleTimeout)
			}
		})
	}
}

func TestR227M05IdleTimerNormalLiveLastStreamStillRearms(t *testing.T) {
	c := msSetupWithIdleTimeout(t, 1, time.Hour)
	server := r227RawServerConn(c)
	if server.idleTimer.Stop() {
		t.Fatal("idle timer unexpectedly running while the request stream is active")
	}
	server.onStreamsEmpty()
	if !server.idleTimer.Stop() {
		t.Fatal("normal onStreamsEmpty on live connection did not arm idle timer")
	}
	t.Logf("R227_IDLE_NORMAL live_connection_last_stream_reset_armed=true idle_closed=%v idle_timeout=%s", r227IdleClosed(server), server.idleTimeout)
}
