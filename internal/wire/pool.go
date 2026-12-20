package wire

import (
	"sync"
	"sync/atomic"

	"github.com/sagernet/quic-go/internal/protocol"
)

var pool sync.Pool
var streamFramePutBackHook atomic.Pointer[func(*StreamFrame)]

func init() {
	pool.New = func() any {
		return &StreamFrame{
			Data:     make([]byte, 0, protocol.MaxPacketBufferSize),
			fromPool: true,
		}
	}
}

func GetStreamFrame() *StreamFrame {
	f := pool.Get().(*StreamFrame)
	return f
}

func putStreamFrame(f *StreamFrame) {
	if !f.fromPool {
		return
	}
	if protocol.ByteCount(cap(f.Data)) != protocol.MaxPacketBufferSize {
		panic("wire.PutStreamFrame called with packet of wrong size!")
	}
	pool.Put(f)
	if hook := streamFramePutBackHook.Load(); hook != nil {
		(*hook)(f)
	}
}

// SetStreamFramePutBackHook installs an observer for pooled STREAM frame
// buffer returns and returns the previous observer. It exists only for
// internal ownership tests; production leaves the hook nil, so the hot path is
// a single read-mostly load and branch (no shared counter update).
func SetStreamFramePutBackHook(hook func(*StreamFrame)) func(*StreamFrame) {
	previous := streamFramePutBackHook.Swap(nil)
	if hook != nil {
		h := hook
		streamFramePutBackHook.Store(&h)
	}
	if previous == nil {
		return nil
	}
	return *previous
}
