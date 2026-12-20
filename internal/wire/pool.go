package wire

import (
	"sync"
	"sync/atomic"

	"github.com/sagernet/quic-go/internal/protocol"
)

var pool sync.Pool
var streamFramePutBacks atomic.Uint64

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
	streamFramePutBacks.Add(1)
}

// StreamFramePutBackCount reports how many pooled STREAM frame buffers have
// been returned. It exists for internal ownership tests that need a
// deterministic observation of the release point.
func StreamFramePutBackCount() uint64 {
	return streamFramePutBacks.Load()
}
