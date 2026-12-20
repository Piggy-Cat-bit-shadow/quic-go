package wire

import (
	"testing"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/quicvarint"
)

// TestParseStreamFrameReturnsPooledBufferOnMalformedFrame covers the two
// post-allocation error exits of ParseStreamFrame: a length that exceeds the
// pooled chunk even though the packet contains that many bytes, and an offset
// that overflows the protocol's maximum stream offset.
func TestParseStreamFrameReturnsPooledBufferOnMalformedFrame(t *testing.T) {
	const (
		frameTypeStreamWithLength       = FrameType(0x8 | 0x2)
		frameTypeStreamWithOffsetAndLen = FrameType(0x8 | 0x4 | 0x2)
	)
	t.Run("oversized length", func(t *testing.T) {
		var b []byte
		b = quicvarint.Append(b, 1)
		b = quicvarint.Append(b, uint64(protocol.MaxPacketBufferSize+1))
		b = append(b, make([]byte, protocol.MaxPacketBufferSize+1)...)
		var returned []*StreamFrame
		previous := SetStreamFramePutBackHook(func(f *StreamFrame) { returned = append(returned, f) })
		defer SetStreamFramePutBackHook(previous)
		if frame, _, err := ParseStreamFrame(b, frameTypeStreamWithLength, protocol.Version1); err == nil || frame != nil {
			t.Fatalf("oversized STREAM frame parsed: frame=%v err=%v", frame, err)
		}
		if len(returned) != 1 {
			t.Fatalf("malformed oversized STREAM frame returned %d buffers, want 1", len(returned))
		}
	})
	t.Run("offset overflow", func(t *testing.T) {
		typ := frameTypeStreamWithOffsetAndLen
		var b []byte
		b = quicvarint.Append(b, 1)
		b = quicvarint.Append(b, uint64(protocol.MaxByteCount))
		b = quicvarint.Append(b, protocol.MinStreamFrameBufferSize)
		b = append(b, make([]byte, protocol.MinStreamFrameBufferSize)...)
		var returned []*StreamFrame
		previous := SetStreamFramePutBackHook(func(f *StreamFrame) { returned = append(returned, f) })
		defer SetStreamFramePutBackHook(previous)
		if frame, _, err := ParseStreamFrame(b, typ, protocol.Version1); err == nil || frame != nil {
			t.Fatalf("overflowing STREAM frame parsed: frame=%v err=%v", frame, err)
		}
		if len(returned) != 1 {
			t.Fatalf("overflowing STREAM frame returned %d buffers, want 1", len(returned))
		}
	})
}
