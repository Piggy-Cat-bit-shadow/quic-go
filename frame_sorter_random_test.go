package quic

import (
	"math/rand"
	"testing"

	"github.com/sagernet/quic-go/internal/protocol"
)

// TestFrameSorterRandomOverlapAttack drives the fork's two-level gap tree and
// map-based reassembly with arbitrary overlapping, duplicate, and reordered
// STREAM frames. The expected stream is a pure function of the offset, so
// overlapping frames are always consistent. After every push, anything the
// sorter pops from ReadPos must equal the reference byte-for-byte and must
// cover exactly the contiguous received prefix.
func TestFrameSorterRandomOverlapAttack(t *testing.T) {
	for seed := int64(0); seed < 80; seed++ {
		rng := rand.New(rand.NewSource(seed))
		const streamLen = 4096
		want := make([]byte, streamLen)
		for i := range want {
			want[i] = byte((i*37 + int(seed)*11 + 3) % 251)
		}
		filled := make([]bool, streamLen)
		contiguous := 0
		sorter := newFrameSorter()
		got := make([]byte, 0, streamLen)

		for step := 0; step < 300; step++ {
			offset := rng.Intn(streamLen)
			length := 1 + rng.Intn(min(300, streamLen-offset))
			// Duplicate/re-overlap the same frame often, and occasionally
			// send a frame that starts inside an already queued range.
			data := append([]byte(nil), want[offset:offset+length]...)
			if err := sorter.Push(data, protocol.ByteCount(offset), nil); err != nil {
				t.Fatalf("seed %d step %d offset %d len %d: Push: %v", seed, step, offset, length, err)
			}
			for i := offset; i < offset+length; i++ {
				filled[i] = true
			}
			for contiguous < streamLen && filled[contiguous] {
				contiguous++
			}
			for {
				oldLen := len(got)
				off, payload, done := sorter.Pop()
				if payload == nil {
					break
				}
				if off != protocol.ByteCount(oldLen) {
					t.Fatalf("seed %d step %d: Pop offset=%d, want %d", seed, step, off, oldLen)
				}
				got = append(got, payload...)
				if done != nil {
					done()
				}
			}
			if len(got) != contiguous {
				t.Fatalf("seed %d step %d: popped %d bytes, reference contiguous prefix=%d", seed, step, len(got), contiguous)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("seed %d step %d: byte %d = %d, want %d", seed, step, i, got[i], want[i])
				}
			}
		}
	}
}
