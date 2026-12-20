package wire

import (
	"math/rand"
	"testing"

	"github.com/sagernet/quic-go/internal/protocol"
)

// TestFrameParserRandomTruncatedInputAttack feeds arbitrary short/truncated
// frames through ParseType and the corresponding frame parser. The parsers
// must return an error (or a length within the input), never panic or consume
// past the buffer. This attacks malformed varints, oversized lengths, bad ACK
// ranges, STREAM/RESET_STREAM offsets and DATAGRAM lengths at the wire layer.
func TestFrameParserRandomTruncatedInputAttack(t *testing.T) {
	rng := rand.New(rand.NewSource(20261221))
	parser := NewFrameParser(true, true, true)
	for iteration := 0; iteration < 200000; iteration++ {
		n := rng.Intn(80)
		buf := make([]byte, n)
		rng.Read(buf)
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("iteration %d: frame parser panic on %x: %v", iteration, buf, recovered)
				}
			}()
			frameType, consumed, err := parser.ParseType(buf, protocol.Encryption1RTT)
			if err != nil || consumed > len(buf) {
				return
			}
			data := buf[consumed:]
			var parsedLen int
			switch {
			case frameType.IsStreamFrameType():
				_, parsedLen, err = parser.ParseStreamFrame(frameType, data, protocol.Version1)
			case frameType.IsAckFrameType():
				_, parsedLen, err = parser.ParseAckFrame(frameType, data, protocol.Encryption1RTT, protocol.Version1)
			case frameType.IsDatagramFrameType():
				_, parsedLen, err = parser.ParseDatagramFrame(frameType, data, protocol.Version1)
			default:
				_, parsedLen, err = parser.ParseLessCommonFrame(frameType, data, protocol.Version1)
			}
			if parsedLen < 0 || parsedLen > len(data) {
				t.Fatalf("iteration %d: frame %#x consumed %d of %d bytes (err=%v) input=%x",
					iteration, frameType, parsedLen, len(data), err, buf)
			}
		}()
	}
}
