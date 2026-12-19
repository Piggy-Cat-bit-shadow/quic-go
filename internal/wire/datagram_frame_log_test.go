package wire

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sagernet/quic-go/internal/utils"
)

type captureFrameLogger struct {
	lines []string
}

func (l *captureFrameLogger) SetLogLevel(utils.LogLevel)     {}
func (l *captureFrameLogger) SetLogTimeFormat(string)        {}
func (l *captureFrameLogger) WithPrefix(string) utils.Logger { return l }
func (l *captureFrameLogger) Debug() bool                    { return true }
func (l *captureFrameLogger) Errorf(string, ...any)          {}
func (l *captureFrameLogger) Infof(string, ...any)           {}
func (l *captureFrameLogger) Debugf(format string, args ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

type recyclingOwner struct {
	payload []byte
	reused  int
}

func (o *recyclingOwner) Release() {
	o.reused++
	// Simulate the owner immediately returning its array to a pool and that
	// pool reusing it for another packet before the sent packet is logged.
	for i := range o.payload {
		o.payload[i] = 0xA5
	}
}

func TestDatagramFrameDebugLogReadsOnlyTheLengthAfterRelease(t *testing.T) {
	payload := make([]byte, 96)
	for i := range payload {
		payload[i] = 0xDE
	}
	owner := &recyclingOwner{payload: payload}
	frame := &DatagramFrame{DataLenPresent: true, Data: payload}
	frame.SetOwner(owner)

	wireBytes, err := frame.Append(nil, 0)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if owner.reused != 1 {
		t.Fatalf("Append released the owner %d times, want 1", owner.reused)
	}
	// The serialized packet has its own copy; only the frame's borrowed slice
	// was returned to the simulated pool.
	serializedPayload := wireBytes[len(wireBytes)-len(payload):]
	for _, b := range serializedPayload {
		if b != 0xDE {
			t.Fatalf("serialized payload changed after Release: got %#x", b)
		}
	}

	logger := &captureFrameLogger{}
	LogFrame(logger, frame, true)
	if len(logger.lines) != 1 {
		t.Fatalf("LogFrame emitted %d lines, want 1", len(logger.lines))
	}
	line := logger.lines[0]
	if !strings.Contains(line, "DatagramFrame") || !strings.Contains(line, "Data length: 96") {
		t.Fatalf("debug log does not identify the DATAGRAM payload length: %q", line)
	}
	if strings.Contains(line, "0xa5") || strings.Contains(line, "0xde") {
		t.Fatalf("debug log read borrowed payload after Release: %q", line)
	}
}
