package http3

import (
	"context"
	"testing"
)

const (
	m05DatagramSize  = 1200
	m05BurstFrames   = 1024
	m05ActiveStreams = 16
)

func m05Payload(seed byte) []byte {
	payload := make([]byte, m05DatagramSize)
	for i := range payload {
		payload[i] = seed + byte(i)
	}
	return payload
}

func TestM05StreamDatagramBurstAndBound(t *testing.T) {
	stream := &stateTrackingStream{hasData: make(chan struct{}, 1)}
	for i := 0; i < m05BurstFrames; i++ {
		stream.enqueueDatagram(m05Payload(byte(i)))
	}
	if got := len(stream.queue); got != m05BurstFrames {
		t.Fatalf("a burst of %d datagrams retained %d (capacity %d): %d silently dropped",
			m05BurstFrames, got, streamDatagramQueueLen, m05BurstFrames-got)
	}
	extra := m05Payload(0xff)
	stream.enqueueDatagram(extra)
	if got := len(stream.queue); got != streamDatagramQueueLen {
		t.Fatalf("queue exceeded its declared bound: len=%d capacity=%d", got, streamDatagramQueueLen)
	}
	retainedPayloadBytes := 0
	for _, payload := range stream.queue {
		retainedPayloadBytes += len(payload)
	}
	if want := streamDatagramQueueLen * m05DatagramSize; retainedPayloadBytes != want {
		t.Fatalf("retained payload bytes=%d want %d", retainedPayloadBytes, want)
	}

	backing := stream.queue[:cap(stream.queue)]
	for i := 0; i < streamDatagramQueueLen; i++ {
		payload, err := stream.ReceiveDatagram(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(payload) != m05DatagramSize {
			t.Fatalf("datagram %d length=%d want %d", i, len(payload), m05DatagramSize)
		}
		if backing[i] != nil {
			t.Fatalf("delivered datagram %d remains reachable in queue backing array", i)
		}
	}
	if len(stream.queue) != 0 {
		t.Fatalf("queue not drained: len=%d", len(stream.queue))
	}
	for i := range backing {
		if backing[i] != nil {
			t.Fatalf("drained queue backing slot %d remains reachable", i)
		}
	}
	t.Logf("capacity=%d burst=%d retained_payload_bytes=%d per_stream_queue_headers_bytes=%d",
		streamDatagramQueueLen, m05BurstFrames, retainedPayloadBytes,
		streamDatagramQueueLen*24)
}

func TestM05ActiveStreamQueueBoundRetainedBytes(t *testing.T) {
	streams := make([]*stateTrackingStream, m05ActiveStreams)
	for i := range streams {
		streams[i] = &stateTrackingStream{hasData: make(chan struct{}, 1)}
		for j := 0; j < streamDatagramQueueLen; j++ {
			streams[i].enqueueDatagram(m05Payload(byte(i + j)))
		}
	}
	totalPayloadBytes := 0
	for i, stream := range streams {
		if got := len(stream.queue); got != streamDatagramQueueLen {
			t.Fatalf("stream %d retained %d want %d", i, got, streamDatagramQueueLen)
		}
		for _, payload := range stream.queue {
			totalPayloadBytes += len(payload)
		}
		// Draining one stream must not disturb any other stream's queue.
		if _, err := stream.ReceiveDatagram(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	for i, stream := range streams {
		if got := len(stream.queue); got != streamDatagramQueueLen-1 {
			t.Fatalf("stream %d len=%d after draining one want %d", i, got, streamDatagramQueueLen-1)
		}
	}
	want := m05ActiveStreams * streamDatagramQueueLen * m05DatagramSize
	if totalPayloadBytes != want {
		t.Fatalf("aggregate payload bytes=%d want %d", totalPayloadBytes, want)
	}
	t.Logf("active_streams=%d per_stream_capacity=%d payload_bytes=%d headers_bytes=%d",
		m05ActiveStreams, streamDatagramQueueLen, totalPayloadBytes,
		m05ActiveStreams*streamDatagramQueueLen*24)
}
