package quic

import (
	"errors"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/wire"
)

// TestDatagramBatchesAdmittedConcurrentlyThenClosedReleaseEveryOwnerOnce is a
// concurrency exclusion test for the owned batch admission path. It is the
// scenario that a mutex-only review can miss: several goroutines race to
// AddBatch while no packetizer drains the queue, the queue fills completely,
// and a close happens while the losing batches are blocked in AddBatch.
//
// The invariant checked for every batch is all-or-nothing:
//   - a batch AddBatch returned nil for was queued and is released by the
//     close drain exactly once per owner;
//   - a batch AddBatch returned an error for contributed ZERO frames and
//     released ZERO owners, leaving each caller's buffer untouched.
//
// There is deliberately no consumer: with 8 batches of 5 frames and a
// 32-frame queue, exactly 6 batches can fit (30 frames). The other two must
// remain blocked until the close, which is what lets this test observe that a
// woken caller may not claim the space freed by the drain after the queue was
// marked closed.
func TestDatagramBatchesAdmittedConcurrentlyThenClosedReleaseEveryOwnerOnce(t *testing.T) {
	const (
		batchLen   = 5
		batchCount = 8
		iterations = 20
	)
	for iteration := range iterations {
		queue := newDatagramQueue(func() {}, nil, nil)
		type batchResult struct {
			owners []*countingOwner
			done   <-chan error
		}
		batches := make([]batchResult, batchCount)
		start := make(chan struct{})
		for b := range batchCount {
			owners := make([]*countingOwner, batchLen)
			frames := make([]*wire.DatagramFrame, batchLen)
			for i := range batchLen {
				owners[i] = &countingOwner{payload: []byte{byte(b), byte(i)}}
				frames[i] = &wire.DatagramFrame{DataLenPresent: true, Data: owners[i].payload}
				frames[i].SetOwner(owners[i])
			}
			done := make(chan error, 1)
			batches[b] = batchResult{owners: owners, done: done}
			go func() {
				<-start
				done <- queue.AddBatch(frames)
			}()
		}
		close(start)

		// Wait until the queue is full enough that exactly one more batch
		// cannot fit. Since there is no consumer, reaching 30 queued frames
		// proves six batches were admitted and the other two are blocked.
		wantQueued := maxDatagramSendQueueLen - 2
		deadline := time.Now().Add(5 * time.Second)
		for {
			queue.sendMx.Lock()
			queued := queue.sendQueue.Len()
			queue.sendMx.Unlock()
			if queued == wantQueued {
				break
			}
			if queued > wantQueued {
				t.Fatalf("iteration %d: queue has %d frames, want %d", iteration, queued, wantQueued)
			}
			if time.Now().After(deadline) {
				queue.CloseWithError(errors.New("test setup timed out"))
				t.Fatalf("iteration %d: only %d of %d frames were admitted before the deadline", iteration, queued, wantQueued)
			}
			time.Sleep(100 * time.Microsecond)
		}

		queue.CloseWithError(errors.New("closed while batches were waiting"))

		accepted, rejected := 0, 0
		for b := range batchCount {
			select {
			case err := <-batches[b].done:
				if err == nil {
					accepted++
					for i, owner := range batches[b].owners {
						if got := owner.releaseCount(); got != 1 {
							t.Fatalf("iteration %d batch %d owner %d: accepted owner released %d times, want 1", iteration, b, i, got)
						}
					}
				} else {
					rejected++
					for i, owner := range batches[b].owners {
						if got := owner.releaseCount(); got != 0 {
							t.Fatalf("iteration %d batch %d owner %d: rejected owner released %d times, want 0", iteration, b, i, got)
						}
					}
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("iteration %d batch %d: AddBatch did not return after close", iteration, b)
			}
		}
		if accepted != 6 || rejected != 2 {
			t.Fatalf("iteration %d: accepted=%d rejected=%d batches, want 6 and 2", iteration, accepted, rejected)
		}
		if got := queue.sendQueue.Len(); got != 0 {
			t.Fatalf("iteration %d: queue holds %d frames after the close drain", iteration, got)
		}
	}
}
