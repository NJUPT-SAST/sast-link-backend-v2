package notifyqueue

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type recording struct {
	mu      sync.Mutex
	seen    []int64
	lists   int
	listErr error
	// onProcess lets a test observe processing as it happens.
	onProcess func(id int64)
}

func (r *recording) process(_ context.Context, job int64) {
	r.mu.Lock()
	r.seen = append(r.seen, job)
	r.mu.Unlock()
	if r.onProcess != nil {
		r.onProcess(job)
	}
}

func (r *recording) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.seen)
}

func (r *recording) list(rows ...Entry[int64]) func(context.Context, int, []int64) ([]Entry[int64], error) {
	return func(_ context.Context, limit int, excludeIDs []int64) ([]Entry[int64], error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.lists++
		if r.listErr != nil && r.lists == 1 {
			return nil, r.listErr
		}
		excluded := make(map[int64]struct{}, len(excludeIDs))
		for _, id := range excludeIDs {
			excluded[id] = struct{}{}
		}
		out := make([]Entry[int64], 0, limit)
		for _, row := range rows {
			if _, skip := excluded[row.ID]; skip {
				continue
			}
			out = append(out, row)
			if len(out) == limit {
				break
			}
		}
		return out, nil
	}
}

func run(t *testing.T, q *Queue[int64]) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := q.Run(ctx); err != nil {
			t.Errorf("Run() error = %v", err)
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func TestNewRequiresProcess(t *testing.T) {
	if _, err := New[int64](Options[int64]{Name: "t"}); err == nil {
		t.Fatal("New without Process succeeded, want an error")
	}
	q, err := New[int64](Options[int64]{Name: "t", Process: func(context.Context, int64) {}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if cap(q.jobs) != defaultSize {
		t.Fatalf("default capacity %d, want %d", cap(q.jobs), defaultSize)
	}
}

func TestEnqueueIsNonBlockingAndBounded(t *testing.T) {
	rec := &recording{}
	q, _ := New[int64](Options[int64]{Name: "t", Size: 2, Process: rec.process})
	if !q.Enqueue(1) || !q.Enqueue(2) || q.Enqueue(3) {
		t.Fatal("a size-2 queue did not accept exactly two jobs")
	}
	var nilQueue *Queue[int64]
	if nilQueue.Enqueue(1) {
		t.Fatal("a nil queue accepted a job")
	}
	stop := run(t, q)
	deadline := time.After(3 * time.Second)
	for rec.count() < 2 {
		select {
		case <-deadline:
			t.Fatalf("processed %d, want 2", rec.count())
		case <-time.After(10 * time.Millisecond):
		}
	}
	stop()
}

func TestRunWithoutBacklogSkipsTheReconcile(t *testing.T) {
	rec := &recording{}
	q, _ := New[int64](Options[int64]{Name: "t", Size: 4, Process: rec.process})
	q.Enqueue(7)
	stop := run(t, q)
	deadline := time.After(3 * time.Second)
	for rec.count() < 1 {
		select {
		case <-deadline:
			t.Fatalf("processed %d, want 1", rec.count())
		case <-time.After(10 * time.Millisecond):
		}
	}
	stop()
}

// A backlog longer than one batch is fully re-queued: the walk excludes
// already-queued ids, so the oldest batch cannot shadow the rest.
func TestReconcileSpansBatchesAndExcludesQueuedIDs(t *testing.T) {
	rec := &recording{}
	rows := make([]Entry[int64], 0, 2*reconcileBatch+5)
	for i := range 2*reconcileBatch + 5 {
		rows = append(rows, Entry[int64]{ID: int64(100 + i), Job: int64(100 + i)})
	}
	q, _ := New[int64](Options[int64]{Name: "t", Size: 4, Process: rec.process, Backlog: rec.list(rows...)})
	stop := run(t, q)
	deadline := time.After(5 * time.Second)
	for rec.count() < len(rows) {
		select {
		case <-deadline:
			stop()
			t.Fatalf("processed %d, want all %d", rec.count(), len(rows))
		case <-time.After(10 * time.Millisecond):
		}
	}
	stop()
	if rec.lists < 2 {
		t.Fatalf("listed %d batches, want the walk to span batches", rec.lists)
	}
}

// A failed first read is retried with backoff rather than ending the walk; the
// queue keeps consuming in the meantime. The retry delay is a minute, so the
// test only pins that the failure is neither fatal nor final: the consumer
// still delivers, and the second list (if it came) would be used.
func TestReconcileFailureIsLoggedNotFatal(t *testing.T) {
	rec := &recording{listErr: errors.New("boom")}
	q, _ := New[int64](Options[int64]{Name: "t", Size: 4, Process: rec.process, Backlog: rec.list(Entry[int64]{ID: 1, Job: 1})})
	q.Enqueue(9)
	stop := run(t, q)
	deadline := time.After(3 * time.Second)
	for rec.count() < 1 {
		select {
		case <-deadline:
			t.Fatalf("the enqueued job was not delivered after a failed reconcile")
		case <-time.After(10 * time.Millisecond):
		}
	}
	stop()
	if rec.lists != 1 {
		t.Fatalf("listed %d times, want the first failure to park the retry loop", rec.lists)
	}
}

// Shutdown waits for an in-flight job up to the drain budget and does not take
// the next one.
func TestDrainFinishesInflightAndTakesNoMore(t *testing.T) {
	rec := &recording{}
	q, _ := New[int64](Options[int64]{Name: "t", Size: 4, Process: rec.process})
	started := make(chan struct{})
	release := make(chan struct{})
	rec.onProcess = func(int64) { close(started); <-release }
	q.Enqueue(1)
	q.Enqueue(2)
	stop := run(t, q)
	<-started
	// Stop in a goroutine: Run returns only once the in-flight job finishes.
	stopped := make(chan struct{})
	go func() {
		stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Run returned while a job was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after the in-flight job finished")
	}
	if rec.count() != 1 {
		t.Fatalf("processed %d jobs after stop, want only the in-flight one", rec.count())
	}
}
