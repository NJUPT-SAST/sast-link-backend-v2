// Package notifyqueue is the bounded in-memory queue behind the notification
// workers: a non-blocking enqueue, one consumer, a startup reconcile with
// retry, and a bounded drain on shutdown. It knows nothing about mail; the
// owner supplies the per-job processing and, when a restart can lose queued
// work, the backlog read that re-queues it.
package notifyqueue

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// defaultSize bounds the pending jobs; a bounded queue is what makes Enqueue
// non-blocking.
const defaultSize = 64

// reconcileBatch is how many backlog rows one walk step lists.
const reconcileBatch = 32

// enqueuePoll is the interval the startup reconcile waits for a slot when the
// queue is full: a poll, not a signal, so the queue stays single-channel.
const enqueuePoll = 100 * time.Millisecond

// drainTimeout bounds how long shutdown waits for an in-flight job: work
// already talking to an external system is best allowed to land, while an
// indefinite wait would trade the process's shutdown budget for one job.
const drainTimeout = 5 * time.Second

// Entry is one backlog job with the identity the exclusion list is keyed on.
type Entry[J any] struct {
	ID  int64
	Job J
}

// Options configures a queue.
type Options[J any] struct {
	// Name labels the worker in logs.
	Name string
	// Size bounds the queue; zero means the default.
	Size int
	// Process handles one job. Required.
	Process func(ctx context.Context, job J)
	// Backlog lists the jobs a restart lost, oldest first, capped at limit and
	// skipping excludeIDs. Nil disables the startup reconcile, which is right for
	// notices whose loss costs nothing a later read will not show.
	Backlog func(ctx context.Context, limit int, excludeIDs []int64) ([]Entry[J], error)
}

// Queue is a bounded single-consumer job queue.
type Queue[J any] struct {
	jobs chan J
	opts Options[J]
}

// New builds a queue, refusing the one configuration that cannot run.
func New[J any](opts Options[J]) (*Queue[J], error) {
	if opts.Process == nil {
		return nil, fmt.Errorf("notifyqueue %q: process is required", opts.Name)
	}
	size := opts.Size
	if size <= 0 {
		size = defaultSize
	}
	return &Queue[J]{jobs: make(chan J, size), opts: opts}, nil
}

// Enqueue offers one job, reporting whether it fit. Non-blocking by design: a
// caller has usually already committed the change the job describes, and the
// response must neither wait on the job nor fail because the queue is full.
func (q *Queue[J]) Enqueue(job J) bool {
	if q == nil || q.jobs == nil {
		return false
	}
	select {
	case q.jobs <- job:
		return true
	default:
		return false
	}
}

// Run consumes the queue until ctx is cancelled.
//
// The consumer starts before the startup reconcile so a backlog larger than the
// queue can drain while it is being re-queued; a full queue then parks the
// reconcile, never the processing. The reconcile retries with backoff rather
// than giving up on its first error — without the retry, one transient
// database error at boot left every lost job unqueued for the process's whole
// lifetime — and shutdown waits (bounded) for the in-flight job to complete.
func (q *Queue[J]) Run(ctx context.Context) error {
	if q == nil || q.jobs == nil || q.opts.Process == nil {
		return fmt.Errorf("notifyqueue %q: queue and process are required", q.opts.Name)
	}
	workCtx, cancelWork := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelWork()
	consumed := make(chan struct{})
	go func() {
		defer close(consumed)
		q.consume(ctx, workCtx)
	}()
	q.reconcileWithRetry(ctx)
	<-ctx.Done()
	select {
	case <-consumed:
	case <-time.After(drainTimeout):
		slog.WarnContext(ctx, "notification drain timed out; in-flight job interrupted",
			"operation", q.opts.Name, "stage", "drain")
	}
	return nil
}

// reconcileWithRetry runs the backlog walk and, when it fails, retries with a
// capped backoff until it succeeds or the queue stops. Success ends the loop:
// the walk stays a startup concern, not a periodic re-walk, because re-walking
// while the queue still holds un-started jobs would duplicate them for no new
// information.
func (q *Queue[J]) reconcileWithRetry(ctx context.Context) {
	if q.opts.Backlog == nil {
		return
	}
	delay := time.Minute
	for {
		if ctx.Err() != nil {
			return
		}
		err := q.reconcileBacklog(ctx)
		if err == nil {
			return
		}
		if ctx.Err() == nil {
			slog.WarnContext(ctx, "notification reconcile failed, retrying",
				"operation", q.opts.Name, "stage", "reconcile_retry",
				"retry_in", delay.String(), "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*5, 30*time.Minute)
	}
}

// consume stops accepting work on ctx cancellation; the in-flight job keeps
// workCtx until it completes or the shutdown grace expires.
func (q *Queue[J]) consume(ctx, workCtx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-q.jobs:
			if ctx.Err() != nil {
				return
			}
			q.opts.Process(workCtx, job)
		}
	}
}

// enqueueWaiting offers a job, waiting for space when the queue is full. Only
// the startup reconcile uses it, and the consumer is already running, so a
// drained queue unblocks the wait.
func (q *Queue[J]) enqueueWaiting(ctx context.Context, job J) bool {
	for {
		if q.Enqueue(job) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(enqueuePoll):
		}
	}
}

// reconcileBacklog re-queues what a restart lost.
//
// Seen ids are excluded from later batches, because the queue consumes
// asynchronously and a row is only "claimed" once its processing starts, so a
// plain cursor would re-list the oldest batch until the consumer caught up. A
// full queue parks the walk until the consumer frees a slot, so a backlog of
// any size drains in this process rather than at the next restart. Two
// instances reconciling the same rows in the same instant can both enqueue;
// the window is a cold-start millisecond with an un-consumed job in one queue,
// and a duplicate beats a job lost for good.
func (q *Queue[J]) reconcileBacklog(ctx context.Context) error {
	seen := make(map[int64]struct{})
	for {
		exclude := make([]int64, 0, len(seen))
		for id := range seen {
			exclude = append(exclude, id)
		}
		entries, err := q.opts.Backlog(ctx, reconcileBatch, exclude)
		if err != nil {
			return fmt.Errorf("list backlog: %w", err)
		}
		if len(entries) == 0 {
			return nil
		}
		for _, entry := range entries {
			seen[entry.ID] = struct{}{}
			// The seen set feeds the exclusion list one parameter per row; past
			// this bound it resets rather than growing toward PostgreSQL's
			// parameter ceiling. A reset may re-list rows still queued but
			// un-started — the same duplicate tradeoff the restart race already
			// accepts, and only reachable with a backlog of thousands.
			if len(seen) > 10_000 {
				seen = map[int64]struct{}{entry.ID: {}}
			}
			if !q.enqueueWaiting(ctx, entry.Job) {
				return ctx.Err()
			}
		}
	}
}
