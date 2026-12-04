// Package alumnirequestworker delivers account-request result emails outside the
// review request path.
package alumnirequestworker

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/mailer"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/alumnirequest"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/notifyqueue"
)

// writeTimeout bounds delivery-state writes. The delivery context survives
// the shutdown signal, but is canceled with the shared drain budget.
const writeTimeout = 5 * time.Second

// operationName labels this worker's queue in logs and metrics.
const operationName = "alumni_request_notify"

// Requests records delivery state.
type Requests interface {
	// MarkNotifyAttempt increments the counter before a send is attempted.
	MarkNotifyAttempt(ctx context.Context, requestID int64) error
	// MarkNotified records a confirmed delivery.
	MarkNotified(ctx context.Context, requestID int64, now time.Time) error
	// ListUnnotifiedReviewed returns reviewed tickets whose result email was
	// never attempted (notify_attempts = 0), so a restarted process can re-queue
	// what its in-memory queue lost. excludeIDs are tickets already re-queued by
	// this process: the queue consumes asynchronously and the attempt is only
	// counted at send time, so without the exclusion a backlog bigger than one
	// batch would re-queue its oldest rows forever.
	ListUnnotifiedReviewed(ctx context.Context, limit int, excludeIDs []int64) ([]model.AlumniRequest, error)
}

// Mailer delivers the result email.
type Mailer interface {
	SendAlumniRequestResult(ctx context.Context, to string, result mailer.AlumniResult) error
}

// Notifier consumes queued account-request notifications.
type Notifier struct {
	queue *notifyqueue.Queue[alumnirequest.NotificationJob]
	// Requests and Mailer are the dependencies; Run refuses to start without them.
	Requests Requests
	Mailer   Mailer
	// ResetURL is the password-reset page an approved applicant is sent to.
	ResetURL string
	// SupportEmail is the appeal channel quoted in a rejection.
	SupportEmail string
	Clock        func() time.Time
}

// New builds a notifier with a bounded queue. Its startup reconcile re-queues
// only untouched jobs (notify_attempts = 0): a job that was attempted but
// unconfirmed sits in the console backlog for the resend endpoint, since
// process death after a send must not become a duplicate email. The attempt is
// counted by process, never by the reconcile, so notify_attempts stays "sends
// attempted".
func New(requests Requests, emailer Mailer, resetURL, supportEmail string) *Notifier {
	w := &Notifier{
		Requests:     requests,
		Mailer:       emailer,
		ResetURL:     resetURL,
		SupportEmail: supportEmail,
	}
	queue, err := notifyqueue.New(notifyqueue.Options[alumnirequest.NotificationJob]{
		Name:    operationName,
		Process: w.process,
		Backlog: w.listBacklog,
	})
	if err != nil {
		// Process is set above, so this is a construction mistake, not an
		// environment condition: fail at boot rather than run a dead worker.
		panic(err)
	}
	w.queue = queue
	return w
}

// EnqueueAlumniNotification queues one notification, reporting whether it fit.
//
// Non-blocking: the review has already committed, so the response must not wait
// on an email, and a full queue must not turn a successful approval into a failed
// request. A false answer is surfaced to the reviewer as notify_enqueued.
func (w *Notifier) EnqueueAlumniNotification(job alumnirequest.NotificationJob) bool {
	if w == nil || w.queue == nil {
		return false
	}
	return w.queue.Enqueue(job)
}

// Run consumes the queue until ctx is cancelled, reconciling the backlog first.
func (w *Notifier) Run(ctx context.Context) error {
	if w == nil || w.queue == nil || w.Requests == nil || w.Mailer == nil {
		return fmt.Errorf("alumni notification worker requires queue, requests and mailer")
	}
	return w.queue.Run(ctx)
}

// listBacklog maps the repository's unnotified rows onto queued jobs. The
// recipient is the personal email, never the login email: the login address is
// the deactivated school mailbox that made the applicant apply.
func (w *Notifier) listBacklog(ctx context.Context, limit int, excludeIDs []int64) ([]notifyqueue.Entry[alumnirequest.NotificationJob], error) {
	rows, err := w.Requests.ListUnnotifiedReviewed(ctx, limit, excludeIDs)
	if err != nil {
		return nil, fmt.Errorf("list unnotified reviewed: %w", err)
	}
	entries := make([]notifyqueue.Entry[alumnirequest.NotificationJob], 0, len(rows))
	for _, row := range rows {
		entries = append(entries, notifyqueue.Entry[alumnirequest.NotificationJob]{
			ID: row.ID,
			Job: alumnirequest.NotificationJob{
				RequestID:    row.ID,
				Recipient:    row.PersonalEmail,
				Name:         row.Name,
				Approved:     row.Status == model.AlumniRequestStatusApproved,
				Recovered:    row.Intent == model.AlumniRequestIntentRecover,
				RejectReason: row.RejectReason,
			},
		})
	}
	return entries, nil
}

func (w *Notifier) now() time.Time {
	if w.Clock != nil {
		return w.Clock().UTC()
	}
	return time.Now().UTC()
}

// process delivers one notification and records the outcome. The attempt is
// counted before the send, so a process killed mid-send leaves "tried, not
// confirmed delivered" — the truth — instead of an untouched ticket.
func (w *Notifier) process(ctx context.Context, job alumnirequest.NotificationJob) {
	if err := w.markAttempt(ctx, job.RequestID); err != nil {
		// Logged, not fatal: failing to count the attempt must not stop the email the
		// applicant is waiting for.
		logFailure(ctx, job, "mark_attempt", err)
	}

	err := w.Mailer.SendAlumniRequestResult(ctx, job.Recipient, mailer.AlumniResult{
		Name:         job.Name,
		Approved:     job.Approved,
		Recovered:    job.Recovered,
		RejectReason: job.RejectReason,
		ResetURL:     w.ResetURL,
		SupportEmail: w.SupportEmail,
	})
	if err != nil {
		// On an approval a lost email means the applicant does not know their account
		// exists, so the log names the ticket for a manual resend.
		logFailure(ctx, job, "smtp", err)
		return
	}

	if err := w.markNotified(ctx, job.RequestID); err != nil {
		// The email did go out. A failed write here only means the console will show
		// the ticket as un-notified, which is a resend the applicant can absorb -
		// unlike a missing email.
		logFailure(ctx, job, "mark_notified", err)
	}
}

func (w *Notifier) markAttempt(ctx context.Context, requestID int64) error {
	writeCtx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return w.Requests.MarkNotifyAttempt(writeCtx, requestID)
}

func (w *Notifier) markNotified(ctx context.Context, requestID int64) error {
	writeCtx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return w.Requests.MarkNotified(writeCtx, requestID, w.now())
}

// logFailure records a delivery problem with the ticket id, which is what an
// administrator needs to drive the resend endpoint.
func logFailure(ctx context.Context, job alumnirequest.NotificationJob, stage string, err error) {
	if ctx.Err() != nil {
		return
	}
	slog.ErrorContext(ctx, "alumni request notification failed",
		"operation", operationName,
		"stage", stage,
		"request_id", job.RequestID,
		"approved", job.Approved,
		"error", err)
}
