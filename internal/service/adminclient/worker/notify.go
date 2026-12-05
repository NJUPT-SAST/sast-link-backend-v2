// Package adminclientworker delivers registration-request verdict emails
// outside the review request path, with the same delivery contract as the
// alumni result email: the attempt is counted before the send, the timestamp
// written only after the SMTP server accepts, and a restart re-queues what the
// in-memory queue lost.
package adminclientworker

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/mailer"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/adminclient"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/notifyqueue"
)

// writeTimeout bounds delivery-state writes. The delivery context survives
// the shutdown signal, but is canceled with the shared drain budget.
const writeTimeout = 5 * time.Second

// operationName labels this worker's queue in logs.
const operationName = "oauth_client_request_notify"

// Requests records delivery state and lists the restart backlog.
type Requests interface {
	// MarkNotifyAttempt increments the counter before a send is attempted.
	MarkNotifyAttempt(ctx context.Context, requestID int64) error
	// MarkNotified records a confirmed delivery.
	MarkNotified(ctx context.Context, requestID int64, now time.Time) error
	// ListUnnotifiedReviewed returns reviewed requests whose verdict email was
	// never attempted (notify_attempts = 0), with the applicant's contact and the
	// client's public identifier, skipping excludeIDs already re-queued by this
	// process.
	ListUnnotifiedReviewed(ctx context.Context, limit int, excludeIDs []int64) ([]repository.UnnotifiedRequest, error)
}

// Mailer delivers the verdict email.
type Mailer interface {
	SendOAuthClientRequestResult(ctx context.Context, to string, result mailer.OAuthClientRequestResult) error
}

// Notifier consumes queued registration-request verdict emails.
type Notifier struct {
	queue *notifyqueue.Queue[adminclient.RequestNotificationJob]
	// Requests and Mailer are the dependencies; Run refuses to start without them.
	Requests Requests
	Mailer   Mailer
	// PanelURL is the owner panel an approval sends the applicant to.
	PanelURL string
	// SupportEmail is the appeal channel quoted in a rejection.
	SupportEmail string
	Clock        func() time.Time
}

// New builds a notifier with a bounded queue. Its startup reconcile re-queues
// only untouched jobs (notify_attempts = 0): a job that was attempted but
// unconfirmed sits in the console backlog for the resend endpoint, since
// process death after a send must not become a duplicate email.
func New(requests Requests, emailer Mailer, panelURL, supportEmail string) *Notifier {
	w := &Notifier{
		Requests:     requests,
		Mailer:       emailer,
		PanelURL:     panelURL,
		SupportEmail: supportEmail,
	}
	queue, err := notifyqueue.New(notifyqueue.Options[adminclient.RequestNotificationJob]{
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

// EnqueueRequestResult queues one verdict email, reporting whether it fit.
//
// Non-blocking: the verdict has already committed, so the response must not
// wait on an email, and a full queue must not turn a successful review into a
// failed request. A false answer is surfaced to the reviewer as notify_enqueued.
func (w *Notifier) EnqueueRequestResult(job adminclient.RequestNotificationJob) bool {
	if w == nil || w.queue == nil {
		return false
	}
	return w.queue.Enqueue(job)
}

// Run consumes the queue until ctx is cancelled, reconciling the backlog first.
func (w *Notifier) Run(ctx context.Context) error {
	if w == nil || w.queue == nil || w.Requests == nil || w.Mailer == nil {
		return fmt.Errorf("registration request notification worker requires queue, requests and mailer")
	}
	return w.queue.Run(ctx)
}

// listBacklog maps the repository's unnotified rows onto queued jobs. The
// recipient is the applicant's login email: an in-app applicant is a live
// member, so the login address is the one that works.
func (w *Notifier) listBacklog(ctx context.Context, limit int, excludeIDs []int64) ([]notifyqueue.Entry[adminclient.RequestNotificationJob], error) {
	rows, err := w.Requests.ListUnnotifiedReviewed(ctx, limit, excludeIDs)
	if err != nil {
		return nil, fmt.Errorf("list unnotified reviewed: %w", err)
	}
	entries := make([]notifyqueue.Entry[adminclient.RequestNotificationJob], 0, len(rows))
	for _, row := range rows {
		approved := row.Status == model.OAuthClientRequestStatusApproved
		var clientID string
		if approved && row.ClientID != nil {
			clientID = *row.ClientID
		}
		entries = append(entries, notifyqueue.Entry[adminclient.RequestNotificationJob]{
			ID: row.ID,
			Job: adminclient.RequestNotificationJob{
				RequestID:     row.ID,
				Recipient:     row.LoginEmail,
				Name:          row.Name,
				ClientName:    row.ClientName,
				Confidential:  row.ClientType == model.ClientTypeThirdParty,
				Approved:      approved,
				ClientID:      clientID,
				SecretPending: approved && row.ClaimedAt == nil && row.CreatedClientPK != nil && row.ClientType == model.ClientTypeThirdParty,
				RejectReason:  row.RejectReason,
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

// process delivers one verdict email and records the outcome. The attempt is
// counted before the send, so a process killed mid-send leaves "tried, not
// confirmed delivered" — the truth — instead of an untouched ticket.
func (w *Notifier) process(ctx context.Context, job adminclient.RequestNotificationJob) {
	if job.Approved && job.ClientID == "" {
		// Counted, so the startup sweep stops listing a row that can never be
		// sent: the approved client was deleted, and an approval with no client
		// to name is nothing the applicant can act on. The console shows the
		// attempt and the reviewer decides.
		if err := w.markAttempt(ctx, job.RequestID); err != nil {
			logFailure(ctx, job, "mark_attempt", err)
		}
		slog.ErrorContext(ctx, "registration request notification skipped: approved client deleted",
			"operation", operationName, "stage", "client_deleted", "request_id", job.RequestID)
		return
	}
	if err := w.markAttempt(ctx, job.RequestID); err != nil {
		// Logged, not fatal: failing to count the attempt must not stop the email the
		// applicant is waiting for.
		logFailure(ctx, job, "mark_attempt", err)
	}

	err := w.Mailer.SendOAuthClientRequestResult(ctx, job.Recipient, mailer.OAuthClientRequestResult{
		Name:          job.Name,
		ClientName:    job.ClientName,
		Confidential:  job.Confidential,
		Approved:      job.Approved,
		ClientID:      job.ClientID,
		SecretPending: job.SecretPending,
		RejectReason:  job.RejectReason,
		PanelURL:      w.PanelURL,
		SupportEmail:  w.SupportEmail,
	})
	if err != nil {
		// On an approval a lost email means the applicant does not know their client
		// exists, so the log names the request for a manual resend.
		logFailure(ctx, job, "smtp", err)
		return
	}

	if err := w.markNotified(ctx, job.RequestID); err != nil {
		// The email did go out. A failed write here only means the console will show
		// the request as un-notified, which is a resend the applicant can absorb.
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

// logFailure records a delivery problem with the request id, which is what an
// administrator needs to drive the resend endpoint.
func logFailure(ctx context.Context, job adminclient.RequestNotificationJob, stage string, err error) {
	if ctx.Err() != nil {
		return
	}
	slog.ErrorContext(ctx, "registration request notification failed",
		"operation", operationName,
		"stage", stage,
		"request_id", job.RequestID,
		"approved", job.Approved,
		"error", err)
}
