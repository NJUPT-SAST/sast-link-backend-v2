// Package ticketnotify delivers the new-ticket notice to the administrators who
// subscribed to it, outside the submission request path.
//
// The notice is best-effort: it has no delivery state and no resend, because
// the ticket it announces is in the database and the console shows it whether
// or not the mail landed. A subscriber whose mail was lost sees the ticket on
// the next visit; an applicant is never waiting on this one.
package ticketnotify

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/mailer"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/notifyqueue"
)

// Kind names a ticket kind. The values are stable identifiers; the labels the
// mail shows are looked up per kind.
type Kind string

const (
	KindAlumniRequest Kind = "alumni_request"
	KindClientRequest Kind = "oauth_client_request"
)

// kindCopy is what the notice calls the kind and its identifier.
type kindCopy struct {
	Label       string
	DetailLabel string
}

var kindLabels = map[Kind]kindCopy{
	KindAlumniRequest: {Label: "校友建号", DetailLabel: "学号"},
	KindClientRequest: {Label: "应用申请", DetailLabel: "客户端名称"},
}

// Job is one new-ticket notice. It names the ticket and carries what the mail
// shows. Recipients are resolved at send time, so a subscription changed while
// the job waited is honoured as it stands then.
type Job struct {
	Kind Kind
	// Applicant is who is asking.
	Applicant string
	// Detail is the kind's identifier: the student ID or the client's name.
	Detail      string
	SubmittedAt time.Time
}

// Dispatcher hands notices to the background worker. Enqueue is non-blocking
// and returns false when the queue is full; a submission has already committed
// by then, so the answer goes to the log and never to the submitter.
type Dispatcher interface {
	EnqueueTicketCreated(job Job) bool
}

// Recipients lists the mailboxes subscribed to the notice.
type Recipients interface {
	ListTicketCreatedRecipients(ctx context.Context) ([]string, error)
}

// Mailer delivers the notice.
type Mailer interface {
	SendTicketCreated(ctx context.Context, to string, ticket mailer.TicketCreated) error
}

// operationName labels this worker's queue in logs.
const operationName = "ticket_created_notify"

// Notifier consumes queued new-ticket notices.
type Notifier struct {
	queue      *notifyqueue.Queue[Job]
	Recipients Recipients
	Mailer     Mailer
	// QueueURL is the console's queue page the notice links to.
	QueueURL string
}

// New builds a notifier with a bounded queue and no startup reconcile: a
// notice lost to a restart is a ticket the console still shows, which is not
// worth a backlog walk.
func New(recipients Recipients, emailer Mailer, queueURL string) *Notifier {
	w := &Notifier{Recipients: recipients, Mailer: emailer, QueueURL: queueURL}
	queue, err := notifyqueue.New(notifyqueue.Options[Job]{Name: operationName, Process: w.process})
	if err != nil {
		// Process is set above, so this is a construction mistake, not an
		// environment condition: fail at boot rather than run a dead worker.
		panic(err)
	}
	w.queue = queue
	return w
}

// EnqueueTicketCreated queues one notice, reporting whether it fit.
func (w *Notifier) EnqueueTicketCreated(job Job) bool {
	if w == nil || w.queue == nil {
		return false
	}
	return w.queue.Enqueue(job)
}

// Run consumes the queue until ctx is cancelled.
func (w *Notifier) Run(ctx context.Context) error {
	if w == nil || w.queue == nil || w.Recipients == nil || w.Mailer == nil {
		return fmt.Errorf("ticket notification worker requires queue, recipients and mailer")
	}
	return w.queue.Run(ctx)
}

// process delivers one notice to every current subscriber, one message each:
// the subscribers' addresses are not shown to each other, and one refused
// mailbox does not cost the others their notice.
func (w *Notifier) process(ctx context.Context, job Job) {
	copy, known := kindLabels[job.Kind]
	if !known {
		slog.ErrorContext(ctx, "ticket notification skipped: unknown kind",
			"operation", operationName, "kind", job.Kind)
		return
	}
	recipients, err := w.Recipients.ListTicketCreatedRecipients(ctx)
	if err != nil {
		logFailure(ctx, job, "recipients", err)
		return
	}
	if len(recipients) == 0 {
		return
	}
	ticket := mailer.TicketCreated{
		Kind:        copy.Label,
		Applicant:   job.Applicant,
		DetailLabel: copy.DetailLabel,
		Detail:      job.Detail,
		SubmittedAt: job.SubmittedAt,
		QueueURL:    w.QueueURL,
	}
	for _, to := range recipients {
		if err := w.Mailer.SendTicketCreated(ctx, to, ticket); err != nil {
			// The next subscriber still gets theirs; the ticket itself is not
			// waiting on any of these.
			logFailure(ctx, job, "smtp", err)
		}
	}
}

// logFailure records a delivery problem. The job carries no ticket id — the
// notice is not reconciled — so the log names the kind and applicant instead.
func logFailure(ctx context.Context, job Job, stage string, err error) {
	if ctx.Err() != nil {
		return
	}
	slog.ErrorContext(ctx, "ticket notification failed",
		"operation", operationName,
		"stage", stage,
		"kind", job.Kind,
		"applicant", job.Applicant,
		"error", err)
}
