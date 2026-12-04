package ticketnotify

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/mailer"
)

type fakeRecipients struct {
	mu    sync.Mutex
	calls int
	list  []string
	err   error
}

func (f *fakeRecipients) ListTicketCreatedRecipients(_ context.Context) ([]string, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	return f.list, f.err
}

func (f *fakeRecipients) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// fakeMailer records every send and can refuse the mail to one address.
type fakeMailer struct {
	mu        sync.Mutex
	to        []string
	tickets   []mailer.TicketCreated
	refuseOne string
	err       error
}

func (f *fakeMailer) SendTicketCreated(_ context.Context, to string, ticket mailer.TicketCreated) error {
	f.mu.Lock()
	f.to = append(f.to, to)
	f.tickets = append(f.tickets, ticket)
	f.mu.Unlock()
	if to == f.refuseOne {
		return errors.New("smtp refused")
	}
	return f.err
}

func (f *fakeMailer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.to)
}

func (f *fakeMailer) sentTo() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.to...)
}

func (f *fakeMailer) ticketAt(i int) mailer.TicketCreated {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tickets[i]
}

func run(t *testing.T, w *Notifier) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := w.Run(ctx); err != nil {
			t.Errorf("Run() error = %v", err)
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for !cond() {
		select {
		case <-deadline:
			t.Fatal("condition not met in time")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func sampleJob() Job {
	return Job{
		Kind:        KindAlumniRequest,
		Applicant:   "张三",
		Detail:      "B24040525",
		SubmittedAt: time.Date(2026, 12, 4, 6, 5, 0, 0, time.UTC),
	}
}

func TestEnqueueIsNonBlockingAndBounded(t *testing.T) {
	mailer := &fakeMailer{}
	w := New(&fakeRecipients{list: []string{"a@x"}}, mailer, "https://link.sast.fun/admin/requests")
	// The queue's default size is 64; fill it and the next offer must fail
	// rather than block. No consumer runs, so nothing drains.
	for i := 0; i < 64; i++ {
		if !w.EnqueueTicketCreated(sampleJob()) {
			t.Fatalf("job %d refused by an empty queue", i)
		}
	}
	if w.EnqueueTicketCreated(sampleJob()) {
		t.Fatal("a full queue accepted a job")
	}
	var nilNotifier *Notifier
	if nilNotifier.EnqueueTicketCreated(sampleJob()) {
		t.Fatal("a nil notifier accepted a job")
	}
}

func TestRunRequiresItsDependencies(t *testing.T) {
	w := New(nil, &fakeMailer{}, "https://q")
	if err := w.Run(context.Background()); err == nil {
		t.Fatal("Run without recipients succeeded, want an error")
	}
}

// Recipients are resolved at send time, one message each, with the kind's
// labels filled in.
func TestProcessSendsToOneSubscriberEach(t *testing.T) {
	recipients := &fakeRecipients{list: []string{"first@x", "second@x"}}
	mailer := &fakeMailer{}
	w := New(recipients, mailer, "https://link.sast.fun/admin/requests")
	stop := run(t, w)
	if !w.EnqueueTicketCreated(sampleJob()) {
		t.Fatal("enqueue refused")
	}
	waitFor(t, func() bool { return mailer.count() == 2 })
	stop()

	if got := mailer.sentTo(); len(got) != 2 || got[0] != "first@x" || got[1] != "second@x" {
		t.Fatalf("sent to %v, want one message per subscriber", got)
	}
	ticket := mailer.ticketAt(0)
	if ticket.Kind != "校友建号" || ticket.DetailLabel != "学号" || ticket.Detail != "B24040525" {
		t.Fatalf("ticket = %+v, want the alumni labels", ticket)
	}
	if ticket.QueueURL != "https://link.sast.fun/admin/requests" {
		t.Fatalf("queue url %q", ticket.QueueURL)
	}
	if ticket.Applicant != "张三" {
		t.Fatalf("applicant %q", ticket.Applicant)
	}
}

// One refused mailbox does not cost the next subscriber their notice.
func TestProcessContinuesPastAFailedSend(t *testing.T) {
	recipients := &fakeRecipients{list: []string{"first@x", "second@x"}}
	mailer := &fakeMailer{refuseOne: "first@x"}
	w := New(recipients, mailer, "https://q")
	stop := run(t, w)
	w.EnqueueTicketCreated(sampleJob())
	waitFor(t, func() bool { return mailer.count() == 2 })
	stop()
}

func TestProcessSkipsUnknownKindAndRecipientFailure(t *testing.T) {
	recipients := &fakeRecipients{list: []string{"a@x"}}
	mailer := &fakeMailer{}
	w := New(recipients, mailer, "https://q")
	stop := run(t, w)

	w.EnqueueTicketCreated(Job{Kind: Kind("mystery"), Applicant: "张三"})
	// The unknown kind never asks for recipients; the following known job does.
	known := sampleJob()
	w.EnqueueTicketCreated(known)
	waitFor(t, func() bool { return mailer.count() == 1 })
	stop()
	if recipients.count() != 1 {
		t.Fatalf("recipient lookups %d, want 1 (the unknown kind skipped)", recipients.count())
	}
}

func TestProcessSendsNothingWhenRecipientsCannotBeListed(t *testing.T) {
	recipients := &fakeRecipients{err: errors.New("db down")}
	mailer := &fakeMailer{}
	w := New(recipients, mailer, "https://q")
	stop := run(t, w)
	w.EnqueueTicketCreated(sampleJob())
	waitFor(t, func() bool { return recipients.count() == 1 })
	// Give the worker a moment to (wrongly) send, then assert it did not.
	time.Sleep(50 * time.Millisecond)
	stop()
	if mailer.count() != 0 {
		t.Fatalf("sent %d with no recipient list", mailer.count())
	}
}
