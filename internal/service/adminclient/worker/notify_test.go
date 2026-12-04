package adminclientworker_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/mailer"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/adminclient"
	adminclientworker "github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/adminclient/worker"
)

// fakeRequests records the delivery-state writes in order, which is what makes
// the count-before-send guarantee assertable.
type fakeRequests struct {
	mu       sync.Mutex
	calls    []string
	listRows []repository.UnnotifiedRequest
	listErr  error
}

func (f *fakeRequests) MarkNotifyAttempt(_ context.Context, _ int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "attempt")
	return nil
}

func (f *fakeRequests) MarkNotified(_ context.Context, _ int64, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "notified")
	return nil
}

func (f *fakeRequests) ListUnnotifiedReviewed(_ context.Context, limit int, excludeIDs []int64) ([]repository.UnnotifiedRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	excluded := make(map[int64]struct{}, len(excludeIDs))
	for _, id := range excludeIDs {
		excluded[id] = struct{}{}
	}
	rows := make([]repository.UnnotifiedRequest, 0, limit)
	for _, row := range f.listRows {
		if _, skip := excluded[row.ID]; skip {
			continue
		}
		rows = append(rows, row)
		if len(rows) == limit {
			break
		}
	}
	return rows, nil
}

func (f *fakeRequests) sequence() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

type fakeMailer struct {
	mu   sync.Mutex
	sent []mailer.OAuthClientRequestResult
	to   []string
	err  error
}

func (f *fakeMailer) SendOAuthClientRequestResult(_ context.Context, to string, result mailer.OAuthClientRequestResult) error {
	f.mu.Lock()
	f.sent = append(f.sent, result)
	f.to = append(f.to, to)
	f.mu.Unlock()
	return f.err
}

func (f *fakeMailer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

func run(t *testing.T, w *adminclientworker.Notifier) func() {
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

// The attempt is counted before the send and the timestamp only after it, so
// a process killed mid-send leaves "tried, not confirmed" on the row.
func TestProcessCountsTheAttemptBeforeSendingAndNotifiesAfter(t *testing.T) {
	requests := &fakeRequests{}
	mailer := &fakeMailer{}
	worker := adminclientworker.New(requests, mailer, "https://link.sast.fun/admin/oauth-clients", "link@sast.fun")
	stop := run(t, worker)

	if !worker.EnqueueRequestResult(adminclient.RequestNotificationJob{
		RequestID: 11, Recipient: "lecturer@njupt.edu.cn", Name: "李四", ClientName: "签到后台",
		Confidential: true, Approved: true, ClientID: "abc123", SecretPending: true,
	}) {
		t.Fatal("enqueue refused")
	}
	waitFor(t, func() bool { return mailer.count() == 1 })
	stop()

	if got := requests.sequence(); len(got) != 2 || got[0] != "attempt" || got[1] != "notified" {
		t.Fatalf("writes = %v, want attempt then notified", got)
	}
	if mailer.to[0] != "lecturer@njupt.edu.cn" {
		t.Fatalf("recipient = %q", mailer.to[0])
	}
	sent := mailer.sent[0]
	if !sent.Approved || !sent.SecretPending || sent.ClientID != "abc123" || sent.PanelURL != "https://link.sast.fun/admin/oauth-clients" {
		t.Fatalf("sent = %+v, want the approval\u0027s facts and the panel link", sent)
	}
}

func TestProcessLeavesNotifiedUnsetWhenTheSendFails(t *testing.T) {
	requests := &fakeRequests{}
	mailer := &fakeMailer{err: errors.New("smtp refused")}
	worker := adminclientworker.New(requests, mailer, "https://p", "link@sast.fun")
	stop := run(t, worker)
	worker.EnqueueRequestResult(adminclient.RequestNotificationJob{RequestID: 12, Recipient: "x@y", Approved: false, RejectReason: "理由"})
	waitFor(t, func() bool { return mailer.count() == 1 })
	stop()
	if got := requests.sequence(); len(got) != 1 || got[0] != "attempt" {
		t.Fatalf("writes = %v, want only the attempt", got)
	}
	if sent := mailer.sent[0]; sent.Approved || sent.RejectReason != "理由" || sent.SupportEmail != "link@sast.fun" {
		t.Fatalf("sent = %+v, want the rejection with its reason", sent)
	}
}

func TestRunRequiresItsDependencies(t *testing.T) {
	worker := adminclientworker.New(&fakeRequests{}, nil, "https://p", "s@x")
	if err := worker.Run(context.Background()); err == nil {
		t.Fatal("Run without a mailer succeeded, want an error")
	}
}

// A restart re-queues reviewed requests whose email was never attempted, with
// the applicant's login email and the client's public identifier read from the
// rows around the request.
func TestRunReconcilesTheQueueOnStartup(t *testing.T) {
	clientID := "approved-client-id"
	requests := &fakeRequests{listRows: []repository.UnnotifiedRequest{
		{ID: 21, RequesterID: 7, LoginEmail: "a@njupt.edu.cn", Name: "甲", ClientName: "后台", ClientType: model.ClientTypeThirdParty,
			Status: model.OAuthClientRequestStatusApproved, CreatedClientPK: ptr(int64(3)), ClientID: &clientID},
		{ID: 22, RequesterID: 8, LoginEmail: "b@njupt.edu.cn", Name: "乙", ClientName: "网页", ClientType: model.ClientTypeFirstParty,
			Status: model.OAuthClientRequestStatusRejected, RejectReason: "请修正回调地址"},
	}}
	mailer := &fakeMailer{}
	worker := adminclientworker.New(requests, mailer, "https://link.sast.fun/admin/oauth-clients", "link@sast.fun")

	stop := run(t, worker)
	waitFor(t, func() bool { return mailer.count() == 2 })
	stop()

	first := mailer.sent[0]
	if first.Name != "甲" || !first.Approved || !first.SecretPending || !first.Confidential || first.ClientID != "approved-client-id" {
		t.Fatalf("first = %+v, want the unclaimed confidential approval", first)
	}
	if mailer.to[0] != "a@njupt.edu.cn" {
		t.Fatalf("first recipient = %q, want the applicant\u0027s login email", mailer.to[0])
	}
	second := mailer.sent[1]
	if second.Approved || second.RejectReason != "请修正回调地址" || second.Confidential {
		t.Fatalf("second = %+v, want the public client\u0027s rejection", second)
	}
}

// A claimed confidential approval no longer tells the applicant to generate a
// secret they already hold.
func TestReconcileReadsTheClaimState(t *testing.T) {
	clientID := "approved-client-id"
	claimed := time.Now()
	requests := &fakeRequests{listRows: []repository.UnnotifiedRequest{
		{ID: 31, RequesterID: 7, LoginEmail: "a@njupt.edu.cn", Name: "甲", ClientName: "后台", ClientType: model.ClientTypeThirdParty,
			Status: model.OAuthClientRequestStatusApproved, CreatedClientPK: ptr(int64(3)), ClientID: &clientID, ClaimedAt: &claimed},
	}}
	mailer := &fakeMailer{}
	worker := adminclientworker.New(requests, mailer, "https://p", "s@x")
	stop := run(t, worker)
	waitFor(t, func() bool { return mailer.count() == 1 })
	stop()
	if mailer.sent[0].SecretPending {
		t.Fatalf("sent = %+v, want no secret instruction once claimed", mailer.sent[0])
	}
}

func ptr[T any](v T) *T { return &v }

// A reconciled approval whose client has been deleted is counted and skipped,
// not sent: the mailer would refuse it, and the attempt is what takes the row
// out of the next sweep.
func TestProcessCountsAndSkipsAnApprovalWhoseClientIsGone(t *testing.T) {
	requests := &fakeRequests{}
	mailer := &fakeMailer{}
	worker := adminclientworker.New(requests, mailer, "https://p", "s@x")
	stop := run(t, worker)
	worker.EnqueueRequestResult(adminclient.RequestNotificationJob{RequestID: 41, Recipient: "a@njupt.edu.cn", Approved: true})
	waitFor(t, func() bool { return len(requests.sequence()) > 0 })
	stop()
	if got := requests.sequence(); len(got) != 1 || got[0] != "attempt" {
		t.Fatalf("writes = %v, want one attempt and no notified", got)
	}
	if mailer.count() != 0 {
		t.Fatalf("sent %d, want nothing sent for a deleted client", mailer.count())
	}
}
