package alumnirequest

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/adapter/turnstile"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/errcode"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/ticketnotify"
)

func TestSubmitStoresAPendingTicket(t *testing.T) {
	t.Parallel()

	requests := &fakeRequests{}
	users := &fakeUsers{}
	audit := &fakeAudit{}
	service := newService(requests, users, audit, &fakeCaptcha{})

	result, err := service.Submit(context.Background(), validSubmit())
	if err != nil {
		t.Fatalf("Submit() error = %v", err)
	}
	if result.RequestID != 7 {
		t.Fatalf("RequestID = %d, want 7", result.RequestID)
	}
	if requests.created.Status != model.AlumniRequestStatusPending {
		t.Fatalf("status = %s, want pending", requests.created.Status)
	}
	// Emails are lowercased on the way in so the occupancy checks and the eventual
	// unique indexes compare the same bytes the login flow will.
	if requests.created.LoginEmail != "b20040101@njupt.edu.cn" {
		t.Fatalf("login email = %q, want it lowercased", requests.created.LoginEmail)
	}
	// The submitter's address is stored for abuse tracing even though it is never
	// returned on a read.
	if requests.created.ClientIP != "203.0.113.7" {
		t.Fatalf("client ip = %q, want it recorded", requests.created.ClientIP)
	}
}

// major is mandatory here and optional on the console path. A ticket with a blank
// major provisions an account that V010's generated column immediately flags, and
// the applicant is sent to a completion page for a field nobody asked them for.
func TestSubmitRequiresMajor(t *testing.T) {
	t.Parallel()

	input := validSubmit()
	input.Major = "   "
	service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})

	_, err := service.Submit(context.Background(), input)
	if err == nil {
		t.Fatal("Submit() with a blank major error = nil, want a refusal")
	}
	assertInvalidInput(t, err, "major")
}

// The NJUPT mailbox is the student ID; the intake provisions real accounts, so
// its login_email obeys the same prefix rule as registration and the console.
// @sast.fun stays free-form.
func TestSubmitRejectsNonStudentNjuptPrefix(t *testing.T) {
	t.Parallel()

	input := validSubmit()
	input.LoginEmail = "xyz123@njupt.edu.cn"
	service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})

	_, err := service.Submit(context.Background(), input)
	var typed *Error
	if !errors.As(err, &typed) {
		t.Fatalf("Submit() error = %v, want a typed error", err)
	}
	if typed.Code != errcode.CodeNjuptEmailPrefixNotAllowed {
		t.Fatalf("code = %d, want %d", typed.Code, errcode.CodeNjuptEmailPrefixNotAllowed)
	}

	input = validSubmit()
	input.LoginEmail = "president@sast.fun"
	service = newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})
	if _, err := service.Submit(context.Background(), input); err != nil {
		t.Fatalf("Submit(sast.fun free-form prefix) = %v, want acceptance", err)
	}
}

// name == student_id is the previous database's placeholder for a missing name and
// the second shape V010 treats as debris. The comparison is delegated to
// validate.IncompleteProfileFields, so this also guards that the delegation stayed
// wired.
// A school mailbox is a login identity, never an other_mail: the ticket's
// reachable address is a third-party mailbox by definition.
func TestSubmitRejectsSchoolDomainPersonalEmail(t *testing.T) {
	t.Parallel()

	input := validSubmit()
	input.PersonalEmail = "zhangsan@njupt.edu.cn"
	service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})

	_, err := service.Submit(context.Background(), input)
	var typed *Error
	if !errors.As(err, &typed) {
		t.Fatalf("Submit() error = %v, want a typed error", err)
	}
	if typed.Code != errcode.CodeEmailDomainNotAllowed {
		t.Fatalf("code = %d, want %d", typed.Code, errcode.CodeEmailDomainNotAllowed)
	}
}

func TestSubmitRejectsNameEqualToStudentID(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"B20040101", "b20040101", "  B20040101  "} {
		input := validSubmit()
		input.Name = name
		service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})

		_, err := service.Submit(context.Background(), input)
		if err == nil {
			t.Fatalf("Submit(name=%q) error = nil, want a refusal", name)
		}
		// A student-id-shaped name is refused by the character rule before the
		// completeness comparison can name it: the message points at the field
		// and at the fix (a real Chinese name).
		assertInvalidInput(t, err, "name")
		if !strings.Contains(err.Error(), "仅限中文") {
			t.Fatalf("Submit(name=%q) error = %v, want the name-rule message", name, err)
		}
	}
}

func TestSubmitRejectsBadEmails(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		mutate   func(*SubmitInput)
		contains string
	}{
		{
			name:     "login email outside the allow-list",
			mutate:   func(in *SubmitInput) { in.LoginEmail = "someone@gmail.com" },
			contains: "login_email",
		},
		{
			name:     "malformed personal email",
			mutate:   func(in *SubmitInput) { in.PersonalEmail = "not-an-email" },
			contains: "personal_email",
		},
		{
			name: "personal email equal to login email",
			mutate: func(in *SubmitInput) {
				in.PersonalEmail = in.LoginEmail
			},
			contains: "personal_email",
		},
		{
			name:     "header injection in the personal email",
			mutate:   func(in *SubmitInput) { in.PersonalEmail = "a@b.com\r\nBcc: victim@c.com" },
			contains: "personal_email",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			input := validSubmit()
			testCase.mutate(&input)
			service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})

			_, err := service.Submit(context.Background(), input)
			if err == nil {
				t.Fatal("Submit() error = nil, want a refusal")
			}
			assertInvalidInput(t, err, testCase.contains)
		})
	}
}

// Structured numeric fields must refuse free text: a join_year of "abc" would
// otherwise surface in the directory as-is (audit finding #20).
func TestSubmitRejectsNonNumericStructuredFields(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		mutate   func(*SubmitInput)
		contains string
	}{
		{name: "join_year free text", mutate: func(in *SubmitInput) { in.JoinYear = "abc" }, contains: "join_year"},
		{name: "phone_number free text", mutate: func(in *SubmitInput) { in.PhoneNumber = "not-a-phone" }, contains: "phone_number"},
		{name: "qq_number free text", mutate: func(in *SubmitInput) { in.QQNumber = "abc" }, contains: "qq_number"},
		{name: "phone_number separators only", mutate: func(in *SubmitInput) { in.PhoneNumber = "+- " }, contains: "phone_number"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			input := validSubmit()
			testCase.mutate(&input)
			service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})

			_, err := service.Submit(context.Background(), input)
			if err == nil {
				t.Fatal("Submit() error = nil, want a refusal")
			}
			assertInvalidInput(t, err, testCase.contains)
		})
	}
}

// Field validation runs before the captcha because a Turnstile token is
// single-use: verifying first would burn it on a submission that then fails a
// length check, and the applicant would have to solve the challenge again to fix a
// typo.
func TestSubmitValidatesFieldsBeforeSpendingTheCaptchaToken(t *testing.T) {
	t.Parallel()

	input := validSubmit()
	input.Major = ""
	captcha := &fakeCaptcha{}
	service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, captcha)

	if _, err := service.Submit(context.Background(), input); err == nil {
		t.Fatal("Submit() error = nil, want a refusal")
	}
	if len(captcha.tokens) != 0 {
		t.Fatalf("captcha consulted %d times, want 0 for a field-level refusal", len(captcha.tokens))
	}
}

// The occupancy queries answer "does this email or student ID already exist",
// which is the real disclosure surface. They must sit behind the captcha so an
// unverified caller cannot use the endpoint as an account oracle.
func TestSubmitChecksOccupancyOnlyAfterTheCaptcha(t *testing.T) {
	t.Parallel()

	users := &fakeUsers{}
	captcha := &fakeCaptcha{err: errors.New("bad token")}
	service := newService(&fakeRequests{}, users, &fakeAudit{}, captcha)

	if _, err := service.Submit(context.Background(), validSubmit()); err == nil {
		t.Fatal("Submit() error = nil, want a captcha refusal")
	}
	if len(users.emailQueries) != 0 {
		t.Fatalf("occupancy queried %v, want none before the captcha passes", users.emailQueries)
	}
}

// The IP bucket is the only bound an anonymous caller cannot skip, so it leads
// every other step — validation and the audit rows the failure branches write
// included. A refused IP must not reach the captcha, the occupancy queries, or
// the audit trail: an audited refusal would itself be an unbounded anonymous
// write, which is exactly what the bucket exists to cap.
func TestSubmitRefusedIPWritesNothing(t *testing.T) {
	t.Parallel()

	input := validSubmit()
	captcha := &fakeCaptcha{}
	audit := &fakeAudit{}
	users := &fakeUsers{}
	limiter := &fakeLimiter{deny: map[string]bool{"ip:" + input.ClientIP: true}}
	service := newService(&fakeRequests{}, users, audit, captcha)
	service.Limiter = limiter
	service.SubmitRateLimit = 5

	_, err := service.Submit(context.Background(), input)
	if err == nil {
		t.Fatal("Submit() error = nil, want a rate-limit refusal")
	}
	if len(limiter.subjects) != 1 || limiter.subjects[0] != "ip:"+input.ClientIP {
		t.Fatalf("limiter subjects = %v, want exactly the IP bucket", limiter.subjects)
	}
	if len(captcha.tokens) != 0 {
		t.Fatalf("captcha consulted %d times, want 0 for a rate-limited request", len(captcha.tokens))
	}
	if len(users.emailQueries) != 0 {
		t.Fatalf("occupancy queried %v, want none for a rate-limited request", users.emailQueries)
	}
	if len(audit.entries) != 0 {
		t.Fatalf("audit entries = %d, want 0: a refused IP writes no audit row", len(audit.entries))
	}
}

// A field-level refusal still writes its audit row, but only behind the IP
// bucket: the bound an anonymous caller cannot skip also bounds the failure
// writes, which is what keeps the audit trail from being an unauthenticated
// write amplifier.
func TestSubmitFieldRefusalAuditSitsBehindTheIPBucket(t *testing.T) {
	t.Parallel()

	input := validSubmit()
	input.Major = ""
	captcha := &fakeCaptcha{}
	audit := &fakeAudit{}
	limiter := &fakeLimiter{deny: map[string]bool{"ip:" + input.ClientIP: true}}
	service := newService(&fakeRequests{}, &fakeUsers{}, audit, captcha)
	service.Limiter = limiter
	service.SubmitRateLimit = 5

	if _, err := service.Submit(context.Background(), input); err == nil {
		t.Fatal("Submit() error = nil, want a rate-limit refusal before validation")
	}
	if len(audit.entries) != 0 {
		t.Fatalf("audit entries = %d, want 0: the IP bucket refuses before field validation", len(audit.entries))
	}
}

// A rejected token and an unavailable verifier are opposite instructions to the
// caller, so they must not collapse into one code: 40021 says "solve it again",
// 50301 says "nothing you do will help".
func TestSubmitSeparatesCaptchaFailureFromOutage(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		err      error
		wantCode int
		wantKind Kind
	}{
		{
			name:     "rejected token",
			err:      turnstile.ErrFailed,
			wantCode: errcode.CodeCaptchaFailed,
			wantKind: KindCaptchaFailed,
		},
		{
			name:     "verifier unavailable",
			err:      turnstile.ErrUnavailable,
			wantCode: errcode.CodeAlumniRequestUnavailable,
			wantKind: KindUnavailable,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{},
				&fakeCaptcha{err: testCase.err})

			_, err := service.Submit(context.Background(), validSubmit())
			var typed *Error
			if !errors.As(err, &typed) {
				t.Fatalf("Submit() error = %v, want a typed error", err)
			}
			if typed.Kind != testCase.wantKind || typed.Code != testCase.wantCode {
				t.Fatalf("kind/code = %s/%d, want %s/%d",
					typed.Kind, typed.Code, testCase.wantKind, testCase.wantCode)
			}
		})
	}
}

// A nil verifier is a wiring mistake, and the only safe reading is that no
// verification happened. Accepting the submission would leave the one anonymous
// write endpoint unguarded.
func TestSubmitRefusesWhenNoVerifierIsWired(t *testing.T) {
	t.Parallel()

	requests := &fakeRequests{}
	service := newService(requests, &fakeUsers{}, &fakeAudit{}, nil)
	service.Captcha = nil

	_, err := service.Submit(context.Background(), validSubmit())
	var typed *Error
	if !errors.As(err, &typed) || typed.Kind != KindUnavailable {
		t.Fatalf("Submit() with no verifier error = %v, want KindUnavailable", err)
	}
	if requests.created != nil {
		t.Fatal("a ticket was stored without verification")
	}
}

// Both the personal and the login address are checked. The login address becomes
// the account's identity and V005's triggers also forbid it from already existing
// as someone's other_mail binding.
func TestSubmitChecksBothAddressesForOccupancy(t *testing.T) {
	t.Parallel()

	users := &fakeUsers{}
	service := newService(&fakeRequests{}, users, &fakeAudit{}, &fakeCaptcha{})

	if _, err := service.Submit(context.Background(), validSubmit()); err != nil {
		t.Fatalf("Submit() error = %v", err)
	}
	for _, want := range []string{"zhangsan@example.com", "b20040101@njupt.edu.cn"} {
		found := false
		for _, queried := range users.emailQueries {
			if queried == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("occupancy queries = %v, want them to include %q", users.emailQueries, want)
		}
	}
}

func TestSubmitReportsOccupiedIdentifiers(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		users    *fakeUsers
		wantCode int
	}{
		{
			name:     "personal email taken",
			users:    &fakeUsers{occupiedEmails: map[string]bool{"zhangsan@example.com": true}},
			wantCode: errcode.CodeEmailAlreadyRegistered,
		},
		{
			name:     "login email taken",
			users:    &fakeUsers{occupiedEmails: map[string]bool{"b20040101@njupt.edu.cn": true}},
			wantCode: errcode.CodeEmailAlreadyRegistered,
		},
		{
			name: "student id taken",
			users: func() *fakeUsers {
				users := &fakeUsers{}
				users.seedAccount("B20040101", "someone.else@njupt.edu.cn")
				return users
			}(),
			wantCode: errcode.CodeStudentIDOccupied,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			service := newService(&fakeRequests{}, testCase.users, &fakeAudit{}, &fakeCaptcha{})

			_, err := service.Submit(context.Background(), validSubmit())
			if errorCode(err) != testCase.wantCode {
				t.Fatalf("code = %d, want %d (error %v)", errorCode(err), testCase.wantCode, err)
			}
		})
	}
}

// The partial unique index is the expected collision: the applicant submitted
// twice. It has to read as "your application is still open" rather than a generic
// conflict, because a rejected applicant is allowed to resubmit.
func TestSubmitMapsThePendingStudentIndex(t *testing.T) {
	t.Parallel()

	requests := &fakeRequests{createErr: uniqueViolation(pendingStudentConstraint)}
	service := newService(requests, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})

	_, err := service.Submit(context.Background(), validSubmit())
	if errorCode(err) != errcode.CodeAlumniRequestPending {
		t.Fatalf("code = %d, want %d (error %v)", errorCode(err), errcode.CodeAlumniRequestPending, err)
	}
}

// Two rate-limit buckets: per IP so one host cannot flood the queue, and per
// student ID so a distributed retry cannot do it under one identity.
func TestSubmitLimitsByIPAndStudentID(t *testing.T) {
	t.Parallel()

	limiter := &fakeLimiter{}
	service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})
	service.Limiter = limiter
	service.SubmitRateLimit = 3

	if _, err := service.Submit(context.Background(), validSubmit()); err != nil {
		t.Fatalf("Submit() error = %v", err)
	}
	want := []string{"ip:203.0.113.7", "student:B20040101"}
	if len(limiter.subjects) != len(want) {
		t.Fatalf("limiter subjects = %v, want %v", limiter.subjects, want)
	}
	for i, subject := range want {
		if limiter.subjects[i] != subject {
			t.Fatalf("limiter subject[%d] = %q, want %q", i, limiter.subjects[i], subject)
		}
	}
}

func TestSubmitReportsRateLimiting(t *testing.T) {
	t.Parallel()

	limiter := &fakeLimiter{deny: map[string]bool{"ip:203.0.113.7": true}}
	requests := &fakeRequests{}
	service := newService(requests, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})
	service.Limiter = limiter
	service.SubmitRateLimit = 3

	_, err := service.Submit(context.Background(), validSubmit())
	if errorCode(err) != errcode.CodeRateLimited {
		t.Fatalf("code = %d, want %d", errorCode(err), errcode.CodeRateLimited)
	}
	if requests.created != nil {
		t.Fatal("a ticket was stored despite the rate limit")
	}
}

// The limiter is fail-open per the PRD's rate-limit class: losing the counter only
// widens the window, while failing closed would let a Redis outage take down the
// only intake path graduated members have. The captcha still stands in front.
func TestSubmitProceedsWhenTheLimiterIsUnavailable(t *testing.T) {
	t.Parallel()

	limiter := &fakeLimiter{err: errors.New("redis down")}
	requests := &fakeRequests{}
	service := newService(requests, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})
	service.Limiter = limiter
	service.SubmitRateLimit = 3

	if _, err := service.Submit(context.Background(), validSubmit()); err != nil {
		t.Fatalf("Submit() with a broken limiter error = %v, want nil", err)
	}
	if requests.created == nil {
		t.Fatal("the ticket was not stored")
	}
}

// A submission is unauthenticated: user_id must stay NULL rather than being
// attributed to anyone, and actor_client_id must stay NULL rather than naming the
// console — no OAuth credential authorized this.
func TestSubmitAuditsWithNoActor(t *testing.T) {
	t.Parallel()

	audit := &fakeAudit{}
	service := newService(&fakeRequests{}, &fakeUsers{}, audit, &fakeCaptcha{})

	if _, err := service.Submit(context.Background(), validSubmit()); err != nil {
		t.Fatalf("Submit() error = %v", err)
	}
	entry := audit.find(actionSubmit)
	if entry == nil {
		t.Fatalf("audit actions = %v, want %s", audit.actions(), actionSubmit)
	}
	if entry.UserID != nil {
		t.Fatalf("audit user_id = %v, want NULL for an anonymous submission", *entry.UserID)
	}
	if entry.ActorClientID != nil {
		t.Fatalf("audit actor_client_id = %v, want NULL: no credential authorized this",
			*entry.ActorClientID)
	}
	if entry.Success == nil || !*entry.Success {
		t.Fatal("audit success = false, want true")
	}
	if !strings.Contains(string(entry.Detail), "captcha") {
		t.Fatalf("audit detail = %s, want the captcha verdict recorded", entry.Detail)
	}
}

// The captcha token is a bearer value for the verification. Single-use or not, it
// has no place in a durable log.
func TestSubmitNeverAuditsTheCaptchaToken(t *testing.T) {
	t.Parallel()

	audit := &fakeAudit{}
	service := newService(&fakeRequests{}, &fakeUsers{}, audit, &fakeCaptcha{})

	if _, err := service.Submit(context.Background(), validSubmit()); err != nil {
		t.Fatalf("Submit() error = %v", err)
	}
	for _, entry := range audit.entries {
		if strings.Contains(string(entry.Detail), "captcha-token") {
			t.Fatalf("audit detail leaked the token: %s", entry.Detail)
		}
	}
}

// A failed submission is audited too, or an abuse pattern leaves no trace.
func TestSubmitAuditsFailures(t *testing.T) {
	t.Parallel()

	audit := &fakeAudit{}
	taken := &fakeUsers{}
	taken.seedAccount("B20040101", "someone.else@njupt.edu.cn")
	service := newService(&fakeRequests{}, taken, audit, &fakeCaptcha{})

	if _, err := service.Submit(context.Background(), validSubmit()); err == nil {
		t.Fatal("Submit() error = nil, want a conflict")
	}
	entry := audit.find(actionSubmit)
	if entry == nil {
		t.Fatalf("audit actions = %v, want a failure row", audit.actions())
	}
	if entry.Success == nil || *entry.Success {
		t.Fatal("audit success = true, want false")
	}
	if entry.ErrCode == nil || *entry.ErrCode != errcode.CodeStudentIDOccupied {
		t.Fatalf("audit err_code = %v, want %d", entry.ErrCode, errcode.CodeStudentIDOccupied)
	}
}

// assertInvalidInput checks the error is a 400-class refusal naming the field.
func assertInvalidInput(t *testing.T, err error, field string) {
	t.Helper()
	var typed *Error
	if !errors.As(err, &typed) {
		t.Fatalf("error = %v, want a typed error", err)
	}
	if typed.Kind != KindInvalidInput {
		t.Fatalf("kind = %s, want %s", typed.Kind, KindInvalidInput)
	}
	if !strings.Contains(typed.Message, field) {
		t.Fatalf("message = %q, want it to name %q", typed.Message, field)
	}
}

// uniqueViolation builds the driver error a unique-index collision produces, so the
// classification path under test is the real one rather than a stub.
func uniqueViolation(constraint string) error {
	return repository.NewUniqueViolationForTest(constraint)
}

// A pending ticket is not an account, so the account-occupancy checks cannot see
// it; without this guard the same personal email could accumulate several open
// tickets under different student IDs, and the first approval would bind the
// address, leaving every other one stuck.
func TestSubmitRefusesAPersonalEmailWithATicketPending(t *testing.T) {
	t.Parallel()

	requests := &fakeRequests{pendingEmail: true}
	users := &fakeUsers{}
	audit := &fakeAudit{}
	service := newService(requests, users, audit, &fakeCaptcha{})

	_, err := service.Submit(context.Background(), validSubmit())
	if err == nil {
		t.Fatal("Submit() with a pending ticket on the email error = nil, want a refusal")
	}
	if !errors.Is(err, ErrEmailPending) {
		t.Fatalf("error = %v, want ErrEmailPending", err)
	}
	if requests.created != nil {
		t.Fatal("a refused submission must not create a ticket")
	}
	if requests.pendingEmailArg != "zhangsan@example.com" {
		t.Fatalf("pending-email check ran on %q, want the lowercased personal email", requests.pendingEmailArg)
	}

	audit.mu.Lock()
	defer audit.mu.Unlock()
	if len(audit.entries) != 1 || audit.entries[0].ErrCode == nil ||
		*audit.entries[0].ErrCode != errcode.CodeAlumniRequestPending {
		t.Fatalf("audit entries = %+v, want one failed submission with the pending code", audit.entries)
	}
}

// A recovery submission names an existing account. Its student ID must resolve
// to one, its login email must match the registration on record, and both
// checks run before the captcha-adjacent occupancy queries — the same
// fail-fast-late ordering every other input error follows.
func TestSubmitRecoveryIntent(t *testing.T) {
	t.Parallel()

	recoverInput := func() SubmitInput {
		input := validSubmit()
		input.Intent = string(model.AlumniRequestIntentRecover)
		return input
	}

	t.Run("a matching legacy mailbox remains recoverable", func(t *testing.T) {
		t.Parallel()
		input := recoverInput()
		input.LoginEmail = "  SOMEONE.ELSE@Njupt.edu.cn  "
		users := &fakeUsers{}
		users.seedAccount(input.StudentID, "someone.else@njupt.edu.cn")
		requests := &fakeRequests{}
		service := newService(requests, users, &fakeAudit{}, &fakeCaptcha{})
		if _, err := service.Submit(context.Background(), input); err != nil {
			t.Fatalf("legacy recovery: %v", err)
		}
		if requests.created == nil || requests.created.Intent != model.AlumniRequestIntentRecover ||
			requests.created.LoginEmail != "someone.else@njupt.edu.cn" {
			t.Fatalf("ticket = %+v, want normalized legacy recovery", requests.created)
		}
	})

	t.Run("a legacy mailbox must still match the target account", func(t *testing.T) {
		t.Parallel()
		input := recoverInput()
		input.LoginEmail = "wrong.legacy@njupt.edu.cn"
		users := &fakeUsers{}
		users.seedAccount(input.StudentID, "someone.else@njupt.edu.cn")
		requests := &fakeRequests{}
		service := newService(requests, users, &fakeAudit{}, &fakeCaptcha{})
		_, err := service.Submit(context.Background(), input)
		var typed *Error
		if !errors.As(err, &typed) || typed.Code != errcode.CodeBadRequest ||
			typed.Message != "login_email 与该学号登记的登录邮箱不一致" {
			t.Fatalf("recovery error = %v, want target mailbox mismatch", err)
		}
		if requests.created != nil {
			t.Fatal("mismatched recovery created a ticket")
		}
	})

	t.Run("an unknown intent is refused", func(t *testing.T) {
		t.Parallel()
		input := validSubmit()
		input.Intent = "hijack"
		service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})

		_, err := service.Submit(context.Background(), input)
		if err == nil {
			t.Fatal("Submit() with an unknown intent error = nil")
		}
		assertInvalidInput(t, err, "intent")
	})

	t.Run("blank intent defaults to provision", func(t *testing.T) {
		t.Parallel()
		requests := &fakeRequests{}
		users := &fakeUsers{}
		service := newService(requests, users, &fakeAudit{}, &fakeCaptcha{})

		if _, err := service.Submit(context.Background(), validSubmit()); err != nil {
			t.Fatalf("Submit() error = %v", err)
		}
		if requests.created.Intent != model.AlumniRequestIntentProvision {
			t.Fatalf("stored intent = %q, want provision", requests.created.Intent)
		}
	})

	t.Run("a student id without an account redirects to provision", func(t *testing.T) {
		t.Parallel()
		service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})

		_, err := service.Submit(context.Background(), recoverInput())
		if !errors.Is(err, ErrRecoverNoTarget) {
			t.Fatalf("error = %v, want ErrRecoverNoTarget", err)
		}
	})

	t.Run("a mismatched login email is refused", func(t *testing.T) {
		t.Parallel()
		users := &fakeUsers{}
		users.seedAccount("B20040101", "someone.else@njupt.edu.cn")
		service := newService(&fakeRequests{}, users, &fakeAudit{}, &fakeCaptcha{})

		_, err := service.Submit(context.Background(), recoverInput())
		if !errors.Is(err, ErrLoginEmailMismatch) {
			t.Fatalf("error = %v, want ErrLoginEmailMismatch", err)
		}
	})

	t.Run("a matching target stores a recover ticket", func(t *testing.T) {
		t.Parallel()
		requests := &fakeRequests{}
		users := &fakeUsers{}
		users.seedAccount("B20040101", "b20040101@njupt.edu.cn")
		audit := &fakeAudit{}
		service := newService(requests, users, audit, &fakeCaptcha{})

		result, err := service.Submit(context.Background(), recoverInput())
		if err != nil {
			t.Fatalf("Submit() error = %v", err)
		}
		if result.RequestID == 0 || requests.created == nil {
			t.Fatal("recovery submission did not create a ticket")
		}
		if requests.created.Intent != model.AlumniRequestIntentRecover {
			t.Fatalf("stored intent = %q, want recover", requests.created.Intent)
		}
		// The submission audit names the intent, so a recovery application is
		// distinguishable from a provision one in the trail.
		entry := audit.find(actionSubmit)
		if entry == nil || !strings.Contains(string(entry.Detail), "\"intent\":\"recover\"") {
			t.Fatalf("submit audit = %+v, want the intent recorded", entry)
		}
	})
}

// A stored ticket tells the subscribed administrators. The hand-off is after the
// insert and non-blocking, and a dropped notice never fails the submission: the
// ticket is in the queue whether or not the mail goes out.
func TestSubmitHandsOffTheTicketNotice(t *testing.T) {
	t.Parallel()

	notifier := &fakeTicketNotifier{}
	service := newService(&fakeRequests{}, &fakeUsers{}, &fakeAudit{}, &fakeCaptcha{})
	service.TicketNotifier = notifier
	if _, err := service.Submit(context.Background(), validSubmit()); err != nil {
		t.Fatalf("Submit() error = %v", err)
	}
	if len(notifier.jobs) != 1 {
		t.Fatalf("notices = %d, want 1", len(notifier.jobs))
	}
	job := notifier.jobs[0]
	if job.Kind != ticketnotify.KindAlumniRequest || job.Applicant != "张三" || job.Detail != "B20040101" {
		t.Fatalf("job = %+v, want the alumnus and the student id", job)
	}

	full := &fakeTicketNotifier{full: true}
	service.TicketNotifier = full
	if _, err := service.Submit(context.Background(), validSubmit()); err != nil {
		t.Fatalf("Submit() with a full queue error = %v, want the submission unaffected", err)
	}
}
