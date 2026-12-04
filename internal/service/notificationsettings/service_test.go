package notificationsettings

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/errcode"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
)

type fakeSettings struct {
	setting   *model.UserNotificationSetting
	eligible  []string
	listErr   error
	saved     []model.UserNotificationSetting
	deleted   []int64
	deleteErr error
}

func (f *fakeSettings) FindByUserID(_ context.Context, _ int64) (*model.UserNotificationSetting, error) {
	if f.setting == nil {
		return nil, nil
	}
	copy := *f.setting
	return &copy, nil
}

func (f *fakeSettings) Save(_ context.Context, setting *model.UserNotificationSetting, _ time.Time) error {
	f.saved = append(f.saved, *setting)
	f.setting = setting
	return nil
}

func (f *fakeSettings) Delete(_ context.Context, userID int64) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deleted = append(f.deleted, userID)
	return nil
}

func (f *fakeSettings) EligibleEmails(_ context.Context, _ int64) ([]string, error) {
	return f.eligible, f.listErr
}

type fakeAudit struct {
	entries []model.AuditLog
}

func (f *fakeAudit) Create(_ context.Context, entry *model.AuditLog) error {
	f.entries = append(f.entries, *entry)
	return nil
}

func service(settings *fakeSettings, audit *fakeAudit) Service {
	return Service{Settings: settings, Audit: audit, InternalClientID: "sast-link-web"}
}

func input(ticketCreated bool, email string) UpdateInput {
	return UpdateInput{UserID: 7, TicketCreated: ticketCreated, Email: email, ClientIP: "10.0.0.9"}
}

func TestStatusReportsOffWithoutARow(t *testing.T) {
	settings := &fakeSettings{eligible: []string{"admin@njupt.edu.cn", "me@gmail.com"}}
	status, err := service(settings, &fakeAudit{}).Status(context.Background(), 7)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.TicketCreated || status.Email != "" {
		t.Fatalf("status = %+v, want the notice off", status)
	}
	if len(status.EligibleEmails) != 2 {
		t.Fatalf("eligible = %v", status.EligibleEmails)
	}
}

func TestUpdateOnStoresTheListedFormOfAnEligibleMailbox(t *testing.T) {
	settings := &fakeSettings{eligible: []string{"admin@njupt.edu.cn", "Me@Gmail.com"}}
	audit := &fakeAudit{}
	status, err := service(settings, audit).Update(context.Background(), input(true, "  me@gmail.com "))
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !status.TicketCreated || status.Email != "Me@Gmail.com" {
		t.Fatalf("status = %+v, want the listed form stored", status)
	}
	if len(audit.entries) != 1 {
		t.Fatalf("audit rows %d, want 1", len(audit.entries))
	}
	row := audit.entries[0]
	if row.Action != "update_notification_settings" || row.Resource != "user_notification_setting" {
		t.Fatalf("audit = %s/%s", row.Action, row.Resource)
	}
	if row.ActorClientID == nil || *row.ActorClientID != "sast-link-web" {
		t.Fatalf("actor client = %v, want the console client recorded", row.ActorClientID)
	}
	var detail map[string]any
	if err := json.Unmarshal(row.Detail, &detail); err != nil {
		t.Fatalf("detail: %v", err)
	}
	// The mailbox stays out of the trail: it is the account's own verified
	// address, and the trail needs who flipped the switch, not where the mail goes.
	if detail["ticket_created"] != true || len(detail) != 1 {
		t.Fatalf("detail = %v, want only the switch", detail)
	}
}

func TestUpdateOffDeletesTheRowAndIgnoresTheMailbox(t *testing.T) {
	settings := &fakeSettings{eligible: []string{"admin@njupt.edu.cn"}}
	audit := &fakeAudit{}
	status, err := service(settings, audit).Update(context.Background(), input(false, "not-eligible@x"))
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if status.TicketCreated || status.Email != "" {
		t.Fatalf("status = %+v, want the notice off", status)
	}
	if len(settings.deleted) != 1 || settings.deleted[0] != 7 {
		t.Fatalf("deleted %v, want the caller's row", settings.deleted)
	}
	var detail map[string]any
	_ = json.Unmarshal(audit.entries[0].Detail, &detail)
	if detail["ticket_created"] != false {
		t.Fatalf("detail = %v, want ticket_created false", detail)
	}
}

// A mailbox the account has not proved it reads is refused, and nothing is
// stored. The remedy is to pick from the list, not to verify a new address.
func TestUpdateRefusesAMailboxOutsideTheList(t *testing.T) {
	settings := &fakeSettings{eligible: []string{"admin@njupt.edu.cn"}}
	audit := &fakeAudit{}
	_, err := service(settings, audit).Update(context.Background(), input(true, "someone-else@x"))
	if err == nil || !errors.Is(err, ErrEmailNotEligible) {
		t.Fatalf("err = %v, want ErrEmailNotEligible", err)
	}
	var typed *Error
	if !errors.As(err, &typed) || typed.Code != errcode.CodeBadRequest {
		t.Fatalf("err = %v, want code %d", err, errcode.CodeBadRequest)
	}
	if len(settings.saved) != 0 || len(settings.deleted) != 0 {
		t.Fatalf("stored %v deleted %v, want nothing written", settings.saved, settings.deleted)
	}
	if len(audit.entries) != 1 || *audit.entries[0].Success {
		t.Fatalf("audit rows = %+v, want one failed row", audit.entries)
	}
}

func TestUpdateWithABlankMailboxIsRefused(t *testing.T) {
	settings := &fakeSettings{eligible: []string{"admin@njupt.edu.cn"}}
	if _, err := service(settings, &fakeAudit{}).Update(context.Background(), input(true, "   ")); !errors.Is(err, ErrEmailNotEligible) {
		t.Fatalf("err = %v, want ErrEmailNotEligible", err)
	}
}

func TestStatusFailsWhenTheListCannotBeRead(t *testing.T) {
	settings := &fakeSettings{listErr: errors.New("db down")}
	if _, err := service(settings, &fakeAudit{}).Status(context.Background(), 7); !errors.Is(err, ErrInternal) {
		t.Fatalf("err = %v, want ErrInternal", err)
	}
}
