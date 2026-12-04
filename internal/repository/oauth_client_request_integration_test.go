package repository_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
)

// approvedClientRow is the registration an approval would insert: inactive and
// without a secret, owned by the applicant.
func approvedClientRow(owner int64) *model.OAuthClient {
	inactive := false
	clientID := "approved-" + time.Now().Format("150405.000000000")
	return &model.OAuthClient{
		ClientID:     clientID,
		ClientName:   "Events",
		ClientType:   model.ClientTypeThirdParty,
		RedirectURIs: model.StringArray{"https://events.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"},
		Scopes:       model.StringArray{"openid"},
		IsActive:     &inactive,
		OwnerUserID:  &owner,
	}
}

// The verdict transactions are one-shot behind the row lock, the applicant's
// eligibility is re-read inside the approval transaction, and the claim writes
// the secret, activates the client and stamps the request together.
func TestOAuthClientRequestLifecycle(t *testing.T) {
	database := setupDatabase(t)
	requests := repository.NewOAuthClientRequest(database)
	clients := repository.NewOAuthClient(database)
	users := repository.NewUser(database)
	ctx := context.Background()
	roles := []model.UserRole{model.UserRoleLecturer, model.UserRoleManager, model.UserRoleAdmin}

	applicant := createUserWithProfile(t, users, "applicant@njupt.edu.cn")
	// The fixture user is a freshman; an applicant must hold an owner role.
	if err := database.Model(&model.User{}).Where("id = ?", applicant.ID).Update("role", model.UserRoleLecturer).Error; err != nil {
		t.Fatalf("promote applicant: %v", err)
	}
	demoted := createUserWithProfile(t, users, "demoted@njupt.edu.cn")
	if err := database.Model(&model.User{}).Where("id = ?", demoted.ID).Update("role", model.UserRoleLecturer).Error; err != nil {
		t.Fatalf("promote demoted: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)

	// --- approval ---
	pending := &model.OAuthClientRequest{
		RequesterID: applicant.ID, ClientName: "Events", ClientType: model.ClientTypeThirdParty,
		RedirectURIs: model.StringArray{"https://events.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"}, Scopes: model.StringArray{"openid"},
		Status: model.OAuthClientRequestStatusPending,
	}
	if err := requests.Create(ctx, pending); err != nil {
		t.Fatalf("create request: %v", err)
	}
	client := approvedClientRow(applicant.ID)
	approved, approveErr := requests.ApproveRequest(ctx, repository.ApproveRequestParams{
		RequestID: pending.ID, ReviewerID: 1, Now: now, Client: client, OwnerRoles: roles,
	})
	if approveErr != nil {
		t.Fatalf("ApproveRequest() error = %v", approveErr)
	}
	if approved.Status != model.OAuthClientRequestStatusApproved || approved.CreatedClientPK == nil || *approved.CreatedClientPK != client.ID {
		t.Fatalf("approved = %+v", approved)
	}
	if stored, _ := clients.FindByID(ctx, client.ID); stored.OwnerUserID == nil || *stored.OwnerUserID != applicant.ID || stored.IsActive == nil || *stored.IsActive {
		t.Fatalf("approved client = %+v, want inactive and owned by the applicant", stored)
	}
	// A second approval waits on the lock and reads the verdict.
	if _, err := requests.ApproveRequest(ctx, repository.ApproveRequestParams{
		RequestID: pending.ID, ReviewerID: 1, Now: now, Client: approvedClientRow(applicant.ID), OwnerRoles: roles,
	}); !errors.Is(err, repository.ErrStateConflict) {
		t.Fatalf("second approval error = %v, want ErrStateConflict", err)
	}
	if _, err := requests.RejectRequest(ctx, pending.ID, 1, "late", now); !errors.Is(err, repository.ErrStateConflict) {
		t.Fatalf("reject after approve error = %v, want ErrStateConflict", err)
	}
	if _, err := requests.ApproveRequest(ctx, repository.ApproveRequestParams{
		RequestID: 999999, ReviewerID: 1, Now: now, Client: approvedClientRow(applicant.ID), OwnerRoles: roles,
	}); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("unknown request error = %v, want ErrNotFound", err)
	}

	// --- an applicant who may no longer hold a client ---
	if err := database.Model(&model.User{}).Where("id = ?", demoted.ID).Update("role", model.UserRoleMember).Error; err != nil {
		t.Fatalf("demote: %v", err)
	}
	stale := &model.OAuthClientRequest{
		RequesterID: demoted.ID, ClientName: "Stale", ClientType: model.ClientTypeFirstParty,
		RedirectURIs: model.StringArray{"https://stale.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"}, Scopes: model.StringArray{"openid"},
		Status: model.OAuthClientRequestStatusPending,
	}
	if err := requests.Create(ctx, stale); err != nil {
		t.Fatalf("create stale request: %v", err)
	}
	if _, err := requests.ApproveRequest(ctx, repository.ApproveRequestParams{
		RequestID: stale.ID, ReviewerID: 1, Now: now, Client: approvedClientRow(demoted.ID), OwnerRoles: roles,
	}); !errors.Is(err, repository.ErrRequesterIneligible) {
		t.Fatalf("ineligible approval error = %v, want ErrRequesterIneligible", err)
	}
	if got, _ := requests.Get(ctx, stale.ID); got.Status != model.OAuthClientRequestStatusPending {
		t.Fatalf("ineligible approval wrote a verdict: %+v", got)
	}
	// A closed account is ineligible for the same reason.
	closed := createUserWithProfile(t, users, "closed@njupt.edu.cn")
	if err := database.Model(&model.User{}).Where("id = ?", closed.ID).
		Updates(map[string]any{"role": model.UserRoleLecturer, "state": model.UserStateDeleted}).Error; err != nil {
		t.Fatalf("close applicant: %v", err)
	}
	closedRequest := &model.OAuthClientRequest{
		RequesterID: closed.ID, ClientName: "Closed", ClientType: model.ClientTypeFirstParty,
		RedirectURIs: model.StringArray{"https://closed.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"}, Scopes: model.StringArray{"openid"},
		Status: model.OAuthClientRequestStatusPending,
	}
	if err := requests.Create(ctx, closedRequest); err != nil {
		t.Fatalf("create closed request: %v", err)
	}
	if _, err := requests.ApproveRequest(ctx, repository.ApproveRequestParams{
		RequestID: closedRequest.ID, ReviewerID: 1, Now: now, Client: approvedClientRow(closed.ID), OwnerRoles: roles,
	}); !errors.Is(err, repository.ErrRequesterIneligible) {
		t.Fatalf("closed applicant approval error = %v, want ErrRequesterIneligible", err)
	}
	// Rejection still works for it.
	rejected, rejectErr := requests.RejectRequest(ctx, stale.ID, 1, "role changed", now)
	if rejectErr != nil || rejected.Status != model.OAuthClientRequestStatusRejected || rejected.RejectReason != "role changed" {
		t.Fatalf("RejectRequest() = %+v, %v", rejected, rejectErr)
	}

	// --- claim ---
	if _, err := requests.ClaimSecret(ctx, pending.ID, demoted.ID, now, "hash"); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("foreign claim error = %v, want ErrNotFound", err)
	}
	claimed, claimErr := requests.ClaimSecret(ctx, pending.ID, applicant.ID, now, "$argon2id$claimed")
	if claimErr != nil {
		t.Fatalf("ClaimSecret() error = %v", claimErr)
	}
	if claimed.ClientSecretHash == nil || *claimed.ClientSecretHash != "$argon2id$claimed" || claimed.IsActive == nil || !*claimed.IsActive {
		t.Fatalf("claimed client = %+v", claimed)
	}
	if got, _ := requests.Get(ctx, pending.ID); got.ClaimedAt == nil || !got.ClaimedAt.Equal(now) {
		t.Fatalf("request after claim = %+v", claimed)
	}
	if _, err := requests.ClaimSecret(ctx, pending.ID, applicant.ID, now, "$argon2id$again"); !errors.Is(err, repository.ErrStateConflict) {
		t.Fatalf("second claim error = %v, want ErrStateConflict", err)
	}

	// --- listings and the pending cap ---
	mine, listErr := requests.ListByRequester(ctx, applicant.ID)
	if listErr != nil || len(mine) != 1 || mine[0].ID != pending.ID {
		t.Fatalf("ListByRequester() = %v, %v", mine, listErr)
	}
	if _, err := requests.GetOwnedByRequester(ctx, pending.ID, demoted.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("GetOwnedByRequester(foreign) error = %v, want ErrNotFound", err)
	}
	approvedStatus := model.OAuthClientRequestStatusApproved
	page, total, pageErr := requests.List(ctx, repository.OAuthClientRequestFilter{Status: &approvedStatus, Limit: 10})
	if pageErr != nil || total != 1 || len(page) != 1 {
		t.Fatalf("List(approved) = %v, %d, %v", page, total, pageErr)
	}
	if count, _ := requests.CountPendingByRequester(ctx, applicant.ID); count != 0 {
		t.Fatalf("pending for applicant = %d, want 0", count)
	}
}

// The retention sweep removes reviewed requests only; a pending one is never
// deleted however old, and an approved confidential one stays until its secret
// is claimed or its client is deleted.
func TestRetentionSweepsReviewedClientRequestsOnly(t *testing.T) {
	database := setupDatabase(t)
	requests := repository.NewOAuthClientRequest(database)
	retention := repository.NewRetention(database)
	ctx := context.Background()
	now := time.Now().UTC()

	requester := createUserWithProfile(t, repository.NewUser(database), "retained@njupt.edu.cn")
	old := now.Add(-48 * time.Hour)
	approvedStatus := model.OAuthClientRequestStatusApproved
	reviewed := &model.OAuthClientRequest{
		RequesterID: requester.ID, ClientName: "Old", ClientType: model.ClientTypeFirstParty,
		RedirectURIs: model.StringArray{"https://old.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"}, Scopes: model.StringArray{"openid"},
		Status: approvedStatus, ReviewedAt: &old, CreatedAt: old,
	}
	if err := requests.Create(ctx, reviewed); err != nil {
		t.Fatalf("create reviewed: %v", err)
	}
	stale := &model.OAuthClientRequest{
		RequesterID: requester.ID, ClientName: "Stale", ClientType: model.ClientTypeFirstParty,
		RedirectURIs: model.StringArray{"https://stale.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"}, Scopes: model.StringArray{"openid"},
		Status: model.OAuthClientRequestStatusPending, CreatedAt: old,
	}
	if err := requests.Create(ctx, stale); err != nil {
		t.Fatalf("create stale pending: %v", err)
	}
	// An approved confidential ticket nobody has claimed yet is the client's only
	// way to a secret, so it is kept like a pending one — but once its client is
	// deleted (created_client_pk cleared by the FK) there is nothing left to
	// claim and it is swept on time, as is a claimed one.
	unclaimedClient := createOAuthClient(t, database)
	unclaimed := &model.OAuthClientRequest{
		RequesterID: requester.ID, ClientName: "Unclaimed", ClientType: model.ClientTypeThirdParty,
		RedirectURIs: model.StringArray{"https://unclaimed.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"}, Scopes: model.StringArray{"openid"},
		Status: approvedStatus, ReviewedAt: &old, CreatedAt: old, CreatedClientPK: &unclaimedClient.ID,
	}
	orphaned := &model.OAuthClientRequest{
		RequesterID: requester.ID, ClientName: "Orphaned", ClientType: model.ClientTypeThirdParty,
		RedirectURIs: model.StringArray{"https://orphaned.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"}, Scopes: model.StringArray{"openid"},
		Status: approvedStatus, ReviewedAt: &old, CreatedAt: old,
	}
	claimedAt := now.Add(-47 * time.Hour)
	claimed := &model.OAuthClientRequest{
		RequesterID: requester.ID, ClientName: "Claimed", ClientType: model.ClientTypeThirdParty,
		RedirectURIs: model.StringArray{"https://claimed.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"}, Scopes: model.StringArray{"openid"},
		Status: approvedStatus, ReviewedAt: &old, CreatedAt: old, ClaimedAt: &claimedAt,
	}
	for _, row := range []*model.OAuthClientRequest{unclaimed, orphaned, claimed} {
		if err := requests.Create(ctx, row); err != nil {
			t.Fatalf("create %s: %v", row.ClientName, err)
		}
	}
	deleted, err := retention.DeleteExpiredOAuthClientRequests(ctx, now.Add(-24*time.Hour), 100)
	if err != nil || deleted != 3 {
		t.Fatalf("DeleteExpiredOAuthClientRequests() = %d, %v; want 3 (reviewed public, orphaned, claimed)", deleted, err)
	}
	if _, err := requests.Get(ctx, reviewed.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("reviewed request survived: %v", err)
	}
	for _, kept := range []int64{stale.ID, unclaimed.ID} {
		if _, err := requests.Get(ctx, kept); err != nil {
			t.Fatalf("request %d was swept: %v", kept, err)
		}
	}
}

// A purged applicant takes the requests along, approved ones included, while the
// client survives with its owner cleared.
func TestOAuthClientRequestsCascadeWithTheApplicant(t *testing.T) {
	database := setupDatabase(t)
	requests := repository.NewOAuthClientRequest(database)
	users := repository.NewUser(database)
	ctx := context.Background()

	applicant := createUserWithProfile(t, users, "purged-applicant@njupt.edu.cn")
	approvedStatus := model.OAuthClientRequestStatusApproved
	client := createOAuthClient(t, database)
	pk := client.ID
	request := &model.OAuthClientRequest{
		RequesterID: applicant.ID, ClientName: "Gone", ClientType: model.ClientTypeFirstParty,
		RedirectURIs: model.StringArray{"https://gone.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"}, Scopes: model.StringArray{"openid"},
		Status: approvedStatus, CreatedClientPK: &pk,
	}
	if err := requests.Create(ctx, request); err != nil {
		t.Fatalf("create request: %v", err)
	}
	if err := database.Unscoped().Delete(&model.User{}, applicant.ID).Error; err != nil {
		t.Fatalf("delete applicant: %v", err)
	}
	if _, err := requests.Get(ctx, request.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("request survived its applicant's purge: %v", err)
	}
	if _, err := repository.NewOAuthClient(database).FindByID(ctx, client.ID); err != nil {
		t.Fatalf("the client did not survive its applicant's purge: %v", err)
	}
}

// The verdict email's delivery state follows the alumni contract: the attempt
// counter moves before the send, the timestamp after, and the restart sweep
// lists only rows that were never attempted — with the applicant's login email
// and the client's public identifier read from the rows around the request.
func TestOAuthClientRequestNotifyState(t *testing.T) {
	database := setupDatabase(t)
	requests := repository.NewOAuthClientRequest(database)
	clients := repository.NewOAuthClient(database)
	users := repository.NewUser(database)
	ctx := context.Background()

	applicant := createUserWithProfile(t, users, "notify@njupt.edu.cn")
	if err := database.Model(&model.User{}).Where("id = ?", applicant.ID).Update("role", model.UserRoleLecturer).Error; err != nil {
		t.Fatalf("promote applicant: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	newRequest := func(name string) *model.OAuthClientRequest {
		row := &model.OAuthClientRequest{
			RequesterID: applicant.ID, ClientName: name, ClientType: model.ClientTypeThirdParty,
			RedirectURIs: model.StringArray{"https://events.example.test/cb"},
			GrantTypes:   model.StringArray{"authorization_code"}, Scopes: model.StringArray{"openid"},
			Status: model.OAuthClientRequestStatusPending,
		}
		if err := requests.Create(ctx, row); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return row
	}

	// A pending request is never a backlog candidate, whatever its counters say.
	pending := newRequest("pending")
	notified := false
	rows, total, err := requests.List(ctx, repository.OAuthClientRequestFilter{Notified: &notified, Limit: 10})
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("List(notified=false) = %d rows (%v), want the pending request counted as un-notified", total, err)
	}

	// --- an approved, unclaimed confidential request ---
	approved := newRequest("approved")
	approvedClient := approvedClientRow(applicant.ID)
	if err = clients.Create(ctx, approvedClient); err != nil {
		t.Fatalf("create client: %v", err)
	}
	if _, err = requests.ApproveRequest(ctx, repository.ApproveRequestParams{
		RequestID: approved.ID, ReviewerID: 1, Now: now, Client: approvedClient, OwnerRoles: []model.UserRole{model.UserRoleLecturer},
	}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	// --- a rejected request ---
	rejected := newRequest("rejected")
	if _, err = requests.RejectRequest(ctx, rejected.ID, 1, "请修正回调地址", now); err != nil {
		t.Fatalf("reject: %v", err)
	}

	// Both reviewed rows are backlog candidates, oldest review first, with the
	// join columns filled in.
	backlog, err := requests.ListUnnotifiedReviewed(ctx, 10, nil)
	if err != nil {
		t.Fatalf("ListUnnotifiedReviewed: %v", err)
	}
	if len(backlog) != 2 || backlog[0].ID != approved.ID || backlog[1].ID != rejected.ID {
		t.Fatalf("backlog = %+v, want the two reviewed rows in review order", ids(backlog))
	}
	first := backlog[0]
	if first.LoginEmail != "notify@njupt.edu.cn" || first.Name != applicant.Name || first.ClientID == nil || *first.ClientID != approvedClient.ClientID ||
		first.ClientType != model.ClientTypeThirdParty || first.CreatedClientPK == nil || *first.CreatedClientPK != approvedClient.ID || first.ClaimedAt != nil {
		t.Fatalf("approved backlog row = %+v, want the applicant and client joined", first)
	}
	if second := backlog[1]; second.RejectReason != "请修正回调地址" || second.Status != model.OAuthClientRequestStatusRejected || second.ClientID != nil {
		t.Fatalf("rejected backlog row = %+v", second)
	}
	// The exclusion lets a re-queuing process walk past what it already queued.
	backlog, err = requests.ListUnnotifiedReviewed(ctx, 10, []int64{approved.ID})
	if err != nil || len(backlog) != 1 || backlog[0].ID != rejected.ID {
		t.Fatalf("backlog excluding the approved row = %+v (%v)", ids(backlog), err)
	}

	// An attempted-but-unconfirmed send leaves the sweep: it is the console's to
	// resend, never a duplicate email.
	if err = requests.MarkNotifyAttempt(ctx, approved.ID); err != nil {
		t.Fatalf("MarkNotifyAttempt: %v", err)
	}
	var stored model.OAuthClientRequest
	if err = database.Where("id = ?", approved.ID).Take(&stored).Error; err != nil || stored.NotifyAttempts != 1 || stored.NotifiedAt != nil {
		t.Fatalf("after one attempt: attempts = %d notified_at = %v (%v), want 1 and NULL", stored.NotifyAttempts, stored.NotifiedAt, err)
	}
	backlog, err = requests.ListUnnotifiedReviewed(ctx, 10, nil)
	if err != nil || len(backlog) != 1 || backlog[0].ID != rejected.ID {
		t.Fatalf("backlog after an attempt = %+v (%v), want only the untouched row", ids(backlog), err)
	}

	// A confirmed send stamps the time and closes the notified=false backlog.
	if err = requests.MarkNotified(ctx, rejected.ID, now); err != nil {
		t.Fatalf("MarkNotified: %v", err)
	}
	notified = false
	_, total, err = requests.List(ctx, repository.OAuthClientRequestFilter{Notified: &notified, Limit: 10})
	if err != nil || total != 2 {
		t.Fatalf("un-notified total = %d (%v), want pending and the attempted approval", total, err)
	}
	notified = true
	rows, total, err = requests.List(ctx, repository.OAuthClientRequestFilter{Notified: &notified, Limit: 10})
	if err != nil || total != 1 || len(rows) != 1 || rows[0].ID != rejected.ID || rows[0].NotifiedAt == nil {
		t.Fatalf("notified rows = %+v total = %d (%v), want the rejected request", ids(rows), total, err)
	}
	_ = pending
}

func ids[T any](rows []T) []int64 {
	out := make([]int64, 0, len(rows))
	for _, row := range rows {
		switch v := any(row).(type) {
		case repository.UnnotifiedRequest:
			out = append(out, v.ID)
		case model.OAuthClientRequest:
			out = append(out, v.ID)
		}
	}
	return out
}
