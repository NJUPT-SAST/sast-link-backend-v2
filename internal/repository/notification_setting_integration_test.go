package repository_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
)

func TestNotificationSettingRepository(t *testing.T) {
	database := setupDatabase(t)
	settings := repository.NewNotificationSetting(database)
	users := repository.NewUser(database)
	identities := repository.NewIdentity(database)
	ctx := context.Background()

	t.Run("SaveReplacesTheMailboxOfAnExistingRow", func(t *testing.T) {
		var err error
		user := createUserWithProfile(t, users, "save@njupt.edu.cn")
		first := time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)
		if err = settings.Save(ctx, &model.UserNotificationSetting{UserID: user.ID, Email: "save@njupt.edu.cn"}, first); err != nil {
			t.Fatalf("Save() first error = %v", err)
		}
		found, findErr := settings.FindByUserID(ctx, user.ID)
		if findErr != nil || found == nil || found.Email != "save@njupt.edu.cn" || !found.UpdatedAt.Equal(first) {
			t.Fatalf("FindByUserID() = (%+v, %v), want the first mailbox at %v", found, findErr, first)
		}
		second := first.Add(time.Hour)
		if err = settings.Save(ctx, &model.UserNotificationSetting{UserID: user.ID, Email: "save@qq.com"}, second); err != nil {
			t.Fatalf("Save() second error = %v", err)
		}
		found, findErr = settings.FindByUserID(ctx, user.ID)
		if findErr != nil || found == nil || found.Email != "save@qq.com" || !found.UpdatedAt.Equal(second) {
			t.Fatalf("FindByUserID() = (%+v, %v), want the replaced mailbox at %v", found, findErr, second)
		}
		var count int64
		if err = database.Model(&model.UserNotificationSetting{}).Where("user_id = ?", user.ID).Count(&count).Error; err != nil || count != 1 {
			t.Fatalf("rows = %d (%v), want the upsert to keep one row", count, err)
		}
	})

	t.Run("AbsentIsNilAndDeleteIsIdempotent", func(t *testing.T) {
		var err error
		user := createUserWithProfile(t, users, "absent@njupt.edu.cn")
		found, findErr := settings.FindByUserID(ctx, user.ID)
		if findErr != nil || found != nil {
			t.Fatalf("FindByUserID() = (%+v, %v), want nil without an error", found, findErr)
		}
		if err = settings.Delete(ctx, user.ID); err != nil {
			t.Fatalf("Delete() of an absent row error = %v", err)
		}
		if err = settings.Save(ctx, &model.UserNotificationSetting{UserID: user.ID, Email: "absent@njupt.edu.cn"}, time.Now()); err != nil {
			t.Fatalf("Save() error = %v", err)
		}
		if err = settings.Delete(ctx, user.ID); err != nil {
			t.Fatalf("Delete() error = %v", err)
		}
		found, findErr = settings.FindByUserID(ctx, user.ID)
		if findErr != nil || found != nil {
			t.Fatalf("FindByUserID() after delete = (%+v, %v), want nil", found, findErr)
		}
	})

	// The login email leads and the bound addresses follow in binding order; an
	// account with nothing bound still has its one eligible mailbox.
	t.Run("EligibleEmailsListsLoginFirstThenBindings", func(t *testing.T) {
		plain := createUserWithProfile(t, users, "plain@njupt.edu.cn")
		eligible, err := settings.EligibleEmails(ctx, plain.ID)
		if err != nil || len(eligible) != 1 || eligible[0] != "plain@njupt.edu.cn" {
			t.Fatalf("EligibleEmails() = %v, %v, want the login email alone", eligible, err)
		}
		bound := createUserWithProfile(t, users, "bound@njupt.edu.cn")
		for _, address := range []string{"second@qq.com", "first@qq.com"} {
			identity := &model.Identity{UserID: bound.ID, Provider: model.LoginMethodOtherMail, ProviderID: address}
			if createErr := identities.CreateWithinLimit(ctx, identity, 2); createErr != nil {
				t.Fatalf("CreateWithinLimit(%q) error = %v", address, createErr)
			}
		}
		eligible, err = settings.EligibleEmails(ctx, bound.ID)
		if err != nil || len(eligible) != 3 || eligible[0] != "bound@njupt.edu.cn" || eligible[1] != "second@qq.com" || eligible[2] != "first@qq.com" {
			t.Fatalf("EligibleEmails() = %v, %v, want login then bindings in id order", eligible, err)
		}
		if _, err = settings.EligibleEmails(ctx, 999_999); !errors.Is(err, repository.ErrNotFound) {
			t.Fatalf("EligibleEmails(absent) error = %v, want ErrNotFound", err)
		}
	})

	// Who receives the notice is this feature's one security predicate: a live
	// administrator at a mailbox the account still owns, nobody else.
	t.Run("RecipientsAreLiveAdministratorsAtAMailboxTheyStillOwn", func(t *testing.T) {
		live := createUserWithProfile(t, users, "live@njupt.edu.cn")
		demoted := createUserWithProfile(t, users, "demoted@njupt.edu.cn")
		closed := createUserWithProfile(t, users, "closed@njupt.edu.cn")
		unbound := createUserWithProfile(t, users, "unbound@njupt.edu.cn")
		for _, user := range []*model.User{live, demoted, closed, unbound} {
			if err := database.Model(&model.User{}).Where("id = ?", user.ID).Update("role", model.UserRoleAdmin).Error; err != nil {
				t.Fatalf("promote %d error = %v", user.ID, err)
			}
		}
		now := time.Now()
		rows := []*model.UserNotificationSetting{
			{UserID: live.ID, Email: "live@njupt.edu.cn"},
			{UserID: demoted.ID, Email: "demoted@njupt.edu.cn"},
			{UserID: closed.ID, Email: "closed@njupt.edu.cn"},
			// Subscribed at an other_mail that is not bound.
			{UserID: unbound.ID, Email: "unbound@qq.com"},
		}
		for _, row := range rows {
			if err := settings.Save(ctx, row, now); err != nil {
				t.Fatalf("Save(%d) error = %v", row.UserID, err)
			}
		}
		if err := database.Model(&model.User{}).Where("id = ?", demoted.ID).Update("role", model.UserRoleMember).Error; err != nil {
			t.Fatalf("demote error = %v", err)
		}
		if err := database.Model(&model.User{}).Where("id = ?", closed.ID).Update("state", model.UserStateDeleted).Error; err != nil {
			t.Fatalf("close error = %v", err)
		}
		recipients, err := settings.ListTicketCreatedRecipients(ctx)
		if err != nil {
			t.Fatalf("ListTicketCreatedRecipients() error = %v", err)
		}
		if len(recipients) != 1 || recipients[0] != "live@njupt.edu.cn" {
			t.Fatalf("recipients = %v, want only the live administrator", recipients)
		}

		// Binding the address makes it eligible again: the binding is what proves
		// the account reads it.
		identity := &model.Identity{UserID: unbound.ID, Provider: model.LoginMethodOtherMail, ProviderID: "unbound@qq.com"}
		if err = identities.CreateWithinLimit(ctx, identity, 2); err != nil {
			t.Fatalf("CreateWithinLimit() error = %v", err)
		}
		recipients, err = settings.ListTicketCreatedRecipients(ctx)
		if err != nil {
			t.Fatalf("ListTicketCreatedRecipients() error = %v", err)
		}
		if len(recipients) != 2 || recipients[0] != "live@njupt.edu.cn" || recipients[1] != "unbound@qq.com" {
			t.Fatalf("recipients = %v, want the live administrator then the newly bound one in user order", recipients)
		}
	})

	t.Run("TheRowDiesWithTheAccount", func(t *testing.T) {
		user := createUserWithProfile(t, users, "cascade@njupt.edu.cn")
		if err := settings.Save(ctx, &model.UserNotificationSetting{UserID: user.ID, Email: "cascade@njupt.edu.cn"}, time.Now()); err != nil {
			t.Fatalf("Save() error = %v", err)
		}
		if err := database.Unscoped().Where("id = ?", user.ID).Delete(&model.User{}).Error; err != nil {
			t.Fatalf("delete user error = %v", err)
		}
		var count int64
		if err := database.Model(&model.UserNotificationSetting{}).Where("user_id = ?", user.ID).Count(&count).Error; err != nil || count != 0 {
			t.Fatalf("rows after the account is gone = %d (%v), want the cascade", count, err)
		}
	})
}
