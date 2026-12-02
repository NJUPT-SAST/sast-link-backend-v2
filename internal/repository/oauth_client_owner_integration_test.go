package repository_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
)

// Owner scoping is enforced where the row is locked, not on the read before it:
// a write carrying an owner that no longer matches answers not found, and the
// owner-scoped reads never resolve a row owned by someone else.
func TestOAuthClientOwnerScoping(t *testing.T) {
	database := setupDatabase(t)
	clients := repository.NewOAuthClient(database)
	users := repository.NewUser(database)
	ctx := context.Background()

	owner := createUserWithProfile(t, users, "owner@njupt.edu.cn")
	other := createUserWithProfile(t, users, "other@njupt.edu.cn")
	ownerID, otherID := owner.ID, other.ID

	owned := createOAuthClient(t, database)
	owned.OwnerUserID = &ownerID
	if err := database.Save(owned).Error; err != nil {
		t.Fatalf("set owner: %v", err)
	}
	unowned := createOAuthClientNamed(t, database, "unowned-client")
	// The trigger bumped updated_at on the owner write; the version the writes
	// must carry is the row's current one.
	owned, err := clients.FindByID(ctx, owned.ID)
	if err != nil {
		t.Fatalf("reload owned: %v", err)
	}
	unowned, err = clients.FindByID(ctx, unowned.ID)
	if err != nil {
		t.Fatalf("reload unowned: %v", err)
	}

	if got, err := clients.ListByOwner(ctx, ownerID); err != nil || len(got) != 1 || got[0].ID != owned.ID {
		t.Fatalf("ListByOwner(owner) = %v, %v; want exactly the owned row", got, err)
	}
	if got, err := clients.ListByOwner(ctx, otherID); err != nil || len(got) != 0 {
		t.Fatalf("ListByOwner(other) = %v, %v; want none", got, err)
	}
	if _, err := clients.ListByOwner(ctx, 0); !errors.Is(err, repository.ErrInvalidArgument) {
		t.Fatalf("ListByOwner(0) error = %v, want ErrInvalidArgument", err)
	}

	if got, err := clients.FindOwnedByID(ctx, owned.ID, ownerID); err != nil || got.ID != owned.ID {
		t.Fatalf("FindOwnedByID(owner) = %v, %v", got, err)
	}
	if _, err := clients.FindOwnedByID(ctx, owned.ID, otherID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("FindOwnedByID(other) error = %v, want ErrNotFound", err)
	}
	if _, err := clients.FindOwnedByID(ctx, unowned.ID, ownerID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("FindOwnedByID(unowned) error = %v, want ErrNotFound", err)
	}

	// Writes: the owner constraint rides into the locking transaction.
	now := time.Now().UTC()
	if _, _, err := clients.UpdateAndRevoke(ctx, owned.ID, &otherID,
		map[string]any{"client_name": "hijacked"}, false, now, owned.UpdatedAt); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("UpdateAndRevoke(foreign owner) error = %v, want ErrNotFound", err)
	}
	if _, _, err := clients.UpdateAndRevoke(ctx, owned.ID, &ownerID,
		map[string]any{"client_name": "renamed"}, false, now, owned.UpdatedAt); err != nil {
		t.Fatalf("UpdateAndRevoke(owner) error = %v", err)
	}
	// An unowned row is reachable only without the constraint, like the console does.
	if _, _, err := clients.UpdateAndRevoke(ctx, unowned.ID, &ownerID,
		map[string]any{"client_name": "x"}, false, now, unowned.UpdatedAt); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("UpdateAndRevoke(unowned with owner) error = %v, want ErrNotFound", err)
	}

	if _, _, err := clients.DeleteAndRevoke(ctx, owned.ID, &otherID, now); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("DeleteAndRevoke(foreign owner) error = %v, want ErrNotFound", err)
	}
	if _, err := clients.FindByID(ctx, owned.ID); err != nil {
		t.Fatalf("the refused delete removed the row: %v", err)
	}
	if _, _, err := clients.DeleteAndRevoke(ctx, owned.ID, &ownerID, now); err != nil {
		t.Fatalf("DeleteAndRevoke(owner) error = %v", err)
	}
	if _, err := clients.FindByID(ctx, owned.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("FindByID after delete error = %v, want ErrNotFound", err)
	}
}

// The owner reference survives the owner's account only as long as the account
// does: purging the user clears it (SET NULL), the client keeps serving.
func TestOAuthClientOwnerIsClearedWhenUserIsDeleted(t *testing.T) {
	database := setupDatabase(t)
	users := repository.NewUser(database)
	ctx := context.Background()

	owner := createUserWithProfile(t, users, "purged-owner@njupt.edu.cn")
	client := createOAuthClient(t, database)
	client.OwnerUserID = &owner.ID
	if err := database.Save(client).Error; err != nil {
		t.Fatalf("set owner: %v", err)
	}
	if err := database.Unscoped().Delete(&model.User{}, owner.ID).Error; err != nil {
		t.Fatalf("delete owner: %v", err)
	}
	reloaded, err := repository.NewOAuthClient(database).FindByID(ctx, client.ID)
	if err != nil {
		t.Fatalf("FindByID error = %v", err)
	}
	if reloaded.OwnerUserID != nil {
		t.Fatalf("OwnerUserID = %d, want NULL after the owner's purge", *reloaded.OwnerUserID)
	}
}
