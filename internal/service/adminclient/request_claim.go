package adminclient

import (
	"context"
	"errors"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
)

// ClaimRequestInput identifies the claim: the request and the authenticated
// applicant, who must be its requester.
type ClaimRequestInput struct {
	RequestID     int64
	RequesterID   int64
	ActorClientID string
	ClientIP      string
	UserAgent     string
}

// ClaimSecret generates the approved confidential client's secret and returns it
// exactly once: approval left the client inactive and without a hash, and this
// transaction writes the hash, activates the client and stamps the claim. The
// plaintext is generated here and returned, never persisted — a second claim
// answers ErrRequestReviewed, and changing the secret afterwards is a rotation
// on the owner surface.
func (s RequestService) ClaimSecret(ctx context.Context, input ClaimRequestInput) (*ClaimResult, error) {
	if s.Requests == nil {
		return nil, newError(ErrInternal, "申请仓储未配置", nil)
	}
	if input.RequestID <= 0 {
		return nil, newError(ErrRequestNotFound, ErrRequestNotFound.Message, nil)
	}
	current, err := s.Requests.GetOwnedByRequester(ctx, input.RequestID, input.RequesterID)
	if errors.Is(err, repository.ErrNotFound) || errors.Is(err, repository.ErrInvalidArgument) {
		s.auditClaim(ctx, input, nil, false, ErrNotFound.Code)
		return nil, newError(ErrRequestNotFound, ErrRequestNotFound.Message, nil)
	}
	if err != nil {
		s.auditClaim(ctx, input, nil, false, ErrInternal.Code)
		return nil, newError(ErrInternal, "查询申请失败", err)
	}
	if current.Status != model.OAuthClientRequestStatusApproved || current.ClaimedAt != nil || current.ClientType != model.ClientTypeThirdParty {
		// Not approved yet, already claimed, or a public client that never had a
		// secret to claim: the same answer for all three, since the applicant's
		// next step is the same — look at the request's state.
		s.auditClaim(ctx, input, current, false, ErrRequestReviewed.Code)
		return nil, newError(ErrRequestReviewed, "该申请没有可领取的密钥", nil)
	}
	if current.CreatedClientPK == nil {
		s.auditClaim(ctx, input, current, false, ErrRequestReviewed.Code)
		return nil, newError(ErrRequestReviewed, "该申请批准的客户端已被删除，没有可领取的密钥", nil)
	}
	// A console session only, like every owner-surface mutation: a user-scoped
	// token acting for the applicant must not be able to take the one-time
	// plaintext and leave the applicant with nothing.
	consoleCheck := Service{ProtectedClientID: s.ProtectedClientID}
	if !consoleCheck.actorIsConsole(input.ActorClientID) {
		s.auditClaim(ctx, input, current, false, ErrProtectedClient.Code)
		return nil, newError(ErrProtectedClient, "领取密钥需通过控制台会话完成", nil)
	}
	secret, hash, err := s.Secrets.NewClientSecret()
	if err != nil {
		s.auditClaim(ctx, input, current, false, ErrInternal.Code)
		return nil, newError(ErrInternal, "生成 client_secret 失败", err)
	}
	client, err := s.Requests.ClaimSecret(ctx, input.RequestID, input.RequesterID, s.now(), hash)
	if err != nil {
		s.auditClaim(ctx, input, current, false, claimErrorCode(err))
		return nil, claimError(err)
	}
	s.auditClaim(ctx, input, current, true, 0)
	return &ClaimResult{ClientID: client.ClientID, ClientSecret: secret}, nil
}

func claimError(err error) error {
	switch {
	case errors.Is(err, repository.ErrNotFound), errors.Is(err, repository.ErrInvalidArgument):
		return newError(ErrRequestNotFound, ErrRequestNotFound.Message, nil)
	case errors.Is(err, repository.ErrStateConflict):
		return newError(ErrRequestReviewed, ErrRequestReviewed.Message, nil)
	case errors.Is(err, repository.ErrSecretAlreadyClaimed):
		return newError(ErrSecretAlreadyClaimed, ErrSecretAlreadyClaimed.Message, nil)
	default:
		return newError(ErrInternal, "领取密钥失败", err)
	}
}

func claimErrorCode(err error) int {
	var typed *Error
	if errors.As(err, &typed) {
		return typed.Code
	}
	return ErrInternal.Code
}
