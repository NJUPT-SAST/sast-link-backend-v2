package clientrequesthandler

import (
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/adminclient"
)

// requestDTO is one request as both surfaces report it. The reviewer sees the
// same shape plus the applicant's id; client_ip is never here.
type requestDTO struct {
	ID            int64      `json:"id"`
	RequesterID   int64      `json:"requester_user_id"`
	ClientName    string     `json:"client_name"`
	Description   string     `json:"description"`
	ClientType    string     `json:"client_type"`
	RedirectURIs  []string   `json:"redirect_uris"`
	GrantTypes    []string   `json:"grant_types"`
	Scopes        []string   `json:"scopes"`
	Status        string     `json:"status"`
	RejectReason  string     `json:"reject_reason"`
	ClientID      *string    `json:"client_id"`
	SecretPending bool       `json:"secret_pending"`
	ReviewedAt    *time.Time `json:"reviewed_at"`
	// NotifiedAt and NotifyAttempts are the verdict email's delivery state: the
	// counter moves before each send, the timestamp only once the SMTP server
	// accepted it.
	NotifiedAt     *time.Time `json:"notified_at"`
	NotifyAttempts int        `json:"notify_attempts"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// verdictResponse is a reviewed request plus whether its verdict email made it
// into the queue. The request's fields stay at the top level, where the client
// already reads them.
type verdictResponse struct {
	requestDTO
	NotifyEnqueued bool `json:"notify_enqueued"`
}

// notifyResponse is the outcome of a resend.
type notifyResponse struct {
	NotifyEnqueued bool `json:"notify_enqueued"`
}

type requestListResponse struct {
	Requests []requestDTO `json:"requests"`
}

type requestPageResponse struct {
	requestListResponse
	Total    int64 `json:"total"`
	Page     int   `json:"page"`
	PageSize int   `json:"page_size"`
}

// claimResponse is the applicant's one-time secret.
type claimResponse struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

func mapRequest(request adminclient.Request) requestDTO {
	return requestDTO{
		ID:             request.ID,
		RequesterID:    request.RequesterID,
		ClientName:     request.ClientName,
		Description:    request.Description,
		ClientType:     string(request.ClientType),
		RedirectURIs:   nonNil(request.RedirectURIs),
		GrantTypes:     nonNil(request.GrantTypes),
		Scopes:         nonNil(request.Scopes),
		Status:         string(request.Status),
		RejectReason:   request.RejectReason,
		ClientID:       request.ClientID,
		SecretPending:  request.SecretPending,
		ReviewedAt:     request.ReviewedAt,
		NotifiedAt:     request.NotifiedAt,
		NotifyAttempts: request.NotifyAttempts,
		CreatedAt:      request.CreatedAt,
		UpdatedAt:      request.UpdatedAt,
	}
}

func mapRequests(requests []adminclient.Request) []requestDTO {
	dtos := make([]requestDTO, 0, len(requests))
	for _, request := range requests {
		dtos = append(dtos, mapRequest(request))
	}
	return dtos
}

// nonNil keeps an empty array from serializing as null.
func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
