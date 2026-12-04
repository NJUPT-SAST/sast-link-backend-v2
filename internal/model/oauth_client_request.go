package model

import "time"

// OAuthClientRequestStatus is the review state of a client registration request.
// TEXT in the schema with a CHECK (V026) rather than an enum type, for the reason
// V013 gave alumni_requests.intent; the rules live here.
type OAuthClientRequestStatus string

const (
	OAuthClientRequestStatusPending  OAuthClientRequestStatus = "pending"
	OAuthClientRequestStatusApproved OAuthClientRequestStatus = "approved"
	OAuthClientRequestStatusRejected OAuthClientRequestStatus = "rejected"
)

// Valid reports whether s is one of the three defined statuses, so an
// undefined value fails as a 400 naming the parameter.
func (s OAuthClientRequestStatus) Valid() bool {
	switch s {
	case OAuthClientRequestStatusPending, OAuthClientRequestStatusApproved, OAuthClientRequestStatusRejected:
		return true
	default:
		return false
	}
}

// OAuthClientRequest persists one client registration request: the validated
// snapshot of what the applicant asked for, the verdict, and the client approval
// created. Owned by the applicant (requester_user_id cascades), reviewed by an
// administrator.
type OAuthClientRequest struct {
	ID           int64
	RequesterID  int64 `gorm:"column:requester_user_id"`
	ClientName   string
	Description  string
	ClientType   ClientType               `gorm:"type:client_enum;not null"`
	RedirectURIs StringArray              `gorm:"type:text[]"`
	GrantTypes   StringArray              `gorm:"type:text[]"`
	Scopes       StringArray              `gorm:"type:text[]"`
	Status       OAuthClientRequestStatus `gorm:"not null;default:'pending'"`
	RejectReason string
	// CreatedClientPK is the registration approval created. NULL before approval
	// and after that client is deleted, since the FK is ON DELETE SET NULL.
	CreatedClientPK *int64
	// ClaimedAt is when the applicant generated and received the confidential
	// client's secret (approval creates a third_party client inactive and without
	// one). NULL for pending, rejected and first_party requests.
	ClaimedAt  *time.Time
	ReviewedBy *int64
	ReviewedAt *time.Time
	// NotifiedAt is when the SMTP server accepted the result email (V028); NULL
	// until then, including for a pending request. The console's backlog filter
	// and the restart requeue sweep both read it.
	NotifiedAt *time.Time
	// NotifyAttempts counts sends attempted, incremented before each one so a
	// process killed mid-send leaves the attempt on record.
	NotifyAttempts int
	// ClientIP is kept for abuse tracing and rate-limit forensics and is never
	// returned in a response.
	ClientIP  string `gorm:"column:client_ip"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

// TableName returns the exact V026 table name for OAuthClientRequest.
func (OAuthClientRequest) TableName() string {
	return "oauth_client_requests"
}
