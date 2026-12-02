package model

import "time"

// OAuthClient persists a registered OAuth client.
type OAuthClient struct {
	ID               int64
	ClientID         string
	ClientSecretHash *string `gorm:"column:client_secret" json:"-"`
	ClientName       string
	ClientType       ClientType  `gorm:"type:client_enum;not null"`
	RedirectURIs     StringArray `gorm:"type:text[]"`
	GrantTypes       StringArray `gorm:"type:text[]"`
	Scopes           StringArray `gorm:"type:text[];default:(-)"`
	IsActive         *bool       `gorm:"default:(-)"`
	// OwnerUserID is the member responsible for the registration, NULL for the
	// built-in client and for registrations that predate ownership (V025). The
	// owner surface is scoped by it, so it is written only by the console create
	// and update paths, never by the owner.
	OwnerUserID *int64 `gorm:"column:owner_user_id"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// TableName returns the exact V001 table name for OAuthClient.
func (OAuthClient) TableName() string {
	return "oauth_clients"
}

// OAuthAuthorization persists a single-use OAuth authorization code.
type OAuthAuthorization struct {
	ID                  int64
	Code                string `json:"-"`
	ClientID            int64
	UserID              int64
	RedirectURI         *string     `gorm:"column:redirect_uri"`
	Scopes              StringArray `gorm:"type:text[]"`
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               *string
	IsUsed              bool
	FamilyID            *string `gorm:"column:family_id"`
	ExpiresAt           time.Time
	CreatedAt           time.Time
}

// TableName returns the exact V001 table name for OAuthAuthorization.
func (OAuthAuthorization) TableName() string {
	return "oauth_authorizations"
}

// OAuthGrant records that a user authorized one application via the consent
// screen. One row per user-client pair (V009), upserted on each consent and
// deleted on revocation. Unlike OAuthAuthorization it is long-lived: the
// retention worker never sweeps it.
type OAuthGrant struct {
	UserID    int64
	ClientID  int64
	Scopes    StringArray `gorm:"type:text[]"`
	GrantedAt time.Time
}

// TableName returns the exact V009 table name for OAuthGrant.
func (OAuthGrant) TableName() string {
	return "oauth_grants"
}

// OAuthAccessToken persists access-token metadata.
type OAuthAccessToken struct {
	ID        int64
	TokenID   string
	ClientID  int64
	UserID    int64
	FamilyID  *string     `gorm:"column:family_id"`
	Scopes    StringArray `gorm:"type:text[]"`
	RevokedAt *time.Time
	ExpiresAt time.Time
	CreatedAt time.Time
}

// TableName returns the exact V001 table name for OAuthAccessToken.
func (OAuthAccessToken) TableName() string {
	return "oauth_access_tokens"
}

// OAuthRefreshToken persists a rotated opaque refresh-token hash.
type OAuthRefreshToken struct {
	ID            int64
	TokenHash     string `json:"-"`
	FamilyID      string
	Sequence      int
	ClientID      int64
	UserID        int64
	Scopes        StringArray `gorm:"type:text[]"`
	RevokedAt     *time.Time
	RevokedReason *string
	ExpiresAt     time.Time
	CreatedAt     time.Time
}

// TableName returns the exact V001 table name for OAuthRefreshToken.
func (OAuthRefreshToken) TableName() string {
	return "oauth_refresh_tokens"
}

// BlacklistEntry identifies a revoked JWT and the absolute time at which it expires.
// It deliberately contains no token secret.
type BlacklistEntry struct {
	TokenID   string
	ExpiresAt time.Time
}

// TokenBlacklistOutbox persists a revocation delivery until Redis acknowledges it.
type TokenBlacklistOutbox struct {
	ID             int64
	TokenID        string
	ExpiresAt      time.Time
	NextDeliveryAt time.Time
	AttemptCount   int
	LastAttemptAt  *time.Time
	LastError      *string
	ClaimToken     *string
	ClaimedUntil   *time.Time
	CreatedAt      time.Time
}

// TableName returns the exact V004 table name for TokenBlacklistOutbox.
func (TokenBlacklistOutbox) TableName() string {
	return "token_blacklist_outbox"
}
