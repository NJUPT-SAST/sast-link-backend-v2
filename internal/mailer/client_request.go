package mailer

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/metrics"
)

// OAuthClientRequestResult is the verdict on a registration request, as the
// applicant is told it.
//
// No secret field, for the reason AlumniResult has no password: the applicant
// generates the confidential client's secret themselves at the owner panel, and
// the mail only says so.
type OAuthClientRequestResult struct {
	// Name is the applicant's name, for the greeting.
	Name string
	// ClientName is what they called the integration.
	ClientName string
	// Confidential selects the credential-model copy: a confidential client has a
	// secret to generate, a public one has none.
	Confidential bool
	// Approved selects the copy.
	Approved bool
	// ClientID is the registered client's public identifier; required on an
	// approval, since it is what the applicant wires their integration with.
	ClientID string
	// SecretPending is an approval of a confidential client whose secret has not
	// been generated yet: the mail sends the applicant to the panel to generate
	// it, once.
	SecretPending bool
	// RejectReason is required when Approved is false.
	RejectReason string
	// PanelURL is the owner panel the applicant manages the client from.
	PanelURL string
	// SupportEmail is the appeal channel quoted in a rejection.
	SupportEmail string
}

// SendOAuthClientRequestResult delivers the verdict to the applicant's login
// email: an in-app applicant is a live member, so the login address is the one
// that works — the alumni flow's personal-email rule does not apply here.
func (m *Mailer) SendOAuthClientRequestResult(ctx context.Context, to string, result OAuthClientRequestResult) error {
	if strings.TrimSpace(to) == "" {
		return fmt.Errorf("mailer: recipient is required")
	}
	if !result.Approved && strings.TrimSpace(result.RejectReason) == "" {
		// The reason is the only actionable content a rejection carries.
		return fmt.Errorf("mailer: reject reason is required for a rejection")
	}
	if result.Approved {
		if strings.TrimSpace(result.ClientID) == "" {
			return fmt.Errorf("mailer: client id is required for an approval")
		}
		if strings.TrimSpace(result.PanelURL) == "" {
			// An approval whose only instruction is missing leaves the applicant
			// holding a client they cannot find.
			return fmt.Errorf("mailer: panel url is required for an approval")
		}
	}
	if !result.Approved && result.SecretPending {
		return fmt.Errorf("mailer: secret pending is only valid for an approval")
	}

	subject, title := clientRequestResultCopy(result.Approved)
	data := clientRequestResultData{
		layoutData: layoutData{
			Subject: subject,
			Title:   title,
			Year:    time.Now().Year(),
		},
		Name:          result.Name,
		ClientName:    result.ClientName,
		Confidential:  result.Confidential,
		Approved:      result.Approved,
		ClientID:      result.ClientID,
		SecretPending: result.SecretPending,
		RejectReason:  result.RejectReason,
		PanelURL:      result.PanelURL,
		SupportEmail:  result.SupportEmail,
	}
	htmlBody, err := renderClientRequestResultHTML(data)
	if err != nil {
		return fmt.Errorf("render client request result html: %w", err)
	}
	return m.send(ctx, []string{to}, subject, renderClientRequestResultText(data), htmlBody, metrics.SMTPSendClientRequest)
}

// clientRequestResultCopy returns the subject and the in-mail heading.
func clientRequestResultCopy(approved bool) (string, string) {
	if approved {
		return "SAST Link 应用申请已通过", "应用申请已通过"
	}
	return "SAST Link 应用申请未通过", "应用申请未通过"
}
