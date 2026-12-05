package mailer

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/metrics"
)

// displayLocation is the zone timestamps are rendered in. Fixed rather than
// the process's local zone, so a container running UTC does not put a time in
// an email that reads as eight hours off to its reader.
var displayLocation = time.FixedZone("CST", 8*60*60)

// formatDisplayTime renders a timestamp for the mail body in displayLocation.
func formatDisplayTime(t time.Time) string {
	return t.In(displayLocation).Format("2006-01-02 15:04")
}

// TicketCreated is a new ticket in the 工单 queue, as the administrators who
// subscribed to the notice are told. It carries what tells the ticket apart
// and nothing the submitter did not already volunteer to the console: the
// name, the one identifier the kind is filed under, and no contact details.
type TicketCreated struct {
	// Kind is the ticket kind as the queue labels it: 校友建号 or 应用申请.
	Kind string
	// Applicant is who is asking.
	Applicant string
	// DetailLabel names the kind's identifier: 学号 for an account request,
	// 客户端名称 for a registration request.
	DetailLabel string
	// Detail is that identifier.
	Detail string
	// SubmittedAt is when the ticket landed.
	SubmittedAt time.Time
	// QueueURL is the console page the ticket is reviewed from.
	QueueURL string
}

// SendTicketCreated delivers the new-ticket notice to one administrator. The
// caller sends once per recipient rather than listing them together, so the
// subscribers' addresses are not shown to each other and one refused mailbox
// does not cost the others their notice.
func (m *Mailer) SendTicketCreated(ctx context.Context, to string, ticket TicketCreated) error {
	if strings.TrimSpace(to) == "" {
		return fmt.Errorf("mailer: recipient is required")
	}
	if strings.TrimSpace(ticket.Kind) == "" || strings.TrimSpace(ticket.Applicant) == "" {
		return fmt.Errorf("mailer: ticket kind and applicant are required")
	}
	if strings.TrimSpace(ticket.QueueURL) == "" {
		// The link is the notice's only instruction; without it the mail says
		// "there is a ticket" and leaves the reader to find the console.
		return fmt.Errorf("mailer: queue url is required for a ticket notice")
	}

	subject := "SAST Link 新工单：" + ticket.Kind
	data := ticketCreatedData{
		layoutData: layoutData{
			Subject: subject,
			Title:   "新工单：" + ticket.Kind,
			Year:    time.Now().Year(),
		},
		Kind:        ticket.Kind,
		Applicant:   ticket.Applicant,
		DetailLabel: ticket.DetailLabel,
		Detail:      ticket.Detail,
		SubmittedAt: formatDisplayTime(ticket.SubmittedAt),
		QueueURL:    ticket.QueueURL,
	}
	htmlBody, err := renderTicketCreatedHTML(data)
	if err != nil {
		return fmt.Errorf("render ticket created html: %w", err)
	}
	return m.send(ctx, []string{to}, subject, renderTicketCreatedText(data), htmlBody, metrics.SMTPSendTicketCreated)
}
