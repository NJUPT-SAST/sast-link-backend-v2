package mailer

import (
	"context"
	"strings"
	"testing"
	"time"
)

func ticketData() ticketCreatedData {
	return ticketCreatedData{
		layoutData: layoutData{
			Subject: "SAST Link 新工单：校友建号",
			Title:   "新工单：校友建号",
			Year:    2026,
		},
		Kind:        "校友建号",
		Applicant:   "张三",
		DetailLabel: "学号",
		Detail:      "B24040525",
		SubmittedAt: "2026-12-04 14:05",
		QueueURL:    "https://link.sast.fun/admin/requests",
	}
}

// The notice must let a reader decide whether to open the console right now:
// the kind, who is asking, the identifier the kind is filed under, and the way
// in. It must not carry anything the console would not show on the queue card.
func TestRenderTicketCreatedHTML(t *testing.T) {
	html, err := renderTicketCreatedHTML(ticketData())
	if err != nil {
		t.Fatalf("renderTicketCreatedHTML: %v", err)
	}
	for _, want := range []string{
		"<title>SAST Link 新工单：校友建号</title>",
		"校友建号有一条新工单等待处理",
		"张三",
		"学号：B24040525",
		"提交时间：2026-12-04 14:05",
		`href="https://link.sast.fun/admin/requests"`,
		"打开工单队列",
		// The way out is in the mail itself: a subscriber who no longer wants
		// the notice should not have to guess where the switch is.
		"设置 → 通知",
		"© 2026 NJUPT SAST",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("ticket html missing %q", want)
		}
	}
}

func TestRenderTicketCreatedText(t *testing.T) {
	text := renderTicketCreatedText(ticketData())
	for _, want := range []string{"校友建号有一条新工单等待处理", "申请人：张三", "学号：B24040525", "https://link.sast.fun/admin/requests"} {
		if !strings.Contains(text, want) {
			t.Errorf("ticket text missing %q", want)
		}
	}
}

// The one actionable instruction is the queue link; a notice without it tells
// the reader a ticket exists and leaves them to find the console.
func TestSendTicketCreatedRefusesAMissingQueueURL(t *testing.T) {
	mailer := New(Config{Host: "smtp.test", Port: 587, From: "link@sast.fun"})
	err := mailer.SendTicketCreated(context.Background(), "admin@njupt.edu.cn", TicketCreated{
		Kind: "校友建号", Applicant: "张三", SubmittedAt: time.Now(),
	})
	if err == nil || !strings.Contains(err.Error(), "queue url is required") {
		t.Fatalf("error = %v, want the missing link refused", err)
	}
}

// The timestamp is rendered in the reader's zone regardless of the process's,
// so a UTC container does not put a time eight hours off into the mail.
func TestTicketCreatedRendersInChinaTime(t *testing.T) {
	submitted := time.Date(2026, 12, 4, 6, 5, 0, 0, time.UTC)
	if got := formatDisplayTime(submitted); got != "2026-12-04 14:05" {
		t.Fatalf("submitted at %s, want 2026-12-04 14:05", got)
	}
}

// A fact block is prose with the light theme's ink inline; without the class
// whose dark override repaints it, dark-mode mail clients render it black on
// the dark card. The class must also stay clear of the code box's mobile
// sizing, which would set prose at the code's 26px.
func TestFactBlocksCarryTheDarkOverrideClass(t *testing.T) {
	html, err := renderTicketCreatedHTML(ticketData())
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(html, `class="factbox"`) || !strings.Contains(html, ".factbox{background:rgba(255,255,255,0.06)!important") {
		t.Fatal("the fact block lacks the class or its dark override")
	}
	if strings.Contains(html, ".factbox{padding:16px 20px!important;font-size") {
		t.Fatal("the fact block inherits the code box's mobile type size")
	}
}
