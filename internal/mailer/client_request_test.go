package mailer

import (
	"context"
	"strings"
	"testing"
)

func approvedRequestData(secretPending bool) clientRequestResultData {
	return clientRequestResultData{
		layoutData:    layoutData{Subject: "SAST Link 应用申请已通过", Title: "应用申请已通过", Year: 2026},
		Name:          "李四",
		ClientName:    "签到后台",
		Confidential:  true,
		Approved:      true,
		ClientID:      "abc123",
		SecretPending: secretPending,
		PanelURL:      "https://link.sast.fun/admin/oauth-clients",
	}
}

func rejectedRequestData() clientRequestResultData {
	return clientRequestResultData{
		layoutData:   layoutData{Subject: "SAST Link 应用申请未通过", Title: "应用申请未通过", Year: 2026},
		Name:         "李四",
		ClientName:   "签到后台",
		RejectReason: "回调地址不是 HTTPS，请修正后重新申请",
		SupportEmail: "link@sast.fun",
	}
}

// An approval of a confidential client has one instruction — generate the
// secret, once — and must not read as if the client were ready to use.
func TestRenderClientRequestResultHTMLSecretPending(t *testing.T) {
	html, err := renderClientRequestResultHTML(approvedRequestData(true))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, want := range []string{
		"<title>SAST Link 应用申请已通过</title>",
		"李四 你好",
		"签到后台",
		"Client ID：<strong class=\"text-main\" style=\"color:#0a0a0a;\">abc123</strong>",
		"机密客户端",
		"「生成密钥」",
		"明文只显示一次",
		`href="https://link.sast.fun/admin/oauth-clients"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(html, "回调地址接入") {
		t.Error("a secret-pending approval also rendered the public-client instruction")
	}
}

func TestRenderClientRequestResultHTMLPublicApproval(t *testing.T) {
	data := approvedRequestData(false)
	data.Confidential = false
	html, err := renderClientRequestResultHTML(data)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, want := range []string{"公开客户端（无密钥，以 PKCE 验证）", "回调地址接入", "abc123"} {
		if !strings.Contains(html, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(html, "生成密钥") {
		t.Error("a public approval rendered the secret instruction")
	}
}

func TestRenderClientRequestResultHTMLRejection(t *testing.T) {
	html, err := renderClientRequestResultHTML(rejectedRequestData())
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, want := range []string{"应用申请未通过", "回调地址不是 HTTPS，请修正后重新申请", "link@sast.fun"} {
		if !strings.Contains(html, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(html, "PanelURL") || strings.Contains(html, "打开 OAuth 客户端") {
		t.Error("a rejection rendered the approval's button")
	}
}

func TestRenderClientRequestResultTextBranches(t *testing.T) {
	if text := renderClientRequestResultText(approvedRequestData(true)); !strings.Contains(text, "生成密钥") || !strings.Contains(text, "abc123") {
		t.Errorf("secret-pending text = %q", text)
	}
	data := approvedRequestData(false)
	data.Confidential = false
	if text := renderClientRequestResultText(data); !strings.Contains(text, "公开客户端") || strings.Contains(text, "生成密钥") {
		t.Errorf("public approval text = %q", text)
	}
	if text := renderClientRequestResultText(rejectedRequestData()); !strings.Contains(text, "原因：回调地址不是 HTTPS") {
		t.Errorf("rejection text = %q", text)
	}
}

// The verdict mail never carries a secret: the type has no field for one, and
// the copy sends the applicant to generate it themselves.
func TestClientRequestResultNeverRendersACredential(t *testing.T) {
	for _, data := range []clientRequestResultData{approvedRequestData(true), approvedRequestData(false), rejectedRequestData()} {
		html, err := renderClientRequestResultHTML(data)
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		if strings.Contains(strings.ToLower(html), "client_secret") || strings.Contains(html, "密钥：") {
			t.Errorf("html carries a secret for %+v", data.layoutData)
		}
	}
}

func TestSendClientRequestResultRefusesIncompleteInputs(t *testing.T) {
	mailer := New(Config{Host: "smtp.test", Port: 587, From: "link@sast.fun"})
	ctx := context.Background()
	cases := map[string]struct {
		result OAuthClientRequestResult
		want   string
	}{
		"rejection without a reason": {
			result: OAuthClientRequestResult{Approved: false},
			want:   "reject reason is required",
		},
		"approval without a client id": {
			result: OAuthClientRequestResult{Approved: true, PanelURL: "https://p"},
			want:   "client id is required",
		},
		"approval without the panel": {
			result: OAuthClientRequestResult{Approved: true, ClientID: "abc"},
			want:   "panel url is required",
		},
		"secret pending on a rejection": {
			result: OAuthClientRequestResult{Approved: false, RejectReason: "x", SecretPending: true},
			want:   "only valid for an approval",
		},
		"blank recipient": {
			result: OAuthClientRequestResult{Approved: false, RejectReason: "x"},
			want:   "recipient is required",
		},
	}
	for name, tc := range cases {
		to := "applicant@njupt.edu.cn"
		if tc.want == "recipient is required" {
			to = "  "
		}
		err := mailer.SendOAuthClientRequestResult(ctx, to, tc.result)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", name, err, tc.want)
		}
	}
}

// Both blocks carry the dark override class; see the ticket notice's test for
// why the class and not the code box's.
func TestClientRequestFactBlocksCarryTheDarkOverrideClass(t *testing.T) {
	html, err := renderClientRequestResultHTML(approvedRequestData(true))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(html, `class="factbox"`) {
		t.Fatal("the approval's fact block lacks the dark override class")
	}
	html, err = renderClientRequestResultHTML(rejectedRequestData())
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(html, `class="factbox"`) {
		t.Fatal("the rejection's reason block lacks the dark override class")
	}
}
