package service

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"lactssl/internal/acme/main"
	"lactssl/internal/acme/zotrus"
	"lactssl/internal/model"
)

// zotrusTXTValue 计算标准 dns-01 TXT 记录值：base64url(SHA256(keyAuthorization))。
func zotrusTXTValue(keyAuth string) string {
	digest := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// testZotrusTXTChallenge 构造一条可复用的 TXT 挑战。
func testZotrusTXTChallenge(domain string) model.ZotrusChallenge {
	token := "challenge-token"
	keyAuth := token + ".account-thumbprint"
	name, recordType, value, err := zotrusChallengeRecord(domain, "abc", "TXT", token, keyAuth)
	if err != nil {
		panic(err)
	}
	return model.ZotrusChallenge{
		Domain:      domain,
		Token:       token,
		TokenPath:   "abc",
		TokenType:   "TXT",
		RecordName:  name,
		RecordType:  recordType,
		RecordValue: value,
		Status:      acme.StatusPending,
	}
}

// testZotrusCNAMEChallenge 构造一条可复用的 CNAME 挑战。
func testZotrusCNAMEChallenge(domain string) model.ZotrusChallenge {
	token := "target.example.net"
	name, recordType, value, err := zotrusChallengeRecord(domain, "acme", "CNAME", token, "")
	if err != nil {
		panic(err)
	}
	return model.ZotrusChallenge{
		Domain:      domain,
		Token:       token,
		TokenPath:   "acme",
		TokenType:   "CNAME",
		RecordName:  name,
		RecordType:  recordType,
		RecordValue: value,
		Status:      acme.StatusPending,
	}
}

func testCompatibleZotrusOrder() *model.ZotrusOrder {
	return &model.ZotrusOrder{
		ID:          7,
		TaskID:      1,
		Domains:     []string{"example.com"},
		KeyType:     "P256",
		OrderURL:    "https://ca.example/order/7",
		FinalizeURL: "",
		Status:      model.ZotrusOrderPending,
		Challenges:  []model.ZotrusChallenge{testZotrusTXTChallenge("example.com")},
		CreatedAt:   time.Now(),
	}
}

func TestZotrusChallengeRecordTXT(t *testing.T) {
	keyAuth := "challenge-token.account-thumbprint"
	name, recordType, value, err := zotrusChallengeRecord(
		"Example.COM",
		"abc123",
		"TXT",
		"challenge-token",
		keyAuth,
	)
	if err != nil {
		t.Fatalf("zotrusChallengeRecord: %v", err)
	}
	if name != "_abc123.example.com" {
		t.Fatalf("record name = %q, want %q", name, "_abc123.example.com")
	}
	if recordType != "TXT" {
		t.Fatalf("record type = %q, want TXT", recordType)
	}
	want := zotrusTXTValue(keyAuth)
	if value != want {
		t.Fatalf("record value = %q, want %q", value, want)
	}
	// 确认是 base64url 且没有 padding。
	if strings.ContainsAny(value, "+/=") {
		t.Fatalf("record value %q is not raw base64url", value)
	}
}

func TestZotrusChallengeRecordTXTRequiresTokenPath(t *testing.T) {
	if _, _, _, err := zotrusChallengeRecord("example.com", "", "TXT", "token", "key-auth"); err == nil {
		t.Fatal("expected error when TXT tokenPath is empty")
	}
}

func TestZotrusChallengeRecordTXTRequiresKeyAuthorization(t *testing.T) {
	if _, _, _, err := zotrusChallengeRecord("example.com", "abc", "TXT", "token", ""); err == nil {
		t.Fatal("expected error when keyAuthorization is empty")
	}
}

func TestZotrusChallengeRecordCNAME(t *testing.T) {
	name, recordType, value, err := zotrusChallengeRecord(
		"example.com",
		"acme",
		"CNAME",
		"target.example.net",
		"",
	)
	if err != nil {
		t.Fatalf("zotrusChallengeRecord: %v", err)
	}
	if name != "_acme.example.com" {
		t.Fatalf("record name = %q, want %q", name, "_acme.example.com")
	}
	if recordType != "CNAME" {
		t.Fatalf("record type = %q, want CNAME", recordType)
	}
	if value != "target.example.net" {
		t.Fatalf("record value = %q, want target.example.net", value)
	}
}

func TestZotrusChallengeRecordCNAMERejectsInvalidToken(t *testing.T) {
	cases := []string{
		"under_score.example.com", // 下划线不是合法主机名
		"no-dot",                  // 需要至少两级
		"-bad.example.com",        // 标签不能以连字符开头
		"bad-.example.com",        // 标签不能以连字符结尾
		"a..example.com",          // 空标签
		"192.0.2.1",               // IP 不能作为 CNAME 目标
	}
	for _, token := range cases {
		t.Run(token, func(t *testing.T) {
			if _, _, _, err := zotrusChallengeRecord("example.com", "acme", "CNAME", token, ""); err == nil {
				t.Fatalf("expected CNAME token %q to be rejected", token)
			}
		})
	}
}

// tokenType 为空时沿用旧行为：tokenPath 非空按 CNAME 处理。
func TestZotrusChallengeRecordEmptyTokenTypeInfersCNAME(t *testing.T) {
	name, recordType, value, err := zotrusChallengeRecord(
		"example.com",
		"acme",
		"",
		"target.example.net",
		"",
	)
	if err != nil {
		t.Fatalf("zotrusChallengeRecord: %v", err)
	}
	if recordType != "CNAME" {
		t.Fatalf("record type = %q, want CNAME", recordType)
	}
	if name != "_acme.example.com" {
		t.Fatalf("record name = %q, want %q", name, "_acme.example.com")
	}
	if value != "target.example.net" {
		t.Fatalf("record value = %q, want target.example.net", value)
	}
}

func TestNormalizeZotrusChallengeRecordTypesKeepsExplicitTypes(t *testing.T) {
	challenges := []model.ZotrusChallenge{
		testZotrusTXTChallenge("example.com"),
		testZotrusCNAMEChallenge("example.com"),
	}
	changed, err := normalizeZotrusChallengeRecordTypes(challenges)
	if err != nil {
		t.Fatalf("normalizeZotrusChallengeRecordTypes: %v", err)
	}
	if changed {
		t.Fatal("explicit TXT/CNAME record types must not be rewritten")
	}
	if challenges[0].RecordType != "TXT" || challenges[1].RecordType != "CNAME" {
		t.Fatalf("record types changed unexpectedly: %+v", challenges)
	}
}

// valid authorization 只有 Domain/AuthorizationURL/Status，不能参与
// normalize/validate，否则会被误判为缺少 token 字段。
func TestNormalizeZotrusChallengeRecordTypesSkipsValidAuthorization(t *testing.T) {
	challenges := []model.ZotrusChallenge{
		{Domain: "valid.example.com", AuthorizationURL: "https://ca.example/authz/1", Status: acme.StatusValid},
		testZotrusTXTChallenge("example.com"),
	}
	changed, err := normalizeZotrusChallengeRecordTypes(challenges)
	if err != nil {
		t.Fatalf("valid authorization must be skipped: %v", err)
	}
	if changed {
		t.Fatal("valid authorization should not be modified")
	}
	for _, challenge := range challenges {
		if err := validateZotrusChallenge(challenge); err != nil {
			t.Fatalf("validateZotrusChallenge(%s): %v", challenge.Domain, err)
		}
	}
}

func TestNormalizeZotrusChallengeRecordTypesRejectsMismatchedTXT(t *testing.T) {
	challenge := testZotrusTXTChallenge("example.com")
	challenge.RecordType = "CNAME"
	challenge.RecordValue = challenge.Token
	if _, err := normalizeZotrusChallengeRecordTypes([]model.ZotrusChallenge{challenge}); !errors.Is(err, errZotrusOrderNeedsRebuild) {
		t.Fatalf("mismatched TXT record should need rebuild, got %v", err)
	}
}

func TestNormalizeZotrusChallengeRecordTypesRejectsMissingTokenInfo(t *testing.T) {
	challenge := model.ZotrusChallenge{
		Domain:           "example.com",
		AuthorizationURL: "https://ca.example/authz/1",
		Status:           acme.StatusPending,
	}
	if _, err := normalizeZotrusChallengeRecordTypes([]model.ZotrusChallenge{challenge}); !errors.Is(err, errZotrusOrderNeedsRebuild) {
		t.Fatalf("missing token info should need rebuild, got %v", err)
	}

	// 旧版订单缺少 tokenType 时不再猜测修复，直接淘汰重建。
	legacy := testZotrusCNAMEChallenge("example.com")
	legacy.TokenType = ""
	if _, err := normalizeZotrusChallengeRecordTypes([]model.ZotrusChallenge{legacy}); !errors.Is(err, errZotrusOrderNeedsRebuild) {
		t.Fatalf("missing tokenType should need rebuild, got %v", err)
	}
}

func TestZotrusChallengeUsableRejectsBadTXTDigest(t *testing.T) {
	challenge := testZotrusTXTChallenge("example.com")
	if !zotrusChallengeUsable(challenge) {
		t.Fatal("valid TXT challenge should be usable")
	}
	challenge.RecordValue = "not-a-sha256-digest"
	if zotrusChallengeUsable(challenge) {
		t.Fatal("invalid TXT digest should not be usable")
	}
}

func TestZotrusOrderCompatible(t *testing.T) {
	if !zotrusOrderCompatible(testCompatibleZotrusOrder()) {
		t.Fatal("new quick order should be compatible")
	}

	legacy := testCompatibleZotrusOrder()
	legacy.FinalizeURL = "https://ca.example/order/7/finalize"
	if zotrusOrderCompatible(legacy) {
		t.Fatal("legacy finalize order must not be compatible")
	}

	missingFields := testCompatibleZotrusOrder()
	missingFields.Challenges = []model.ZotrusChallenge{{
		Domain: "example.com",
		Status: acme.StatusPending,
	}}
	if zotrusOrderCompatible(missingFields) {
		t.Fatal("order with missing challenge fields must not be compatible")
	}

	validOnly := testCompatibleZotrusOrder()
	validOnly.Challenges = []model.ZotrusChallenge{{
		Domain:           "example.com",
		AuthorizationURL: "https://ca.example/authz/1",
		Status:           acme.StatusValid,
	}}
	if !zotrusOrderCompatible(validOnly) {
		t.Fatal("valid authorizations alone should remain compatible")
	}
}

func TestZotrusOrderReusableRejectsLegacyFinalize(t *testing.T) {
	order := testCompatibleZotrusOrder()
	if !zotrusOrderReusable(order, order.Domains, order.KeyType, time.Now()) {
		t.Fatal("new quick order should be reusable")
	}
	order.FinalizeURL = "https://ca.example/order/7/finalize"
	if zotrusOrderReusable(order, order.Domains, order.KeyType, time.Now()) {
		t.Fatal("legacy finalize order must not be reused")
	}
}

// transient 订单 ID=0 时不能调用 Store 更新；使用 nil Store 证明调用被跳过。
func TestTransientZotrusOrderSkipsStoreUpdates(t *testing.T) {
	m := &Manager{}
	order := &model.ZotrusOrder{OrderURL: "https://ca.example/order/1"}
	if err := m.updateZotrusOrderStatus(order, model.ZotrusOrderVerifying, "", ""); err != nil {
		t.Fatalf("updateZotrusOrderStatus: %v", err)
	}
	if err := m.updateZotrusOrderChallenges(order, model.ZotrusOrderPending, ""); err != nil {
		t.Fatalf("updateZotrusOrderChallenges: %v", err)
	}
	if zotrusPersistedOrder(order) {
		t.Fatal("order with ID=0 must not be treated as persisted")
	}
}

func TestZotrusOrderWaitTimeout(t *testing.T) {
	transient := &model.ZotrusOrder{OrderURL: "https://ca.example/order/1"}
	err := zotrusOrderWaitTimeout(transient, "zotrus SM2")
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("transient timeout error = %v, want plain timeout", err)
	}
	var stillPending *ZotrusStillPendingError
	if errors.As(err, &stillPending) {
		t.Fatal("transient order must not return ZotrusStillPendingError")
	}

	persisted := &model.ZotrusOrder{ID: 9, OrderURL: "https://ca.example/order/9"}
	err = zotrusOrderWaitTimeout(persisted, "zotrus")
	if !errors.As(err, &stillPending) || stillPending.OrderID != 9 {
		t.Fatalf("persisted timeout error = %v, want StillPending for order 9", err)
	}
}

// SM2 ready 只能使用本次轮询响应中的证书地址，不能拿 newOrder 时保存的地址。
func TestZotrusSM2ReadyCertificateURLsUsesCurrentOnly(t *testing.T) {
	if _, _, _, ok := zotrusSM2ReadyCertificateURLs(nil); ok {
		t.Fatal("nil order must not be ready")
	}
	current := &zotrusacme.SM2Order{
		Certificate: "https://ca.example/cert/1",
	}
	if _, _, _, ok := zotrusSM2ReadyCertificateURLs(current); ok {
		t.Fatal("ready requires all three certificate URLs from current response")
	}
	current.CertificateSign = "https://ca.example/cert/sign"
	current.CertificateEncrypt = "https://ca.example/cert/encrypt"
	certURL, signURL, encURL, ok := zotrusSM2ReadyCertificateURLs(current)
	if !ok || certURL != current.Certificate || signURL != current.CertificateSign || encURL != current.CertificateEncrypt {
		t.Fatalf("unexpected ready URLs: %q %q %q ok=%v", certURL, signURL, encURL, ok)
	}
}

// 零信快速订单在 newOrder 时已提交 CSR，ready 状态不能再触发 finalize：
// 有证书地址才下载，没有则继续等待；valid 直接下载。
func TestZotrusQuickOrderPollDoesNotNeedFinalize(t *testing.T) {
	cases := []struct {
		name        string
		status      string
		certificate string
		want        zotrusQuickOrderPollOutcome
	}{
		{"valid", acme.StatusValid, "https://ca.example/cert/1", zotrusQuickOrderDownload},
		{"valid without certificate", acme.StatusValid, "", zotrusQuickOrderDownload},
		{"ready with certificate", acme.StatusReady, "https://ca.example/cert/1", zotrusQuickOrderDownload},
		{"ready without certificate", acme.StatusReady, "", zotrusQuickOrderWait},
		{"pending", acme.StatusPending, "", zotrusQuickOrderWait},
		{"processing", acme.StatusProcessing, "", zotrusQuickOrderWait},
		{"invalid", acme.StatusInvalid, "", zotrusQuickOrderInvalid},
		{"expired", acme.StatusExpired, "", zotrusQuickOrderInvalid},
		{"deactivated", acme.StatusDeactivated, "", zotrusQuickOrderInvalid},
		{"revoked", acme.StatusRevoked, "", zotrusQuickOrderInvalid},
		{"unknown", "something-else", "", zotrusQuickOrderUnexpected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := zotrusQuickOrderPoll(tc.status, tc.certificate); got != tc.want {
				t.Fatalf("zotrusQuickOrderPoll(%q, %q) = %v, want %v", tc.status, tc.certificate, got, tc.want)
			}
		})
	}
}
