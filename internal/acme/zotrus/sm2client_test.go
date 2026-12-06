package zotrusacme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// jwsPayload 是测试用 JWS 请求体外层结构。
type jwsPayload struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// testOrderPayload 记录 newOrder 捕获到的请求体。
type testOrderPayload struct {
	Identifiers []struct {
		Type          string `json:"type"`
		Value         string `json:"value"`
		ChallengeType string `json:"challengeType"`
	} `json:"identifiers"`
	CSR        string `json:"csr"`
	CSRSign    string `json:"csrSign"`
	CSREncrypt string `json:"csrEncrypt"`
}

func newTestAccountKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate account key: %v", err)
	}
	return key
}

// newTestACME 启动一个模拟零信目录/newOrder/order 的服务。
// newOrder 响应包含普通订单与 SM2 订单都会出现的扩展字段。
func newTestACME(t *testing.T) (*httptest.Server, *testACMECapture) {
	t.Helper()
	capture := &testACMECapture{}
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)

	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-directory")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"newNonce":"`+server.URL+`/new-nonce","newOrder":"`+server.URL+`/new-order"}`)
	})
	mux.HandleFunc("/new-nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-head")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read new order request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var envelope jwsPayload
		if err := json.Unmarshal(body, &envelope); err != nil {
			t.Errorf("decode JWS envelope: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
		if err != nil {
			t.Errorf("decode JWS payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		capture.mu.Lock()
		capture.body = payload
		capture.mu.Unlock()

		w.Header().Set("Replay-Nonce", "nonce-order")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", "/order/1")
		_, _ = io.WriteString(w, `{
			"status":"pending",
			"finalize":"`+server.URL+`/finalize/1",
			"authorizations":["`+server.URL+`/authz/1","`+server.URL+`/authz/2"],
			"certificate":"`+server.URL+`/cert/1",
			"certificateSign":"`+server.URL+`/cert/sign",
			"certificateEncrypt":"`+server.URL+`/cert/encrypt"
		}`)
	})
	mux.HandleFunc("/order/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-poll")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"status":"invalid",
			"finalize":"`+server.URL+`/finalize/1",
			"authorizations":["`+server.URL+`/authz/1"],
			"error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"validation failed"}
		}`)
	})

	t.Cleanup(server.Close)
	return server, capture
}

type testACMECapture struct {
	mu   sync.Mutex
	body []byte
}

func (c *testACMECapture) payload(t *testing.T) testOrderPayload {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var payload testOrderPayload
	if err := json.Unmarshal(c.body, &payload); err != nil {
		t.Fatalf("decode captured new order payload: %v", err)
	}
	return payload
}

func (c *testACMECapture) raw(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(c.body, &raw); err != nil {
		t.Fatalf("decode raw new order payload: %v", err)
	}
	return raw
}

func newTestClient(t *testing.T, server *httptest.Server) *SM2Client {
	t.Helper()
	client, err := NewSM2Client(server.URL+"/directory", newTestAccountKey(t), "https://acme.example/acct/1")
	if err != nil {
		t.Fatalf("new SM2 client: %v", err)
	}
	return client
}

// 普通证书快速订单只提交 csr，不带 csrSign/csrEncrypt，
// 且 identifier.challengeType 按传入值写入。
func TestNewOrderWithCSRRegularCertificate(t *testing.T) {
	server, capture := newTestACME(t)
	client := newTestClient(t, server)

	csr := []byte{0x30, 0x82} // 长度不是 3 的倍数，base64 会带 padding
	notBefore := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	notAfter := notBefore.Add(90 * 24 * time.Hour)

	order, orderURL, err := client.NewOrderWithCSR(
		[]string{"a.example.com", "b.example.com"},
		ChallengeHTTP01,
		csr,
		notBefore,
		notAfter,
	)
	if err != nil {
		t.Fatalf("NewOrderWithCSR: %v", err)
	}
	if orderURL != server.URL+"/order/1" {
		t.Fatalf("order URL = %q, want %q", orderURL, server.URL+"/order/1")
	}

	payload := capture.payload(t)
	wantCSR := base64.URLEncoding.EncodeToString(csr)
	if payload.CSR != wantCSR {
		t.Fatalf("csr = %q, want padded base64url %q", payload.CSR, wantCSR)
	}
	if !strings.Contains(payload.CSR, "=") {
		t.Fatalf("csr %q should use padded base64url", payload.CSR)
	}
	if payload.CSRSign != "" {
		t.Fatalf("regular order must not send csrSign, got %q", payload.CSRSign)
	}
	if payload.CSREncrypt != "" {
		t.Fatalf("regular order must not send csrEncrypt, got %q", payload.CSREncrypt)
	}
	raw := capture.raw(t)
	for _, key := range []string{"csrSign", "csrEncrypt"} {
		if _, ok := raw[key]; ok {
			t.Fatalf("regular order JSON must omit %q, got %s", key, raw[key])
		}
	}
	if len(payload.Identifiers) != 2 {
		t.Fatalf("identifiers = %d, want 2", len(payload.Identifiers))
	}
	for _, identifier := range payload.Identifiers {
		if identifier.Type != "dns" {
			t.Fatalf("identifier type = %q, want dns", identifier.Type)
		}
		if identifier.ChallengeType != ChallengeHTTP01 {
			t.Fatalf("challengeType = %q, want %q", identifier.ChallengeType, ChallengeHTTP01)
		}
	}

	if order.Status != "pending" {
		t.Fatalf("order status = %q, want pending", order.Status)
	}
	if order.Finalize != server.URL+"/finalize/1" {
		t.Fatalf("finalize = %q", order.Finalize)
	}
	if len(order.Authorizations) != 2 {
		t.Fatalf("authorizations = %v", order.Authorizations)
	}
	if order.Certificate != server.URL+"/cert/1" {
		t.Fatalf("certificate = %q", order.Certificate)
	}
	if order.CertificateSign != server.URL+"/cert/sign" {
		t.Fatalf("certificateSign = %q", order.CertificateSign)
	}
	if order.CertificateEncrypt != server.URL+"/cert/encrypt" {
		t.Fatalf("certificateEncrypt = %q", order.CertificateEncrypt)
	}
}

// SM2 三证书订单仍提交三套 CSR，并使用 dns-01。
func TestNewOrderSM2ThreeCSRs(t *testing.T) {
	server, capture := newTestACME(t)
	client := newTestClient(t, server)

	eccCSR := []byte{0x01, 0x02, 0x03, 0x04}
	signCSR := []byte{0x05, 0x06}
	encCSR := []byte{0x07}
	notBefore := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

	if _, _, err := client.NewOrder(
		[]string{"sm2.example.com"},
		ChallengeDNS01,
		eccCSR,
		signCSR,
		encCSR,
		notBefore,
		notBefore.Add(24*time.Hour),
	); err != nil {
		t.Fatalf("NewOrder: %v", err)
	}

	payload := capture.payload(t)
	cases := []struct {
		name string
		got  string
		want []byte
	}{
		{"csr", payload.CSR, eccCSR},
		{"csrSign", payload.CSRSign, signCSR},
		{"csrEncrypt", payload.CSREncrypt, encCSR},
	}
	for _, tc := range cases {
		want := base64.URLEncoding.EncodeToString(tc.want)
		if tc.got != want {
			t.Fatalf("%s = %q, want padded base64url %q", tc.name, tc.got, want)
		}
	}
	if !strings.Contains(payload.CSRSign, "=") && len(signCSR)%3 != 0 {
		t.Fatalf("csrSign %q should use padded base64url", payload.CSRSign)
	}
	if len(payload.Identifiers) != 1 || payload.Identifiers[0].ChallengeType != ChallengeDNS01 {
		t.Fatalf("identifiers = %+v, want one dns-01 identifier", payload.Identifiers)
	}
}

// FetchOrder 能解析订单轮询响应里的 status、finalize、authorizations 与 error。
func TestFetchOrderParsesExtendedFields(t *testing.T) {
	server, _ := newTestACME(t)
	client := newTestClient(t, server)

	order, err := client.FetchOrder(server.URL + "/order/1")
	if err != nil {
		t.Fatalf("FetchOrder: %v", err)
	}
	if order.Status != "invalid" {
		t.Fatalf("status = %q, want invalid", order.Status)
	}
	if order.Finalize != server.URL+"/finalize/1" {
		t.Fatalf("finalize = %q", order.Finalize)
	}
	if len(order.Authorizations) != 1 || order.Authorizations[0] != server.URL+"/authz/1" {
		t.Fatalf("authorizations = %v", order.Authorizations)
	}
	if order.Error == nil {
		t.Fatal("error should be parsed")
	}
	if order.Error.Type != "urn:ietf:params:acme:error:unauthorized" {
		t.Fatalf("error type = %q", order.Error.Type)
	}
	if order.Error.Detail != "validation failed" {
		t.Fatalf("error detail = %q", order.Error.Detail)
	}
}

// 只提供 csrSign 或 csrEncrypt 之一属于非法组合。
func TestNewOrderWithCSRsRejectsPartialSM2CSRs(t *testing.T) {
	server, _ := newTestACME(t)
	client := newTestClient(t, server)

	if _, _, err := client.NewOrderWithCSRs(
		[]string{"sm2.example.com"},
		ChallengeDNS01,
		OrderCSRs{CSR: []byte{0x01}, CSRSign: []byte{0x02}},
		time.Time{},
		time.Time{},
	); err == nil {
		t.Fatal("expected error for partial SM2 CSR set")
	}
}
