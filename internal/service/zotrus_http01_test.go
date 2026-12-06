package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	acmeclient "lactssl/internal/acme/client"
	"lactssl/internal/acme/main"
	"lactssl/internal/acme/zotrus"
	"lactssl/internal/certcrypto"
	"lactssl/internal/model"
)

func TestZotrusHTTP01TokenRequiresTokenPath(t *testing.T) {
	_, _, _, err := zotrusHTTP01Token("example.com", "token", "", "")
	if err == nil {
		t.Fatal("expected error when tokenPath is empty")
	}
	if !strings.Contains(err.Error(), "example.com") {
		t.Fatalf("error should contain domain, got %q", err.Error())
	}

	token, tokenPath, tokenType, err := zotrusHTTP01Token("example.com", "token", "/.well-known/path", "HTTP")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != "token" || tokenPath != "/.well-known/path" || tokenType != "HTTP" {
		t.Fatalf("unexpected material: token=%q path=%q type=%q", token, tokenPath, tokenType)
	}
}

func TestZotrusChallengeAlreadyProcessing(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "malformed already processing",
			err:  &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "challenge is already processing"},
			want: true,
		},
		{
			name: "malformed chinese detail",
			err:  &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "挑战已在处理中"},
			want: true,
		},
		{
			name: "malformed generic processing",
			err:  &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "processing"},
			want: false,
		},
		{
			name: "malformed authorization must be pending",
			err:  &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "authorization must be pending"},
			want: true,
		},
		{
			name: "malformed failed while processing",
			err:  &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "failed while processing"},
			want: false,
		},
		{
			name: "malformed error processing request",
			err:  &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "error processing request"},
			want: false,
		},
		{
			name: "malformed other detail",
			err:  &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "invalid token"},
			want: false,
		},
		{
			name: "unauthorized processing",
			err:  &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:unauthorized", Detail: "already processing"},
			want: false,
		},
		{
			name: "plain error",
			err:  errors.New("already processing"),
			want: false,
		},
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := zotrusChallengeAlreadyProcessing(test.err); got != test.want {
				t.Fatalf("zotrusChallengeAlreadyProcessing() = %v, want %v", got, test.want)
			}
		})
	}
}

// TestPrepareZotrusHTTP01RequiresTokenPath 确认零信 authorization/challenge
// 都缺少 tokenPath 时直接返回包含域名的明确错误，而不是回退到标准路径。
func TestPrepareZotrusHTTP01RequiresTokenPath(t *testing.T) {
	mock := &zotrusHTTP01Mock{}
	server := mock.start(t)
	_, client := newZotrusHTTP01TestClients(t, server.URL)

	presented, challenges, err := (&Manager{}).prepareZotrusHTTP01(
		context.Background(),
		&model.Task{ID: 1},
		client,
		[]string{server.URL + "/authz"},
		nil,
	)
	if err == nil {
		t.Fatal("expected error when tokenPath is missing")
	}
	if !strings.Contains(err.Error(), "example.com") {
		t.Fatalf("error should contain domain, got %q", err.Error())
	}
	if len(presented) != 0 || len(challenges) != 0 {
		t.Fatalf("expected no presentation, got %d/%d", len(presented), len(challenges))
	}
}

func TestPrepareZotrusHTTP01UsesTokenAsFileContent(t *testing.T) {
	mock := &zotrusHTTP01Mock{authzToken: "test-token", authzTokenPath: "/valid-path"}
	server := mock.start(t)
	_, client := newZotrusHTTP01TestClients(t, server.URL)
	presenter := &recordingHTTP01Presenter{}

	presented, challenges, err := (&Manager{}).prepareZotrusHTTP01(
		context.Background(),
		&model.Task{ID: 1},
		client,
		[]string{server.URL + "/authz"},
		presenter,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(presented) != 1 || len(challenges) != 1 {
		t.Fatalf("expected one challenge, got %d/%d", len(presented), len(challenges))
	}
	if presented[0].TokenPath != "/valid-path" {
		t.Fatalf("tokenPath = %q, want /valid-path", presented[0].TokenPath)
	}
	if presented[0].KeyAuth != "test-token" {
		t.Fatalf("file content = %q, want raw token", presented[0].KeyAuth)
	}
	if len(presenter.presented) != 1 {
		t.Fatalf("presenter called %d times, want 1", len(presenter.presented))
	}
}

// TestPrepareZotrusHTTP01CleansUpPartialPresentation 模拟多域名场景：
// 第 1 个 authorization 已写入文件，第 2 个失败时调用方仍能在 defer 中清理。
func TestPrepareZotrusHTTP01CleansUpPartialPresentation(t *testing.T) {
	mock := &zotrusHTTP01Mock{}
	server := mock.start(t)
	_, client := newZotrusHTTP01TestClients(t, server.URL)
	presenter := &recordingHTTP01Presenter{}

	presented, _, err := func() ([]acmeclient.HTTP01Challenge, []model.ZotrusChallenge, error) {
		presented, challenges, err := (&Manager{}).prepareZotrusHTTP01(
			context.Background(),
			&model.Task{ID: 1},
			client,
			[]string{server.URL + "/authz-ok", server.URL + "/authz-bad"},
			presenter,
		)
		// 与 obtainZotrusHTTP01/obtainZotrusSM2HTTP01 相同：先注册清理再判断错误。
		defer (&Manager{}).cleanupZotrusHTTP01(presenter, presented)
		return presented, challenges, err
	}()
	if err == nil {
		t.Fatal("expected error for second authorization")
	}
	if !strings.Contains(err.Error(), "bad.example.com") {
		t.Fatalf("error should contain failing domain, got %q", err.Error())
	}
	if len(presented) != 1 {
		t.Fatalf("presented = %d, want 1", len(presented))
	}
	if len(presenter.presented) != 1 {
		t.Fatalf("presenter called %d times, want 1", len(presenter.presented))
	}
	if presenter.cleanUpCount != 1 {
		t.Fatalf("cleanup called %d times, want 1", presenter.cleanUpCount)
	}
}

func TestWaitZotrusHTTP01OrderInvalid(t *testing.T) {
	mock := &zotrusHTTP01Mock{orderStatus: acme.StatusInvalid, orderErrorDetail: "authorization failed"}
	server := mock.start(t)
	sm2Client, downloadClient := newZotrusHTTP01TestClients(t, server.URL)

	_, err := (&Manager{}).waitZotrusHTTP01Order(
		context.Background(),
		&model.Task{ID: 1},
		sm2Client,
		downloadClient,
		server.URL+"/order",
		[]string{"example.com"},
		"",
	)
	if err == nil {
		t.Fatal("expected invalid order error")
	}
	if !strings.Contains(err.Error(), "authorization failed") {
		t.Fatalf("error should contain problem detail, got %q", err.Error())
	}
}

func TestWaitZotrusHTTP01OrderValidDownloadsCertificate(t *testing.T) {
	key, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	certPEM := selfSignedTestCertificate(t, key, "example.com")
	keyPEM := string(certcrypto.PEMEncode(key))

	mock := &zotrusHTTP01Mock{orderStatus: acme.StatusValid, certPEM: certPEM}
	server := mock.start(t)
	sm2Client, downloadClient := newZotrusHTTP01TestClients(t, server.URL)

	result, err := (&Manager{}).waitZotrusHTTP01Order(
		context.Background(),
		&model.Task{ID: 1},
		sm2Client,
		downloadClient,
		server.URL+"/order",
		[]string{"example.com"},
		keyPEM,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil || strings.TrimSpace(result.CertPEM) == "" {
		t.Fatal("expected downloaded certificate")
	}
	if result.KeyPEM != keyPEM {
		t.Fatal("result key does not match generated key")
	}
	if !strings.Contains(result.FullchainPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("fullchain missing certificate: %q", result.FullchainPEM)
	}
}

type recordingHTTP01Presenter struct {
	presented    []acmeclient.HTTP01Challenge
	cleanUpCount int
}

func (p *recordingHTTP01Presenter) Present(_ context.Context, challenge acmeclient.HTTP01Challenge) error {
	p.presented = append(p.presented, challenge)
	return nil
}

func (p *recordingHTTP01Presenter) CleanUp(context.Context, acmeclient.HTTP01Challenge) error {
	p.cleanUpCount++
	return nil
}

// zotrusHTTP01Mock 模拟零信目录、nonce、订单、authorization 与证书下载端点。
type zotrusHTTP01Mock struct {
	orderStatus      string
	orderErrorDetail string
	certPEM          []byte
	authzToken       string
	authzTokenPath   string
}

func (m *zotrusHTTP01Mock) start(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"newNonce":"/nonce","newAccount":"/account","newOrder":"/order"}`)
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Replay-Nonce", "test-nonce")
		status := m.orderStatus
		if status == "" {
			status = acme.StatusValid
		}
		payload := map[string]any{"status": status}
		if status == acme.StatusInvalid {
			payload["error"] = map[string]any{
				"type":   "urn:ietf:params:acme:error:unauthorized",
				"detail": m.orderErrorDetail,
			}
		} else {
			payload["certificate"] = "http://" + r.Host + "/cert"
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
	mux.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(m.certPEM)
	})
	mux.HandleFunc("/authz", func(w http.ResponseWriter, r *http.Request) {
		m.writeAuthz(w, "example.com", m.authzTokenPath)
	})
	mux.HandleFunc("/authz-ok", func(w http.ResponseWriter, r *http.Request) {
		m.writeAuthz(w, "example.com", "/valid-path")
	})
	mux.HandleFunc("/authz-bad", func(w http.ResponseWriter, r *http.Request) {
		m.writeAuthz(w, "bad.example.com", "")
	})
	mux.HandleFunc("/challenge", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		payload := map[string]any{
			"type":   zotrusacme.ChallengeHTTP01,
			"url":    "/challenge",
			"status": acme.StatusPending,
			"token":  m.token(),
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func (m *zotrusHTTP01Mock) token() string {
	if strings.TrimSpace(m.authzToken) == "" {
		return "test-token"
	}
	return m.authzToken
}

func (m *zotrusHTTP01Mock) writeAuthz(w http.ResponseWriter, domain, tokenPath string) {
	w.Header().Set("Content-Type", "application/json")
	challenge := map[string]any{
		"type":   zotrusacme.ChallengeHTTP01,
		"url":    "/challenge",
		"status": acme.StatusPending,
		"token":  m.token(),
	}
	if tokenPath != "" {
		challenge["tokenPath"] = tokenPath
	}
	payload := map[string]any{
		"status":     acme.StatusPending,
		"identifier": map[string]any{"type": "dns", "value": domain},
		"challenges": []any{challenge},
	}
	_ = json.NewEncoder(w).Encode(payload)
}

func newZotrusHTTP01TestClients(t *testing.T, base string) (*zotrusacme.SM2Client, *zotrusacme.Client) {
	t.Helper()
	key, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		t.Fatalf("generate account key: %v", err)
	}
	ctx := context.Background()
	accountURI := base + "/account/1"
	sm2Client, err := zotrusacme.NewSM2ClientWithContext(ctx, base+"/directory", key, accountURI)
	if err != nil {
		t.Fatalf("create sm2 client: %v", err)
	}
	client, err := zotrusacme.NewClient(ctx, base+"/directory", key, accountURI)
	if err != nil {
		t.Fatalf("create acme client: %v", err)
	}
	return sm2Client, client
}

func selfSignedTestCertificate(t *testing.T, key any, domain string) []byte {
	t.Helper()
	ecdsaKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("test key is %T, want *ecdsa.PrivateKey", key)
	}
	if ecdsaKey.Curve != elliptic.P256() {
		t.Fatal("test key must use P-256")
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              []string{domain},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &ecdsaKey.PublicKey, ecdsaKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pemBytes := certcrypto.PEMEncode(certificate)
	if len(pemBytes) == 0 {
		t.Fatal("encode certificate failed")
	}
	return pemBytes
}
