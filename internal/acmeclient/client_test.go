package acmeclient

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lactssl/internal/acme"
	"lactssl/internal/certcrypto"
	"lactssl/internal/dnsprovider"
)

func TestSanitizeDomains(t *testing.T) {
	got, err := sanitizeDomains([]string{" *.BÜCHER.example. ", "example.com.", "EXAMPLE.com", "192.0.2.1"})
	if err != nil {
		t.Fatalf("sanitizeDomains: %v", err)
	}

	want := []string{"*.xn--bcher-kva.example", "example.com", "192.0.2.1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}

	if _, err := sanitizeDomains([]string{"", "  "}); err == nil {
		t.Fatal("expected an error for an empty domain list")
	}
}

func TestNormalizeEABKey(t *testing.T) {
	tests := map[string]string{
		"aGVsbG8=":     "aGVsbG8",
		" ab+cd/ef== ": "ab-cd_ef",
		"-_8=":         "-_8",
	}

	for input, want := range tests {
		if got := normalizeEABKey(input); got != want {
			t.Errorf("normalizeEABKey(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestNewClientFailsOnNonACMEDirectory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer server.Close()

	key, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		t.Fatalf("generate account key: %v", err)
	}

	if _, err := NewClient(server.Client(), "test", server.URL+"/directory", key, certcrypto.EC256); err == nil {
		t.Fatal("expected NewClient to fail for a non-ACME directory")
	}
}

func TestRegister(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		withLocation bool
		wantErr      bool
	}{
		{name: "created", status: http.StatusCreated, withLocation: true},
		{name: "existing", status: http.StatusOK, withLocation: true},
		{name: "conflict with location", status: http.StatusConflict, withLocation: true},
		{name: "missing location", status: http.StatusCreated, withLocation: false, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := newFakeACMEServer(t)
			server.accountStatus = tt.status
			server.accountLocation = tt.withLocation
			server.start(t)

			client := newTestClient(t, server)
			registration, err := client.Register("admin@example.com")

			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}

			if err != nil {
				t.Fatalf("Register: %v", err)
			}

			if registration.URI != server.base+"/account/1" {
				t.Fatalf("URI = %q", registration.URI)
			}

			// A 409 response only carries the Location header, not an account
			// body, so the account is expected to be empty in that case.
			if tt.status != http.StatusConflict && registration.Account.Status != acme.StatusValid {
				t.Fatalf("account status = %q", registration.Account.Status)
			}

			payload := server.accountPayload()
			if agreed, _ := payload["termsOfServiceAgreed"].(bool); !agreed {
				t.Fatalf("termsOfServiceAgreed = %v", payload["termsOfServiceAgreed"])
			}

			contacts, _ := payload["contact"].([]any)
			if len(contacts) != 1 || contacts[0] != "mailto:admin@example.com" {
				t.Fatalf("contact = %v", payload["contact"])
			}
		})
	}
}

func TestRegisterWithExternalAccountBinding(t *testing.T) {
	server := newFakeACMEServer(t)
	server.start(t)

	client := newTestClient(t, server)

	registration, err := client.RegisterWithExternalAccountBinding("", "kid-1", "aGVsbG8=")
	if err != nil {
		t.Fatalf("RegisterWithExternalAccountBinding: %v", err)
	}

	if registration.URI != server.base+"/account/1" {
		t.Fatalf("URI = %q", registration.URI)
	}

	payload := server.accountPayload()
	if payload["externalAccountBinding"] == nil {
		t.Fatal("new account payload is missing externalAccountBinding")
	}
}

func TestObtainWildcardPresentsAllRecordsBeforeChallenges(t *testing.T) {
	server := newFakeACMEServer(t)
	server.domains = []string{"*.example.com", "example.com"}
	server.authz = []fakeAuthzSpec{
		{identifier: "example.com", wildcard: true, token: "wildcard-token", pollStatus: acme.StatusValid},
		{identifier: "example.com", wildcard: false, token: "base-token", pollStatus: acme.StatusValid},
	}
	server.finalizeStatus = acme.StatusProcessing
	server.orderPollStatus = acme.StatusValid
	server.start(t)

	client := newTestClient(t, server)
	provider := newFakeDNSProvider(server.recorder)
	configureDNS(client, provider)

	certificate, err := client.Obtain([]string{" *.Example.COM. ", "example.com", "EXAMPLE.com"})
	if err != nil {
		t.Fatalf("Obtain: %v", err)
	}

	if certificate.Domain != "*.example.com" {
		t.Fatalf("Domain = %q", certificate.Domain)
	}

	if len(provider.presentCalls) != 2 {
		t.Fatalf("Present calls = %d, want 2", len(provider.presentCalls))
	}

	if len(provider.cleanupCalls) != 2 {
		t.Fatalf("CleanUp calls = %d, want 2", len(provider.cleanupCalls))
	}

	events := server.recorder.snapshot()
	firstChallenge := eventIndex(events, "challenge")
	if firstChallenge < 0 {
		t.Fatalf("no challenge was submitted: %v", events)
	}

	presents := 0
	for i, event := range events {
		if !strings.HasPrefix(event, "present:") {
			continue
		}
		presents++
		if i > firstChallenge {
			t.Fatalf("Present happened after a challenge was submitted: %v", events)
		}
	}

	if presents != 2 {
		t.Fatalf("recorded %d Present events, want 2: %v", presents, events)
	}

	if certificate.CertURL == "" || certificate.CertStableURL != certificate.CertURL {
		t.Fatalf("certificate URLs = %q / %q", certificate.CertURL, certificate.CertStableURL)
	}

	wantCertificate := append(append([]byte(nil), server.certPEM...), server.issuerPEM...)
	if !bytes.Equal(certificate.Certificate, wantCertificate) {
		t.Fatal("certificate bytes do not match the fake CA response")
	}

	if !bytes.Equal(certificate.IssuerCertificate, server.issuerPEM) {
		t.Fatal("issuer certificate bytes do not match the fake CA response")
	}

	if _, err := certcrypto.ParsePEMPrivateKey(certificate.PrivateKey); err != nil {
		t.Fatalf("parse private key: %v", err)
	}

	block, _ := pem.Decode(certificate.CSR)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatal("CSR is not PEM encoded")
	}

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}

	if csr.Subject.CommonName != "*.example.com" {
		t.Fatalf("CSR CommonName = %q", csr.Subject.CommonName)
	}

	if !containsString(csr.DNSNames, "*.example.com") || !containsString(csr.DNSNames, "example.com") {
		t.Fatalf("CSR DNSNames = %v", csr.DNSNames)
	}
}

func TestObtainSkipsValidAuthorization(t *testing.T) {
	server := newFakeACMEServer(t)
	server.domains = []string{"example.com"}
	server.authz = []fakeAuthzSpec{
		{identifier: "example.com", token: "already-valid", initialStatus: acme.StatusValid, pollStatus: acme.StatusValid},
		{identifier: "example.com", token: "pending-token", initialStatus: acme.StatusPending, pollStatus: acme.StatusValid},
	}
	server.start(t)

	client := newTestClient(t, server)
	provider := newFakeDNSProvider(server.recorder)
	configureDNS(client, provider)

	if _, err := client.Obtain([]string{"example.com"}); err != nil {
		t.Fatalf("Obtain: %v", err)
	}

	if len(provider.presentCalls) != 1 {
		t.Fatalf("Present calls = %d, want 1", len(provider.presentCalls))
	}

	if len(provider.cleanupCalls) != 1 {
		t.Fatalf("CleanUp calls = %d, want 1", len(provider.cleanupCalls))
	}

	if got := countEvents(server.recorder.snapshot(), "challenge"); got != 1 {
		t.Fatalf("challenge submissions = %d, want 1", got)
	}
}

func TestObtainPresentsGenericRecord(t *testing.T) {
	server := newFakeACMEServer(t)
	server.domains = []string{"example.com"}
	server.authz = []fakeAuthzSpec{
		{identifier: "example.com", token: "generic-token", initialStatus: acme.StatusPending, pollStatus: acme.StatusValid},
	}
	server.start(t)

	client := newTestClient(t, server)
	keyAuth, err := client.core.GetKeyAuthorization("generic-token")
	if err != nil {
		t.Fatalf("GetKeyAuthorization: %v", err)
	}

	provider := newRecordingDNSProvider(server.recorder)
	configureRecordDNS(client, provider)

	if _, err := client.Obtain([]string{"example.com"}); err != nil {
		t.Fatalf("Obtain: %v", err)
	}

	want := dnsprovider.Record{
		Domain:  "example.com",
		Name:    "_acme-challenge.example.com",
		Type:    "TXT",
		Value:   dns01TXTValue(keyAuth),
		Token:   "generic-token",
		KeyAuth: keyAuth,
	}

	if len(provider.presentCalls) != 1 {
		t.Fatalf("PresentRecord calls = %d, want 1", len(provider.presentCalls))
	}

	if got := provider.presentCalls[0]; got != want {
		t.Fatalf("PresentRecord record = %+v, want %+v", got, want)
	}

	if len(provider.cleanupCalls) != 1 {
		t.Fatalf("CleanUpRecord calls = %d, want 1", len(provider.cleanupCalls))
	}

	if got := provider.cleanupCalls[0]; got != want {
		t.Fatalf("CleanUpRecord record = %+v, want %+v", got, want)
	}

	if provider.legacyCalls != 0 {
		t.Fatalf("legacy Present/CleanUp calls = %d, want 0", provider.legacyCalls)
	}
}

func TestObtainPresentFailureCleansUpRecord(t *testing.T) {
	server := newFakeACMEServer(t)
	server.domains = []string{"example.com"}
	server.authz = []fakeAuthzSpec{
		{identifier: "example.com", token: "present-error-token", initialStatus: acme.StatusPending, pollStatus: acme.StatusValid},
	}
	server.start(t)

	client := newTestClient(t, server)
	provider := newRecordingDNSProvider(server.recorder)
	provider.presentErr = errors.New("dns write rejected")
	configureRecordDNS(client, provider)

	if _, err := client.Obtain([]string{"example.com"}); err == nil {
		t.Fatal("expected a present error")
	}

	if len(provider.presentCalls) != 1 {
		t.Fatalf("PresentRecord calls = %d, want 1", len(provider.presentCalls))
	}

	// The fake provider wrote the record before failing, so the client must
	// clean it up exactly once even though it was never handed to the deferred
	// cleanup loop.
	if len(provider.cleanupCalls) != 1 {
		t.Fatalf("CleanUpRecord calls = %d, want 1", len(provider.cleanupCalls))
	}

	if got, want := provider.cleanupCalls[0], provider.presentCalls[0]; got != want {
		t.Fatalf("CleanUpRecord record = %+v, want %+v", got, want)
	}

	if got := countEvents(server.recorder.snapshot(), "challenge"); got != 0 {
		t.Fatalf("challenge submissions = %d, want 0", got)
	}
}

func TestObtainLegacyProviderAdapter(t *testing.T) {
	server := newFakeACMEServer(t)
	server.domains = []string{"example.com"}
	server.authz = []fakeAuthzSpec{
		{identifier: "example.com", token: "legacy-token", initialStatus: acme.StatusPending, pollStatus: acme.StatusValid},
	}
	server.start(t)

	client := newTestClient(t, server)
	keyAuth, err := client.core.GetKeyAuthorization("legacy-token")
	if err != nil {
		t.Fatalf("GetKeyAuthorization: %v", err)
	}

	provider := newFakeDNSProvider(server.recorder)
	configureDNS(client, provider)

	if _, err := client.Obtain([]string{"example.com"}); err != nil {
		t.Fatalf("Obtain: %v", err)
	}

	wantPresent := dnsCall{domain: "example.com", token: "legacy-token", keyAuth: keyAuth}

	if len(provider.presentCalls) != 1 {
		t.Fatalf("Present calls = %d, want 1", len(provider.presentCalls))
	}

	if got := provider.presentCalls[0]; got != wantPresent {
		t.Fatalf("Present call = %+v, want %+v", got, wantPresent)
	}

	if len(provider.cleanupCalls) != 1 {
		t.Fatalf("CleanUp calls = %d, want 1", len(provider.cleanupCalls))
	}

	if got := provider.cleanupCalls[0]; got != wantPresent {
		t.Fatalf("CleanUp call = %+v, want %+v", got, wantPresent)
	}
}

func TestObtainInvalidChallengePreservesProblemDetails(t *testing.T) {
	problem := &acme.ProblemDetails{
		Type:       "urn:ietf:params:acme:error:dns",
		Detail:     "DNS problem: NXDOMAIN looking up TXT record",
		HTTPStatus: http.StatusBadRequest,
	}

	server := newFakeACMEServer(t)
	server.domains = []string{"example.com"}
	server.authz = []fakeAuthzSpec{
		{
			identifier:    "example.com",
			token:         "bad-token",
			initialStatus: acme.StatusPending,
			pollStatus:    acme.StatusInvalid,
			problem:       problem,
		},
	}
	server.start(t)

	client := newTestClient(t, server)
	provider := newFakeDNSProvider(server.recorder)
	configureDNS(client, provider)

	_, err := client.Obtain([]string{"example.com"})
	if err == nil {
		t.Fatal("expected an issuance error")
	}

	var details *acme.ProblemDetails
	if !errors.As(err, &details) {
		t.Fatalf("error chain does not contain *acme.ProblemDetails: %v", err)
	}

	if details.Type != problem.Type || details.Detail != problem.Detail {
		t.Fatalf("problem details = %+v", details)
	}

	if len(provider.cleanupCalls) != 1 {
		t.Fatalf("CleanUp calls = %d, want 1", len(provider.cleanupCalls))
	}
}

func TestObtainFinalizeInvalidPreservesProblemDetails(t *testing.T) {
	problem := &acme.ProblemDetails{
		Type:       "urn:ietf:params:acme:error:badCSR",
		Detail:     "CSR is invalid",
		HTTPStatus: http.StatusBadRequest,
	}

	server := newFakeACMEServer(t)
	server.domains = []string{"example.com"}
	server.authz = []fakeAuthzSpec{
		{identifier: "example.com", token: "token", initialStatus: acme.StatusPending, pollStatus: acme.StatusValid},
	}
	server.finalizeStatus = acme.StatusInvalid
	server.finalizeProblem = problem
	server.start(t)

	client := newTestClient(t, server)
	provider := newFakeDNSProvider(server.recorder)
	configureDNS(client, provider)

	_, err := client.Obtain([]string{"example.com"})
	if err == nil {
		t.Fatal("expected a finalization error")
	}

	var details *acme.ProblemDetails
	if !errors.As(err, &details) {
		t.Fatalf("error chain does not contain *acme.ProblemDetails: %v", err)
	}

	if details.Type != problem.Type {
		t.Fatalf("problem type = %q, want %q", details.Type, problem.Type)
	}
}

func TestWaitForPropagationFollowsCNAME(t *testing.T) {
	const (
		challengeName = "_acme-challenge.example.com"
		targetName    = "_acme-challenge.example.com.cdn.example.net"
		expected      = "txt-value"
	)

	client := &Client{
		now:   time.Now,
		sleep: func(context.Context, time.Duration) error { return nil },
		lookupCNAME: func(_ context.Context, name string) (string, error) {
			if name != challengeName {
				return "", fmt.Errorf("unexpected CNAME query for %q", name)
			}
			return targetName + ".", nil
		},
		lookupTXT: func(_ context.Context, name string) ([]string, error) {
			if name != targetName {
				return nil, fmt.Errorf("unexpected TXT query for %q", name)
			}
			return []string{"old-value", expected}, nil
		},
	}

	if err := client.waitForPropagation(context.Background(), challengeName, expected); err != nil {
		t.Fatalf("waitForPropagation: %v", err)
	}
}

func TestWaitForPropagationTimesOut(t *testing.T) {
	client := &Client{
		now:      time.Now,
		sleep:    func(_ context.Context, _ time.Duration) error { return nil },
		provider: &fakeDNSProvider{timeout: 10 * time.Millisecond, interval: time.Millisecond},
		lookupCNAME: func(_ context.Context, name string) (string, error) {
			return name, nil
		},
		lookupTXT: func(_ context.Context, _ string) ([]string, error) {
			return []string{"other"}, nil
		},
	}

	err := client.waitForPropagation(context.Background(), "_acme-challenge.example.com", "expected")
	if err == nil {
		t.Fatal("expected a propagation timeout")
	}
}

// fakeACMEServer is a minimal stateful ACME v2 test server.
type fakeACMEServer struct {
	t *testing.T

	mu     sync.Mutex
	server *httptest.Server
	base   string
	nonce  atomic.Int64

	accountStatus   int
	accountLocation bool
	lastAccount     map[string]any

	domains []string
	authz   []fakeAuthzSpec

	finalizeStatus  string
	finalizeProblem *acme.ProblemDetails
	orderPollStatus string

	challengeSubmitted []bool

	certPEM   []byte
	issuerPEM []byte

	recorder *recorder
}

type fakeAuthzSpec struct {
	identifier    string
	wildcard      bool
	token         string
	initialStatus string
	pollStatus    string
	problem       *acme.ProblemDetails
}

func newFakeACMEServer(t *testing.T) *fakeACMEServer {
	return &fakeACMEServer{
		t:               t,
		accountStatus:   http.StatusCreated,
		accountLocation: true,
		finalizeStatus:  acme.StatusValid,
		orderPollStatus: acme.StatusValid,
		certPEM:         testCertificatePEM("leaf"),
		issuerPEM:       testCertificatePEM("issuer"),
		recorder:        &recorder{},
	}
}

func (s *fakeACMEServer) start(t *testing.T) {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/directory", s.handleDirectory)
	mux.HandleFunc("/nonce", s.handleNonce)
	mux.HandleFunc("/new-account", s.handleNewAccount)
	mux.HandleFunc("/new-order", s.handleNewOrder)
	mux.HandleFunc("/authz/", s.handleAuthorization)
	mux.HandleFunc("/challenge/", s.handleChallenge)
	mux.HandleFunc("/finalize", s.handleFinalize)
	mux.HandleFunc("/order/", s.handleOrder)
	mux.HandleFunc("/cert/", s.handleCertificate)

	s.server = httptest.NewServer(mux)
	s.base = s.server.URL
	s.challengeSubmitted = make([]bool, len(s.authz))

	t.Cleanup(s.server.Close)
}

func (s *fakeACMEServer) handleDirectory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"newNonce":   s.base + "/nonce",
		"newAccount": s.base + "/new-account",
		"newOrder":   s.base + "/new-order",
		"revokeCert": s.base + "/revoke-cert",
		"keyChange":  s.base + "/key-change",
	})
}

func (s *fakeACMEServer) handleNonce(w http.ResponseWriter, r *http.Request) {
	s.setNonce(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *fakeACMEServer) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	s.setNonce(w)

	payload := decodeJWSPayload(r)
	s.mu.Lock()
	s.lastAccount = payload
	status := s.accountStatus
	location := s.accountLocation
	s.mu.Unlock()

	if location {
		w.Header().Set("Location", s.base+"/account/1")
	}

	switch status {
	case http.StatusCreated, http.StatusOK:
		writeJSON(w, status, acme.Account{
			Status:  acme.StatusValid,
			Contact: []string{"mailto:admin@example.com"},
		})
	case http.StatusConflict:
		writeJSON(w, status, &acme.ProblemDetails{
			Type:       "urn:ietf:params:acme:error:malformed",
			Detail:     "account already exists",
			HTTPStatus: status,
		})
	default:
		writeJSON(w, status, &acme.ProblemDetails{
			Type:       "urn:ietf:params:acme:error:serverInternal",
			Detail:     "unexpected account status",
			HTTPStatus: status,
		})
	}
}

func (s *fakeACMEServer) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	s.setNonce(w)
	s.recorder.add("new-order")

	identifiers := s.identifiers()
	authorizations := make([]string, len(s.authz))
	for i := range s.authz {
		authorizations[i] = fmt.Sprintf("%s/authz/%d", s.base, i)
	}

	w.Header().Set("Location", s.base+"/order/1")

	writeJSON(w, http.StatusCreated, map[string]any{
		"status":         acme.StatusPending,
		"identifiers":    identifiers,
		"authorizations": authorizations,
		"finalize":       s.base + "/finalize",
	})
}

func (s *fakeACMEServer) handleAuthorization(w http.ResponseWriter, r *http.Request) {
	s.setNonce(w)

	index := pathIndex(r)
	if index < 0 || index >= len(s.authz) {
		http.NotFound(w, r)
		return
	}

	spec := s.authz[index]

	s.mu.Lock()
	submitted := s.challengeSubmitted[index]
	s.mu.Unlock()

	status := spec.initialStatus
	if status == "" {
		status = acme.StatusPending
	}

	if submitted {
		status = spec.pollStatus
		if status == "" {
			status = acme.StatusValid
		}
	}

	challengeStatus := acme.StatusPending
	switch status {
	case acme.StatusValid:
		challengeStatus = acme.StatusValid
	case acme.StatusInvalid:
		challengeStatus = acme.StatusInvalid
	}

	challenge := map[string]any{
		"type":   "dns-01",
		"url":    fmt.Sprintf("%s/challenge/%d", s.base, index),
		"token":  spec.token,
		"status": challengeStatus,
	}

	if challengeStatus == acme.StatusInvalid && spec.problem != nil {
		challenge["error"] = spec.problem
	}

	authorization := map[string]any{
		"status":     status,
		"identifier": map[string]string{"type": "dns", "value": spec.identifier},
		"challenges": []any{challenge},
	}

	if spec.wildcard {
		authorization["wildcard"] = true
	}

	writeJSON(w, http.StatusOK, authorization)
}

func (s *fakeACMEServer) handleChallenge(w http.ResponseWriter, r *http.Request) {
	s.setNonce(w)

	index := pathIndex(r)
	if index < 0 || index >= len(s.authz) {
		http.NotFound(w, r)
		return
	}

	s.mu.Lock()
	s.challengeSubmitted[index] = true
	s.mu.Unlock()

	s.recorder.add("challenge")

	w.Header().Set("Retry-After", "1")
	w.Header().Set("Link", fmt.Sprintf("<%s/authz/%d>; rel=\"up\"", s.base, index))

	writeJSON(w, http.StatusOK, map[string]any{
		"type":   "dns-01",
		"url":    fmt.Sprintf("%s/challenge/%d", s.base, index),
		"token":  s.authz[index].token,
		"status": acme.StatusPending,
	})
}

func (s *fakeACMEServer) handleFinalize(w http.ResponseWriter, r *http.Request) {
	s.setNonce(w)
	s.recorder.add("finalize")

	s.mu.Lock()
	status := s.finalizeStatus
	problem := s.finalizeProblem
	s.mu.Unlock()

	if status == "" {
		status = acme.StatusValid
	}

	order := map[string]any{
		"status":      status,
		"identifiers": s.identifiers(),
		"finalize":    s.base + "/finalize",
	}

	if status == acme.StatusValid {
		order["certificate"] = s.base + "/cert/1"
	}

	if status == acme.StatusInvalid && problem != nil {
		order["error"] = problem
	}

	writeJSON(w, http.StatusOK, order)
}

func (s *fakeACMEServer) handleOrder(w http.ResponseWriter, r *http.Request) {
	s.setNonce(w)
	s.recorder.add("order-poll")

	s.mu.Lock()
	status := s.orderPollStatus
	s.mu.Unlock()

	if status == "" {
		status = acme.StatusValid
	}

	order := map[string]any{
		"status":      status,
		"identifiers": s.identifiers(),
	}

	if status == acme.StatusValid {
		order["certificate"] = s.base + "/cert/1"
	}

	if status == acme.StatusInvalid {
		order["error"] = &acme.ProblemDetails{
			Type:       "urn:ietf:params:acme:error:serverInternal",
			Detail:     "order processing failed",
			HTTPStatus: http.StatusBadRequest,
		}
	}

	writeJSON(w, http.StatusOK, order)
}

func (s *fakeACMEServer) handleCertificate(w http.ResponseWriter, r *http.Request) {
	s.setNonce(w)
	s.recorder.add("certificate")

	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	_, _ = w.Write(append(append([]byte(nil), s.certPEM...), s.issuerPEM...))
}

func (s *fakeACMEServer) setNonce(w http.ResponseWriter) {
	w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", s.nonce.Add(1)))
}

func (s *fakeACMEServer) identifiers() []acme.Identifier {
	identifiers := make([]acme.Identifier, 0, len(s.domains))

	for _, domain := range s.domains {
		typ := "dns"
		if net.ParseIP(domain) != nil {
			typ = "ip"
		}

		identifiers = append(identifiers, acme.Identifier{Type: typ, Value: domain})
	}

	return identifiers
}

func (s *fakeACMEServer) accountPayload() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.lastAccount
}

func pathIndex(r *http.Request) int {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) == 0 {
		return -1
	}

	index, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil {
		return -1
	}

	return index
}

func decodeJWSPayload(r *http.Request) map[string]any {
	var envelope struct {
		Payload string `json:"payload"`
	}

	if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
		return nil
	}

	raw, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return nil
	}

	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil
	}

	return payload
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func testCertificatePEM(label string) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(label)})
}

type recorder struct {
	mu     sync.Mutex
	events []string
}

func (r *recorder) add(event string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.events = append(r.events, event)
}

func (r *recorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]string(nil), r.events...)
}

func eventIndex(events []string, event string) int {
	for i, candidate := range events {
		if candidate == event {
			return i
		}
	}

	return -1
}

func countEvents(events []string, event string) int {
	count := 0
	for _, candidate := range events {
		if candidate == event {
			count++
		}
	}

	return count
}

type dnsCall struct {
	domain  string
	token   string
	keyAuth string
}

type fakeDNSProvider struct {
	mu sync.Mutex

	recorder *recorder

	records      map[string][]string
	presentCalls []dnsCall
	cleanupCalls []dnsCall

	presentErr error

	timeout  time.Duration
	interval time.Duration
}

func newFakeDNSProvider(rec *recorder) *fakeDNSProvider {
	return &fakeDNSProvider{
		recorder: rec,
		records:  make(map[string][]string),
	}
}

func (p *fakeDNSProvider) Present(domain, token, keyAuth string) error {
	if p.presentErr != nil {
		return p.presentErr
	}

	name := dns01RecordName(domain)
	value := dns01TXTValue(keyAuth)

	p.mu.Lock()
	p.records[name] = append(p.records[name], value)
	p.presentCalls = append(p.presentCalls, dnsCall{domain: domain, token: token, keyAuth: keyAuth})
	p.mu.Unlock()

	if p.recorder != nil {
		p.recorder.add("present:" + domain)
	}

	return nil
}

func (p *fakeDNSProvider) CleanUp(domain, token, keyAuth string) error {
	p.mu.Lock()
	p.cleanupCalls = append(p.cleanupCalls, dnsCall{domain: domain, token: token, keyAuth: keyAuth})
	p.mu.Unlock()

	if p.recorder != nil {
		p.recorder.add("cleanup:" + domain)
	}

	return nil
}

func (p *fakeDNSProvider) Timeout() (time.Duration, time.Duration) {
	return p.timeout, p.interval
}

func (p *fakeDNSProvider) lookupTXT(_ context.Context, name string) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	records := p.records[name]
	if len(records) == 0 {
		return nil, &net.DNSError{Err: "not found", Name: name, IsNotFound: true}
	}

	return append([]string(nil), records...), nil
}

// recordingDNSProvider implements dnsprovider.Provider and
// dnsprovider.RecordWriter. The ACME client must detect RecordWriter and pass
// full records, so the legacy Present/CleanUp methods are expected to stay
// unused.
type recordingDNSProvider struct {
	mu sync.Mutex

	recorder *recorder
	records  map[string][]string

	presentCalls []dnsprovider.Record
	cleanupCalls []dnsprovider.Record
	legacyCalls  int

	// presentErr makes PresentRecord fail after the record was written, so
	// tests can verify that the client still cleans it up.
	presentErr error
}

func newRecordingDNSProvider(rec *recorder) *recordingDNSProvider {
	return &recordingDNSProvider{
		recorder: rec,
		records:  make(map[string][]string),
	}
}

func (p *recordingDNSProvider) Present(_, _, _ string) error {
	p.mu.Lock()
	p.legacyCalls++
	p.mu.Unlock()

	return errors.New("legacy Present must not be called for a RecordWriter provider")
}

func (p *recordingDNSProvider) CleanUp(_, _, _ string) error {
	p.mu.Lock()
	p.legacyCalls++
	p.mu.Unlock()

	return errors.New("legacy CleanUp must not be called for a RecordWriter provider")
}

func (p *recordingDNSProvider) PresentRecord(record dnsprovider.Record) error {
	p.mu.Lock()
	p.presentCalls = append(p.presentCalls, record)
	p.records[record.Name] = append(p.records[record.Name], record.Value)
	err := p.presentErr
	p.mu.Unlock()

	if p.recorder != nil {
		p.recorder.add("present:" + record.Name)
	}

	return err
}

func (p *recordingDNSProvider) CleanUpRecord(record dnsprovider.Record) error {
	p.mu.Lock()
	p.cleanupCalls = append(p.cleanupCalls, record)
	p.mu.Unlock()

	if p.recorder != nil {
		p.recorder.add("cleanup:" + record.Name)
	}

	return nil
}

func (p *recordingDNSProvider) Timeout() (time.Duration, time.Duration) {
	return 0, 0
}

func (p *recordingDNSProvider) lookupTXT(_ context.Context, name string) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	records := p.records[name]
	if len(records) == 0 {
		return nil, &net.DNSError{Err: "not found", Name: name, IsNotFound: true}
	}

	return append([]string(nil), records...), nil
}

func configureRecordDNS(client *Client, provider *recordingDNSProvider) {
	if err := client.SetDNS01Provider(provider); err != nil {
		panic(err)
	}

	client.lookupCNAME = func(_ context.Context, name string) (string, error) {
		return name, nil
	}

	client.lookupTXT = provider.lookupTXT
}

func configureDNS(client *Client, provider *fakeDNSProvider) {
	if err := client.SetDNS01Provider(provider); err != nil {
		panic(err)
	}

	client.lookupCNAME = func(_ context.Context, name string) (string, error) {
		return name, nil
	}

	client.lookupTXT = provider.lookupTXT
}

func newTestClient(t *testing.T, server *fakeACMEServer) *Client {
	t.Helper()

	key, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		t.Fatalf("generate account key: %v", err)
	}

	client, err := NewClient(server.server.Client(), "acmeclient-test", server.base+"/directory", key, certcrypto.EC256)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	client.sleep = func(context.Context, time.Duration) error { return nil }

	return client
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}

	return false
}
