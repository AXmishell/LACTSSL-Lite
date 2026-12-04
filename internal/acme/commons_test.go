package acme

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestDirectoryJSON(t *testing.T) {
	dir := Directory{
		NewNonceURL:   "https://ca.example/nonce",
		NewAccountURL: "https://ca.example/account",
		NewOrderURL:   "https://ca.example/order",
		RevokeCertURL: "https://ca.example/revoke",
		RenewalInfo:   "https://ca.example/renewal",
		Meta: Meta{
			TermsOfService:          "https://ca.example/tos",
			ExternalAccountRequired: true,
			Profiles:                map[string]string{"short": "short lived"},
		},
	}

	raw, err := json.Marshal(dir)
	if err != nil {
		t.Fatalf("marshal directory: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal directory: %v", err)
	}

	for _, key := range []string{"newNonce", "newAccount", "newOrder", "revokeCert", "renewalInfo", "meta"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("directory JSON is missing key %q: %s", key, raw)
		}
	}

	meta, ok := decoded["meta"].(map[string]any)
	if !ok {
		t.Fatalf("meta is not an object: %s", raw)
	}

	if meta["externalAccountRequired"] != true {
		t.Errorf("unexpected externalAccountRequired: %v", meta["externalAccountRequired"])
	}

	if _, ok := meta["profiles"]; !ok {
		t.Errorf("meta JSON is missing profiles: %s", raw)
	}
}

func TestOrderJSONAndErr(t *testing.T) {
	raw := []byte(`{
		"status": "pending",
		"expires": "2026-01-01T00:00:00Z",
		"identifiers": [
			{"type": "dns", "value": "example.com"},
			{"type": "ip", "value": "192.0.2.1"}
		],
		"profile": "shortlived",
		"notBefore": "2026-01-01T00:00:00Z",
		"notAfter": "2026-02-01T00:00:00Z",
		"authorizations": ["https://ca.example/authz/1"],
		"finalize": "https://ca.example/finalize/1",
		"certificate": "https://ca.example/cert/1",
		"replaces": "cert-id"
	}`)

	var order Order
	if err := json.Unmarshal(raw, &order); err != nil {
		t.Fatalf("unmarshal order: %v", err)
	}

	if order.Status != StatusPending {
		t.Errorf("status = %q", order.Status)
	}

	if len(order.Identifiers) != 2 || order.Identifiers[1].Type != "ip" {
		t.Errorf("unexpected identifiers: %+v", order.Identifiers)
	}

	if order.Profile != "shortlived" || order.Replaces != "cert-id" {
		t.Errorf("unexpected optional fields: %+v", order)
	}

	if order.Err() != nil {
		t.Errorf("unexpected order error: %v", order.Err())
	}

	var invalid Order
	if err := json.Unmarshal([]byte(`{"status":"invalid","error":{"type":"urn:ietf:params:acme:error:badCSR","detail":"nope"}}`), &invalid); err != nil {
		t.Fatalf("unmarshal invalid order: %v", err)
	}

	var problem *ProblemDetails
	if !errors.As(invalid.Err(), &problem) {
		t.Fatalf("order error is not a ProblemDetails: %v", invalid.Err())
	}

	if problem.Type != "urn:ietf:params:acme:error:badCSR" {
		t.Errorf("unexpected problem type: %q", problem.Type)
	}
}

func TestAuthorizationAndChallengeJSON(t *testing.T) {
	raw := []byte(`{
		"status": "pending",
		"expires": "2026-01-01T00:00:00Z",
		"identifier": {"type": "dns", "value": "example.com"},
		"wildcard": true,
		"challenges": [{
			"type": "dns-01",
			"url": "https://ca.example/chlg/1",
			"status": "pending",
			"validated": "2026-01-02T00:00:00Z",
			"token": "token-value",
			"keyAuthorization": "token-value.thumbprint"
		}]
	}`)

	var authz Authorization
	if err := json.Unmarshal(raw, &authz); err != nil {
		t.Fatalf("unmarshal authorization: %v", err)
	}

	if authz.Identifier.Value != "example.com" || !authz.Wildcard {
		t.Errorf("unexpected authorization: %+v", authz)
	}

	if authz.Expires.IsZero() || authz.Expires.Year() != 2026 {
		t.Errorf("expires not parsed: %v", authz.Expires)
	}

	if len(authz.Challenges) != 1 {
		t.Fatalf("unexpected challenges: %+v", authz.Challenges)
	}

	challenge := authz.Challenges[0]
	if challenge.Token != "token-value" || challenge.Validated.IsZero() {
		t.Errorf("unexpected challenge: %+v", challenge)
	}

	if challenge.Err() != nil {
		t.Errorf("unexpected challenge error: %v", challenge.Err())
	}
}

func TestMarshalChallengeOmitsZeroTimes(t *testing.T) {
	raw, err := json.Marshal(Challenge{Type: "dns-01", URL: "https://ca/chlg/1", Status: StatusPending, Token: "tok"})
	if err != nil {
		t.Fatalf("marshal challenge: %v", err)
	}

	if strings.Contains(string(raw), "validated") {
		t.Errorf("zero validated time should be omitted: %s", raw)
	}

	var authz Authorization
	raw, err = json.Marshal(authz)
	if err != nil {
		t.Fatalf("marshal authorization: %v", err)
	}

	if strings.Contains(string(raw), "expires") {
		t.Errorf("zero expires time should be omitted: %s", raw)
	}
}

func TestProblemDetailsError(t *testing.T) {
	problem := &ProblemDetails{
		Type:       BadNonceErr,
		Detail:     "the nonce was stale",
		HTTPStatus: 400,
		Instance:   "https://ca.example/problems/1",
		SubProblems: []SubProblem{
			{Type: "urn:ietf:params:acme:error:rejectedIdentifier", Detail: "no", Identifier: Identifier{Type: "dns", Value: "example.com"}},
		},
		Method: "POST",
		URL:    "https://ca.example/order",
	}

	msg := problem.Error()

	for _, want := range []string{
		"acme: error: 400",
		"POST",
		"https://ca.example/order",
		BadNonceErr,
		"the nonce was stale",
		"rejectedIdentifier",
		"https://ca.example/problems/1",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error message %q does not contain %q", msg, want)
		}
	}
}

func TestSpecialErrorUnwrap(t *testing.T) {
	problem := &ProblemDetails{Type: BadNonceErr, HTTPStatus: 400}

	var problemTarget *ProblemDetails
	if !errors.As(&NonceError{ProblemDetails: problem}, &problemTarget) {
		t.Fatal("NonceError does not unwrap to ProblemDetails")
	}

	var nonceTarget *NonceError
	if !errors.As(error(&NonceError{ProblemDetails: problem}), &nonceTarget) {
		t.Fatal("errors.As failed for NonceError")
	}

	rateLimited := &RateLimitedError{ProblemDetails: &ProblemDetails{Type: RateLimitedErr, HTTPStatus: 429}, RetryAfter: "3600"}
	if rateLimited.RetryAfter != "3600" || !errors.Is(rateLimited, rateLimited.ProblemDetails) {
		t.Errorf("unexpected rate limited error: %+v", rateLimited)
	}

	var replacedTarget *AlreadyReplacedError
	if !errors.As(error(&AlreadyReplacedError{ProblemDetails: &ProblemDetails{Type: AlreadyReplacedErr}}), &replacedTarget) {
		t.Fatal("errors.As failed for AlreadyReplacedError")
	}

	if got := (&RateLimitedError{ProblemDetails: &ProblemDetails{HTTPStatus: 429}, RetryAfter: "1s"}).Unwrap(); got == nil {
		t.Fatal("RateLimitedError.Unwrap returned nil")
	}
}
