package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"lactssl/internal/acme"
)

func TestAccountNew(t *testing.T) {
	ca := newTestCA(t)

	ca.mux.HandleFunc("/new-acct", func(w http.ResponseWriter, r *http.Request) {
		body := readJWS(t, r)
		header := decodeProtected(t, body)

		if header["alg"] != "ES256" {
			t.Errorf("unexpected alg: %v", header["alg"])
		}

		if _, ok := header["kid"]; ok {
			t.Errorf("new account request must embed a JWK, not a kid: %v", header)
		}

		jwk, ok := header["jwk"].(map[string]any)
		if !ok {
			t.Fatalf("protected header has no JWK: %v", header)
		}

		if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
			t.Errorf("unexpected JWK: %v", jwk)
		}

		if nonce, _ := header["nonce"].(string); nonce == "" {
			t.Errorf("protected header has no nonce: %v", header)
		}

		if ua := r.Header.Get("User-Agent"); !strings.Contains(ua, "lactssl-test") {
			t.Errorf("unexpected user agent: %q", ua)
		}

		payload := decodePayload(t, body)
		var account acme.Account
		if err := json.Unmarshal(payload, &account); err != nil {
			t.Errorf("unmarshal account payload: %v", err)
		}

		if !account.TermsOfServiceAgreed {
			t.Errorf("terms of service agreement not sent: %s", payload)
		}

		w.Header().Set("Replay-Nonce", "account-nonce")
		w.Header().Set("Location", ca.base+"/acct/123")
		writeJSON(t, w, http.StatusCreated, map[string]any{"status": acme.StatusValid})
	})

	core := ca.core(t, "")

	account, err := core.Accounts.New(acme.Account{TermsOfServiceAgreed: true})
	if err != nil {
		t.Fatalf("create account: %v", err)
	}

	wantLocation := ca.base + "/acct/123"

	if account.Location != wantLocation {
		t.Errorf("location = %q, want %q", account.Location, wantLocation)
	}

	if account.Status != acme.StatusValid {
		t.Errorf("status = %q", account.Status)
	}

	if core.jws.kid != wantLocation {
		t.Errorf("core kid = %q, want %q", core.jws.kid, wantLocation)
	}
}

func TestAccountNewSetsKIDOnSubsequentRequests(t *testing.T) {
	ca := newTestCA(t)

	ca.mux.HandleFunc("/new-acct", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "n1")
		w.Header().Set("Location", ca.base+"/acct/42")
		writeJSON(t, w, http.StatusCreated, map[string]any{"status": acme.StatusValid})
	})

	var kid string
	ca.mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
		header := decodeProtected(t, readJWS(t, r))
		kid, _ = header["kid"].(string)

		writeJSON(t, w, http.StatusCreated, map[string]any{
			"status":      acme.StatusPending,
			"identifiers": []map[string]string{{"type": "dns", "value": "example.com"}},
		})
	})

	core := ca.core(t, "")

	if _, err := core.Accounts.New(acme.Account{}); err != nil {
		t.Fatalf("create account: %v", err)
	}

	if _, err := core.Orders.New([]string{"example.com"}); err != nil {
		t.Fatalf("create order: %v", err)
	}

	if kid != ca.base+"/acct/42" {
		t.Errorf("order request kid = %q", kid)
	}
}

func TestAccountNewAlreadyExists(t *testing.T) {
	ca := newTestCA(t)

	ca.mux.HandleFunc("/new-acct", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "n1")
		w.Header().Set("Location", ca.base+"/acct/existing")
		writeJSON(t, w, http.StatusOK, map[string]any{"status": acme.StatusValid})
	})

	core := ca.core(t, "")

	account, err := core.Accounts.New(acme.Account{})
	if err != nil {
		t.Fatalf("look up existing account: %v", err)
	}

	if account.Location != ca.base+"/acct/existing" {
		t.Errorf("location = %q", account.Location)
	}
}

func TestAccountNewConflictPreservesLocation(t *testing.T) {
	ca := newTestCA(t)

	ca.mux.HandleFunc("/new-acct", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "n1")
		w.Header().Set("Location", ca.base+"/acct/conflict")
		writeProblem(t, w, http.StatusConflict, "urn:ietf:params:acme:error:accountAlreadyExists", "account exists")
	})

	core := ca.core(t, "")

	account, err := core.Accounts.New(acme.Account{})
	if err == nil {
		t.Fatal("expected an error")
	}

	var problem *acme.ProblemDetails
	if !errors.As(err, &problem) {
		t.Fatalf("error is not a ProblemDetails: %v", err)
	}

	if problem.HTTPStatus != http.StatusConflict {
		t.Errorf("problem status = %d", problem.HTTPStatus)
	}

	if account.Location != ca.base+"/acct/conflict" {
		t.Errorf("location on error = %q", account.Location)
	}

	if core.jws.kid != ca.base+"/acct/conflict" {
		t.Errorf("core kid = %q", core.jws.kid)
	}
}

func TestAccountNewBadNonceRetry(t *testing.T) {
	ca := newTestCA(t)

	attempts := 0

	ca.mux.HandleFunc("/new-acct", func(w http.ResponseWriter, r *http.Request) {
		attempts++

		header := decodeProtected(t, readJWS(t, r))

		if attempts == 1 {
			w.Header().Set("Replay-Nonce", "fresh-nonce")
			writeProblem(t, w, http.StatusBadRequest, acme.BadNonceErr, "stale nonce")
			return
		}

		if nonce, _ := header["nonce"].(string); nonce != "fresh-nonce" {
			t.Errorf("retry used nonce %q, want %q", nonce, "fresh-nonce")
		}

		w.Header().Set("Replay-Nonce", "next-nonce")
		w.Header().Set("Location", ca.base+"/acct/1")
		writeJSON(t, w, http.StatusCreated, map[string]any{"status": acme.StatusValid})
	})

	core := ca.core(t, "")

	account, err := core.Accounts.New(acme.Account{})
	if err != nil {
		t.Fatalf("create account after bad nonce: %v", err)
	}

	if attempts != 2 {
		t.Errorf("attempts = %d, want 2", attempts)
	}

	if account.Location != ca.base+"/acct/1" {
		t.Errorf("location = %q", account.Location)
	}
}

func TestAccountRateLimited(t *testing.T) {
	ca := newTestCA(t)

	ca.mux.HandleFunc("/new-acct", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "120")
		w.Header().Set("Replay-Nonce", "n1")
		writeProblem(t, w, http.StatusTooManyRequests, acme.RateLimitedErr, "too many accounts")
	})

	core := ca.core(t, "")

	_, err := core.Accounts.New(acme.Account{})
	if err == nil {
		t.Fatal("expected an error")
	}

	var rateLimited *acme.RateLimitedError
	if !errors.As(err, &rateLimited) {
		t.Fatalf("error is not a RateLimitedError: %v", err)
	}

	if rateLimited.RetryAfter != "120" {
		t.Errorf("retry after = %q", rateLimited.RetryAfter)
	}

	var problem *acme.ProblemDetails
	if !errors.As(err, &problem) {
		t.Fatalf("error is not a ProblemDetails: %v", err)
	}

	if problem.HTTPStatus != http.StatusTooManyRequests {
		t.Errorf("problem status = %d", problem.HTTPStatus)
	}

	if problem.Method != http.MethodPost {
		t.Errorf("problem method = %q", problem.Method)
	}
}

func TestAccountNewEAB(t *testing.T) {
	ca := newTestCA(t)

	hmacKey := bytes.Repeat([]byte{0x42}, 32)
	hmacEncoded := base64.URLEncoding.EncodeToString(hmacKey) // padded on purpose
	const eabKID = "eab-kid-1"

	ca.mux.HandleFunc("/new-acct", func(w http.ResponseWriter, r *http.Request) {
		body := readJWS(t, r)

		payload := decodePayload(t, body)

		var account struct {
			ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
		}
		if err := json.Unmarshal(payload, &account); err != nil {
			t.Fatalf("unmarshal account payload: %v", err)
		}

		if len(account.ExternalAccountBinding) == 0 {
			t.Fatalf("externalAccountBinding is missing: %s", payload)
		}

		var eab jwsBody
		if err := json.Unmarshal(account.ExternalAccountBinding, &eab); err != nil {
			t.Fatalf("unmarshal EAB JWS: %v", err)
		}

		eabHeader := decodeProtected(t, eab)

		if eabHeader["alg"] != "HS256" {
			t.Errorf("EAB alg = %v", eabHeader["alg"])
		}

		if eabHeader["kid"] != eabKID {
			t.Errorf("EAB kid = %v", eabHeader["kid"])
		}

		if eabHeader["url"] != ca.base+"/new-acct" {
			t.Errorf("EAB url = %v", eabHeader["url"])
		}

		if _, ok := eabHeader["nonce"]; ok {
			t.Errorf("EAB must not contain a nonce: %v", eabHeader)
		}

		eabPayload := decodePayload(t, eab)

		var payloadJWK map[string]string
		if err := json.Unmarshal(eabPayload, &payloadJWK); err != nil {
			t.Fatalf("unmarshal EAB payload: %v", err)
		}

		accountJWK, err := publicJWK(ca.accountKey)
		if err != nil {
			t.Fatalf("account JWK: %v", err)
		}

		for key, want := range accountJWK {
			if payloadJWK[key] != want {
				t.Errorf("EAB payload JWK[%q] = %q, want %q", key, payloadJWK[key], want)
			}
		}

		signature, err := base64.RawURLEncoding.DecodeString(eab.Signature)
		if err != nil {
			t.Fatalf("decode EAB signature: %v", err)
		}

		mac := hmac.New(sha256.New, hmacKey)
		mac.Write([]byte(eab.Protected + "." + eab.Payload))

		if !hmac.Equal(signature, mac.Sum(nil)) {
			t.Error("EAB signature does not verify")
		}

		w.Header().Set("Replay-Nonce", "n1")
		w.Header().Set("Location", ca.base+"/acct/eab")
		writeJSON(t, w, http.StatusCreated, map[string]any{"status": acme.StatusValid})
	})

	core := ca.core(t, "")

	account, err := core.Accounts.NewEAB(acme.Account{}, eabKID, hmacEncoded)
	if err != nil {
		t.Fatalf("create EAB account: %v", err)
	}

	if account.Location != ca.base+"/acct/eab" {
		t.Errorf("location = %q", account.Location)
	}
}
