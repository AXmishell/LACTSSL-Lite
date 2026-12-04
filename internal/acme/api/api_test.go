package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lactssl/internal/acme"
)

func testPrivateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	return key
}

func TestNewAndGetDirectory(t *testing.T) {
	ca := newTestCA(t)

	core := ca.core(t, "")

	dir := core.GetDirectory()
	if dir.NewNonceURL != ca.base+"/nonce" || dir.NewAccountURL != ca.base+"/new-acct" || dir.NewOrderURL != ca.base+"/new-order" {
		t.Errorf("unexpected directory: %+v", dir)
	}

	if core.HTTPClient == nil {
		t.Error("HTTPClient is nil")
	}
}

func TestNewDirectoryResolvesRelativeEndpoints(t *testing.T) {
	mux := http.NewServeMux()

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	mux.HandleFunc("/dir", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, http.StatusOK, map[string]string{
			"newNonce":   "/nonce",
			"newAccount": "/new-acct",
			"newOrder":   "/new-order",
		})
	})

	core, err := New(srv.Client(), "test", srv.URL+"/dir", "", testPrivateKey(t))
	if err != nil {
		t.Fatalf("create core: %v", err)
	}

	dir := core.GetDirectory()
	if dir.NewAccountURL != srv.URL+"/new-acct" || dir.NewOrderURL != srv.URL+"/new-order" {
		t.Errorf("relative endpoints not resolved: %+v", dir)
	}
}

func TestNewDirectoryMissingEndpoints(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "missing newAccount",
			body: `{"newOrder":"https://ca.example/order"}`,
			want: "newAccount",
		},
		{
			name: "missing newOrder",
			body: `{"newAccount":"https://ca.example/account"}`,
			want: "newOrder",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(test.body))
			}))
			t.Cleanup(srv.Close)

			_, err := New(srv.Client(), "test", srv.URL, "", testPrivateKey(t))
			if err == nil {
				t.Fatal("expected an error")
			}

			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("error %q does not mention %q", err, test.want)
			}
		})
	}
}

func TestNewRequiresPrivateKey(t *testing.T) {
	if _, err := New(nil, "test", "https://ca.example/dir", "", nil); err == nil {
		t.Fatal("expected an error")
	}
}

func TestBadNonceRetryGivesUp(t *testing.T) {
	ca := newTestCA(t)

	attempts := 0

	ca.mux.HandleFunc("/new-acct", func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		w.Header().Set("Replay-Nonce", "another")
		writeProblem(t, w, http.StatusBadRequest, acme.BadNonceErr, "stale")
	})

	core := ca.core(t, "")
	core.retryInitial = 5 * time.Millisecond
	core.retryBudget = 30 * time.Millisecond

	_, err := core.Accounts.New(acme.Account{})
	if err == nil {
		t.Fatal("expected an error")
	}

	var nonceErr *acme.NonceError
	if !errors.As(err, &nonceErr) {
		t.Fatalf("error is not a NonceError: %v", err)
	}

	if attempts < 2 {
		t.Errorf("expected retries, got %d attempt(s)", attempts)
	}
}

func TestParseRetryAfter(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    time.Duration
		wantErr bool
	}{
		{name: "empty", value: "", want: 0},
		{name: "seconds", value: "120", want: 120 * time.Second},
		{name: "negative", value: "-5", want: 0},
		{name: "invalid", value: "soon", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseRetryAfter(test.value)
			if test.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != test.want {
				t.Errorf("duration = %v, want %v", got, test.want)
			}
		})
	}

	future := time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)

	got, err := ParseRetryAfter(future)
	if err != nil {
		t.Fatalf("parse HTTP date: %v", err)
	}

	if got < 80*time.Second || got > 90*time.Second {
		t.Errorf("HTTP date duration out of range: %v", got)
	}
}

func TestProblemDetailsStillExposedForGenericErrors(t *testing.T) {
	ca := newTestCA(t)

	ca.mux.HandleFunc("/new-acct", func(w http.ResponseWriter, _ *http.Request) {
		writeProblem(t, w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", "denied")
	})

	core := ca.core(t, "")

	_, err := core.Accounts.New(acme.Account{})
	if err == nil {
		t.Fatal("expected an error")
	}

	var problem *acme.ProblemDetails
	if !errors.As(err, &problem) {
		t.Fatalf("error is not a ProblemDetails: %v", err)
	}

	if problem.HTTPStatus != http.StatusForbidden || problem.Type != "urn:ietf:params:acme:error:unauthorized" {
		t.Errorf("unexpected problem: %+v", problem)
	}
}

func TestProblemDetailsNonJSONBody(t *testing.T) {
	ca := newTestCA(t)

	ca.mux.HandleFunc("/new-acct", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream unavailable"))
	})

	core := ca.core(t, "")

	_, err := core.Accounts.New(acme.Account{})
	if err == nil {
		t.Fatal("expected an error")
	}

	var problem *acme.ProblemDetails
	if !errors.As(err, &problem) {
		t.Fatalf("error is not a ProblemDetails: %v", err)
	}

	if problem.HTTPStatus != http.StatusBadGateway {
		t.Errorf("status = %d", problem.HTTPStatus)
	}

	if !strings.Contains(problem.Detail, "upstream unavailable") {
		t.Errorf("detail = %q", problem.Detail)
	}
}

func TestDirectoryJSONDecoding(t *testing.T) {
	raw := []byte(`{"newNonce":"n","newAccount":"a","newOrder":"o","newAuthz":"z","revokeCert":"r","keyChange":"k","meta":{"caaIdentities":["ca.example"],"externalAccountRequired":true}}`)

	var dir acme.Directory
	if err := json.Unmarshal(raw, &dir); err != nil {
		t.Fatalf("unmarshal directory: %v", err)
	}

	if dir.NewAuthzURL != "z" || dir.KeyChangeURL != "k" || dir.RevokeCertURL != "r" {
		t.Errorf("unexpected directory: %+v", dir)
	}

	if !dir.Meta.ExternalAccountRequired || len(dir.Meta.CaaIdentities) != 1 {
		t.Errorf("unexpected meta: %+v", dir.Meta)
	}
}
