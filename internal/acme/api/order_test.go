package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"lactssl/internal/acme"
)

func TestOrderNewDeduplicatesAndTypesIdentifiers(t *testing.T) {
	ca := newTestCA(t)

	ca.mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
		payload := decodePayload(t, readJWS(t, r))

		var req acme.Order
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatalf("unmarshal order request: %v", err)
		}

		if len(req.Identifiers) != 3 {
			t.Fatalf("identifiers = %+v, want 3 entries", req.Identifiers)
		}

		want := map[string]string{
			"example.com": "dns",
			"192.0.2.1":   "ip",
			"2001:db8::1": "ip",
		}

		for _, identifier := range req.Identifiers {
			if want[identifier.Value] != identifier.Type {
				t.Errorf("identifier %q has type %q, want %q", identifier.Value, identifier.Type, want[identifier.Value])
			}
		}

		// Return the identifiers in a different order: deduplication and
		// reordering by the server must be tolerated.
		reversed := []acme.Identifier{req.Identifiers[2], req.Identifiers[1], req.Identifiers[0]}

		w.Header().Set("Replay-Nonce", "n1")
		w.Header().Set("Location", "/order/abc")
		writeJSON(t, w, http.StatusCreated, map[string]any{
			"status":         acme.StatusPending,
			"identifiers":    reversed,
			"finalize":       ca.base + "/finalize/abc",
			"authorizations": []string{ca.base + "/authz/1"},
		})
	})

	core := ca.core(t, "")

	order, err := core.Orders.New([]string{"example.com", "192.0.2.1", "example.com", "2001:db8::1"})
	if err != nil {
		t.Fatalf("create order: %v", err)
	}

	if order.Location != ca.base+"/order/abc" {
		t.Errorf("location = %q", order.Location)
	}

	if order.Status != acme.StatusPending {
		t.Errorf("status = %q", order.Status)
	}

	if len(order.Authorizations) != 1 || order.Finalize == "" {
		t.Errorf("unexpected order: %+v", order)
	}
}

func TestOrderNewWithOptions(t *testing.T) {
	ca := newTestCA(t)

	notBefore := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	notAfter := notBefore.Add(90 * 24 * time.Hour)

	var got acme.Order

	ca.mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
		if err := json.Unmarshal(decodePayload(t, readJWS(t, r)), &got); err != nil {
			t.Fatalf("unmarshal order request: %v", err)
		}

		w.Header().Set("Replay-Nonce", "n1")
		writeJSON(t, w, http.StatusCreated, map[string]any{
			"status":      acme.StatusPending,
			"identifiers": got.Identifiers,
		})
	})

	core := ca.core(t, "")

	if _, err := core.Orders.NewWithOptions([]string{"example.com"}, &OrderOptions{
		NotBefore: notBefore,
		NotAfter:  notAfter,
		Profile:   "shortlived",
	}); err != nil {
		t.Fatalf("create order: %v", err)
	}

	if got.Profile != "shortlived" {
		t.Errorf("profile = %q", got.Profile)
	}

	if got.NotBefore != notBefore.Format(time.RFC3339) || got.NotAfter != notAfter.Format(time.RFC3339) {
		t.Errorf("unexpected validity: %q .. %q", got.NotBefore, got.NotAfter)
	}

	if got.Replaces != "" {
		t.Errorf("replaces must not be sent when renewalInfo is absent: %q", got.Replaces)
	}
}

func TestOrderNewWithChallengeType(t *testing.T) {
	ca := newTestCA(t)

	var got acme.Order

	ca.mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
		if err := json.Unmarshal(decodePayload(t, readJWS(t, r)), &got); err != nil {
			t.Fatalf("unmarshal order request: %v", err)
		}

		w.Header().Set("Replay-Nonce", "n1")
		writeJSON(t, w, http.StatusCreated, map[string]any{
			"status":      acme.StatusPending,
			"identifiers": got.Identifiers,
		})
	})

	core := ca.core(t, "")

	if _, err := core.Orders.NewWithOptions([]string{"example.com", "192.0.2.1"}, &OrderOptions{
		ChallengeType: "dns-01",
	}); err != nil {
		t.Fatalf("create order: %v", err)
	}

	if len(got.Identifiers) != 2 {
		t.Fatalf("identifiers = %+v, want 2 entries", got.Identifiers)
	}
	for _, identifier := range got.Identifiers {
		want := ""
		if identifier.Type == "dns" {
			want = "dns-01"
		}
		if identifier.ChallengeType != want {
			t.Errorf("identifier %q challengeType = %q, want %q", identifier.Value, identifier.ChallengeType, want)
		}
	}
}

func TestOrderGet(t *testing.T) {
	ca := newTestCA(t)

	ca.mux.HandleFunc("/order/1", func(w http.ResponseWriter, r *http.Request) {
		body := readJWS(t, r)
		if payload := decodePayload(t, body); len(payload) != 0 {
			t.Errorf("POST-as-GET payload = %q, want empty", payload)
		}

		w.Header().Set("Replay-Nonce", "n1")
		w.Header().Set("Location", "/order/1")
		writeJSON(t, w, http.StatusOK, map[string]any{
			"status":      acme.StatusValid,
			"identifiers": []map[string]string{{"type": "dns", "value": "example.com"}},
			"certificate": ca.base + "/cert/1",
		})
	})

	core := ca.core(t, ca.base+"/acct/1")

	order, err := core.Orders.Get(ca.base + "/order/1")
	if err != nil {
		t.Fatalf("get order: %v", err)
	}

	if order.Status != acme.StatusValid || order.Certificate != ca.base+"/cert/1" {
		t.Errorf("unexpected order: %+v", order)
	}

	if order.Location != ca.base+"/order/1" {
		t.Errorf("location = %q", order.Location)
	}
}

func TestOrderUpdateForCSRInvalid(t *testing.T) {
	ca := newTestCA(t)

	csr := []byte{0x30, 0x82, 0x01, 0x00, 0xde, 0xad, 0xbe, 0xef}

	ca.mux.HandleFunc("/finalize/1", func(w http.ResponseWriter, r *http.Request) {
		payload := decodePayload(t, readJWS(t, r))

		var msg acme.CSRMessage
		if err := json.Unmarshal(payload, &msg); err != nil {
			t.Fatalf("unmarshal CSR message: %v", err)
		}

		decoded, err := base64.RawURLEncoding.DecodeString(msg.Csr)
		if err != nil {
			t.Errorf("CSR is not raw base64url: %v", err)
		}

		if string(decoded) != string(csr) {
			t.Errorf("CSR round trip mismatch: %x != %x", decoded, csr)
		}

		if strings.Contains(msg.Csr, "=") {
			t.Errorf("CSR must not be padded: %q", msg.Csr)
		}

		w.Header().Set("Replay-Nonce", "n1")
		writeJSON(t, w, http.StatusOK, map[string]any{
			"status": acme.StatusInvalid,
			"error": map[string]any{
				"type":   "urn:ietf:params:acme:error:badCSR",
				"detail": "the CSR is invalid",
				"status": 400,
			},
		})
	})

	core := ca.core(t, ca.base+"/acct/1")

	_, err := core.Orders.UpdateForCSR(ca.base+"/finalize/1", csr)
	if err == nil {
		t.Fatal("expected an error")
	}

	var problem *acme.ProblemDetails
	if !errors.As(err, &problem) {
		t.Fatalf("error does not wrap the order problem: %v", err)
	}

	if problem.Type != "urn:ietf:params:acme:error:badCSR" {
		t.Errorf("problem type = %q", problem.Type)
	}

	if !strings.Contains(err.Error(), "invalid order") {
		t.Errorf("error = %q", err)
	}
}
