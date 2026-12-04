package api

import (
	"net/http"
	"testing"
)

func TestChallengeNewAndGetHeaders(t *testing.T) {
	ca := newTestCA(t)

	attempts := 0

	ca.mux.HandleFunc("/chlg/1", func(w http.ResponseWriter, r *http.Request) {
		attempts++

		payload := decodePayload(t, readJWS(t, r))

		switch attempts {
		case 1:
			if string(payload) != "{}" {
				t.Errorf("challenge initiation payload = %q, want %q", payload, "{}")
			}
		case 2:
			if len(payload) != 0 {
				t.Errorf("challenge poll payload = %q, want empty", payload)
			}
		}

		w.Header().Set("Replay-Nonce", "n1")
		w.Header().Set("Link", `</authz/1>; rel="up"`)
		w.Header().Set("Retry-After", "7")
		writeJSON(t, w, http.StatusOK, map[string]any{
			"type":   "dns-01",
			"url":    ca.base + "/chlg/1",
			"status": "pending",
			"token":  "token-1",
		})
	})

	core := ca.core(t, ca.base+"/acct/1")

	challenge, err := core.Challenges.New(ca.base + "/chlg/1")
	if err != nil {
		t.Fatalf("initiate challenge: %v", err)
	}

	if challenge.AuthorizationURL != ca.base+"/authz/1" {
		t.Errorf("authorization URL = %q", challenge.AuthorizationURL)
	}

	if challenge.RetryAfter != "7" {
		t.Errorf("retry after = %q", challenge.RetryAfter)
	}

	if challenge.Token != "token-1" || challenge.Type != "dns-01" {
		t.Errorf("unexpected challenge: %+v", challenge)
	}

	polled, err := core.Challenges.Get(ca.base + "/chlg/1")
	if err != nil {
		t.Fatalf("get challenge: %v", err)
	}

	if polled.AuthorizationURL != ca.base+"/authz/1" {
		t.Errorf("polled authorization URL = %q", polled.AuthorizationURL)
	}

	if polled.RetryAfter != "7" {
		t.Errorf("polled retry after = %q", polled.RetryAfter)
	}

	if attempts != 2 {
		t.Errorf("attempts = %d, want 2", attempts)
	}
}

func TestChallengeLinkParsing(t *testing.T) {
	header := http.Header{}
	header.Add("Link", `<https://ca.example/authz/1>; rel="up"; title="one", <https://ca.example/authz/2>; rel="alternate"`)

	links := getLinks(header, "up")
	if len(links) != 1 || links[0] != "https://ca.example/authz/1" {
		t.Errorf("up links = %v", links)
	}

	alternates := getLinks(header, "alternate")
	if len(alternates) != 1 || alternates[0] != "https://ca.example/authz/2" {
		t.Errorf("alternate links = %v", alternates)
	}

	if got := getLink(header, "missing"); got != "" {
		t.Errorf("missing link = %q", got)
	}
}
