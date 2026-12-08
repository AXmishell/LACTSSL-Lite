package netutil

import (
	"net/http"
	"testing"
)

func testHeader(values map[string]string) http.Header {
	header := http.Header{}
	for key, value := range values {
		header.Set(key, value)
	}
	return header
}

func trustedSet(t *testing.T, values ...string) TrustedSet {
	t.Helper()
	set, err := CompileTrusted(values)
	if err != nil {
		t.Fatalf("CompileTrusted: %v", err)
	}
	return set
}

func TestResolveWithOptionsPreferredSource(t *testing.T) {
	trusted := trustedSet(t, "10.0.0.1")
	header := testHeader(map[string]string{
		"X-Forwarded-For": "203.0.113.10, 10.0.0.1",
		"X-Real-IP":       "198.51.100.20",
	})

	tests := []struct {
		name      string
		remote    string
		preferred Source
		wantIP    string
		wantFrom  Source
	}{
		{
			name:      "auto prefers xff",
			remote:    "10.0.0.1:443",
			preferred: SourceAuto,
			wantIP:    "203.0.113.10",
			wantFrom:  SourceXForwardedFor,
		},
		{
			name:      "prefer xff",
			remote:    "10.0.0.1:443",
			preferred: SourceXForwardedFor,
			wantIP:    "203.0.113.10",
			wantFrom:  SourceXForwardedFor,
		},
		{
			name:      "prefer x-real-ip",
			remote:    "10.0.0.1:443",
			preferred: SourceXRealIP,
			wantIP:    "198.51.100.20",
			wantFrom:  SourceXRealIP,
		},
		{
			name:      "prefer remote",
			remote:    "10.0.0.1:443",
			preferred: SourceRemote,
			wantIP:    "10.0.0.1",
			wantFrom:  SourceRemote,
		},
		{
			name:      "untrusted peer ignores preferred header",
			remote:    "192.0.2.5:443",
			preferred: SourceXForwardedFor,
			wantIP:    "192.0.2.5",
			wantFrom:  SourceRemote,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := ResolveWithOptions(test.remote, header, trusted, Options{Preferred: test.preferred})
			if !result.IP.IsValid() {
				t.Fatalf("invalid IP, warnings=%v", result.Warnings)
			}
			if got := result.IP.String(); got != test.wantIP {
				t.Fatalf("IP = %q, want %q", got, test.wantIP)
			}
			if result.Source != test.wantFrom {
				t.Fatalf("source = %q, want %q", result.Source, test.wantFrom)
			}
		})
	}
}

func TestResolveWithOptionsPreferredFallsBack(t *testing.T) {
	trusted := trustedSet(t, "10.0.0.1")
	header := testHeader(map[string]string{
		"X-Real-IP": "198.51.100.20",
	})

	result := ResolveWithOptions("10.0.0.1:443", header, trusted, Options{Preferred: SourceXForwardedFor})
	if got := result.IP.String(); got != "198.51.100.20" {
		t.Fatalf("IP = %q, want fallback X-Real-IP", got)
	}
	if result.Source != SourceXRealIP {
		t.Fatalf("source = %q, want %q", result.Source, SourceXRealIP)
	}
}

func TestResolveCloudflarePrecedesPreference(t *testing.T) {
	trusted := trustedSet(t, "10.0.0.1")
	header := testHeader(map[string]string{
		"CF-Connecting-IP": "192.0.2.9",
		"X-Forwarded-For":  "203.0.113.10",
		"X-Real-IP":        "198.51.100.20",
	})

	result := ResolveWithOptions("10.0.0.1:443", header, trusted, Options{
		Cloudflare: true,
		Preferred:  SourceXRealIP,
	})
	if result.Source != SourceCFConnectingIP {
		t.Fatalf("source = %q, want %q", result.Source, SourceCFConnectingIP)
	}
	if got := result.IP.String(); got != "192.0.2.9" {
		t.Fatalf("IP = %q, want CF-Connecting-IP", got)
	}
}

func TestDescribeCandidatesUntrustedPeer(t *testing.T) {
	trusted := trustedSet(t, "10.0.0.1")
	header := testHeader(map[string]string{
		"X-Forwarded-For": "203.0.113.10",
		"X-Real-IP":       "198.51.100.20",
	})

	candidates := DescribeCandidates("192.0.2.5:443", header, trusted, Options{Preferred: SourceXForwardedFor})
	if len(candidates) != 3 {
		t.Fatalf("candidates = %d, want 3", len(candidates))
	}

	for _, candidate := range candidates {
		switch candidate.Source {
		case SourceXForwardedFor, SourceXRealIP:
			if candidate.Available {
				t.Fatalf("%s should be unavailable for untrusted peer", candidate.Source)
			}
			if candidate.Reason != "peer_untrusted" {
				t.Fatalf("%s reason = %q, want peer_untrusted", candidate.Source, candidate.Reason)
			}
		case SourceRemote:
			if !candidate.Available {
				t.Fatalf("remote should be available")
			}
			if !candidate.Selected {
				t.Fatalf("remote should be selected for untrusted peer")
			}
		}
	}
}

func TestDescribeCandidatesTrustedPeer(t *testing.T) {
	trusted := trustedSet(t, "10.0.0.1")
	header := testHeader(map[string]string{
		"X-Forwarded-For": "203.0.113.10, 10.0.0.1",
		"X-Real-IP":       "198.51.100.20",
	})

	candidates := DescribeCandidates("10.0.0.1:443", header, trusted, Options{Preferred: SourceXRealIP})
	if len(candidates) != 3 {
		t.Fatalf("candidates = %d, want 3", len(candidates))
	}

	if !candidates[0].Available || candidates[0].IP.String() != "203.0.113.10" {
		t.Fatalf("unexpected XFF candidate: %+v", candidates[0])
	}
	if !candidates[1].Available || !candidates[1].Selected {
		t.Fatalf("X-Real-IP should be available and selected: %+v", candidates[1])
	}
	if candidates[2].Selected {
		t.Fatalf("remote should not be selected: %+v", candidates[2])
	}
}
