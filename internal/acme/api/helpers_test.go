package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	t          *testing.T
	srv        *httptest.Server
	mux        *http.ServeMux
	base       string
	accountKey *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate account key: %v", err)
	}

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ca := &testCA{t: t, srv: srv, mux: mux, base: srv.URL, accountKey: key}

	mux.HandleFunc("/dir", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, http.StatusOK, map[string]string{
			"newNonce":   ca.base + "/nonce",
			"newAccount": ca.base + "/new-acct",
			"newOrder":   ca.base + "/new-order",
			"revokeCert": ca.base + "/revoke",
		})
	})

	mux.HandleFunc("/nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-from-head")
		w.WriteHeader(http.StatusOK)
	})

	return ca
}

func (ca *testCA) core(t *testing.T, kid string) *Core {
	t.Helper()

	core, err := New(ca.srv.Client(), "lactssl-test", ca.base+"/dir", kid, ca.accountKey)
	if err != nil {
		t.Fatalf("create core: %v", err)
	}

	// Keep bad nonce retries fast in tests.
	core.retryInitial = 5 * time.Millisecond
	core.retryMax = 20 * time.Millisecond

	return core
}

type jwsBody struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func readJWS(t *testing.T, r *http.Request) jwsBody {
	t.Helper()

	if ct := r.Header.Get("Content-Type"); ct != "application/jose+json" {
		t.Errorf("unexpected content type %q", ct)
	}

	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read JWS body: %v", err)
	}

	var body jwsBody
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("unmarshal JWS body %q: %v", raw, err)
	}

	return body
}

func decodeProtected(t *testing.T, body jwsBody) map[string]any {
	t.Helper()

	raw, err := base64.RawURLEncoding.DecodeString(body.Protected)
	if err != nil {
		t.Fatalf("decode protected header: %v", err)
	}

	var header map[string]any
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatalf("unmarshal protected header %q: %v", raw, err)
	}

	return header
}

func decodePayload(t *testing.T, body jwsBody) []byte {
	t.Helper()

	raw, err := base64.RawURLEncoding.DecodeString(body.Payload)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}

	return raw
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, value any) {
	t.Helper()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Errorf("write JSON response: %v", err)
	}
}

func writeProblem(t *testing.T, w http.ResponseWriter, status int, problemType, detail string) {
	t.Helper()

	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(map[string]any{
		"type":   problemType,
		"detail": detail,
		"status": status,
	}); err != nil {
		t.Errorf("write problem response: %v", err)
	}
}

func makeCertificate(t *testing.T, serial int64, cn string) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate certificate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func countPEMCertificates(data []byte) int {
	return strings.Count(string(data), "-----BEGIN CERTIFICATE-----")
}
