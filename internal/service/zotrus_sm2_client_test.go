package service

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

const zotrusSM2TestAccountURI = "https://example.test/acme/account/1"

type zotrusSM2TestEnv struct {
	client     *zotrusSM2Client
	server     *httptest.Server
	accountKey *ecdsa.PrivateKey
	nonceCalls int32
}

func newZotrusSM2TestEnv(t *testing.T, register func(*zotrusSM2TestEnv, *http.ServeMux)) *zotrusSM2TestEnv {
	t.Helper()

	env := &zotrusSM2TestEnv{}
	mux := http.NewServeMux()
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("directory method = %s, want GET", r.Method)
		}
		base := "http://" + r.Host
		writeZotrusSM2TestJSON(w, http.StatusOK, map[string]string{
			"newNonce": base + "/new-nonce",
			"newOrder": base + "/new-order",
		})
	})
	mux.HandleFunc("/new-nonce", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&env.nonceCalls, 1)
		if r.Method != http.MethodHead {
			t.Errorf("new-nonce method = %s, want HEAD", r.Method)
		}
		w.Header().Set("Replay-Nonce", "test-nonce")
		w.WriteHeader(http.StatusOK)
	})
	if register != nil {
		register(env, mux)
	}

	server := httptest.NewServer(mux)
	env.server = server
	t.Cleanup(server.Close)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate account key: %v", err)
	}
	env.accountKey = key

	client, err := newZotrusSM2Client(CADef{URL: server.URL + "/directory"}, key, zotrusSM2TestAccountURI)
	if err != nil {
		t.Fatalf("new zotrus sm2 client: %v", err)
	}
	env.client = client
	return env
}

func writeZotrusSM2TestJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// verifyZotrusSM2TestJWS 解析 JWS 并验证请求头、protected 字段和 ES256 签名。
func verifyZotrusSM2TestJWS(r *http.Request, body []byte, publicKey *ecdsa.PublicKey, wantURL string) (map[string]any, []byte, error) {
	if got := r.Header.Get("Content-Type"); got != "application/jose+json" {
		return nil, nil, fmt.Errorf("Content-Type = %q, want application/jose+json", got)
	}
	if got := r.Header.Get("Accept"); got != "application/json" {
		return nil, nil, fmt.Errorf("Accept = %q, want application/json", got)
	}
	if got := r.Header.Get("User-Agent"); got != zotrusSM2UserAgent {
		return nil, nil, fmt.Errorf("User-Agent = %q, want %q", got, zotrusSM2UserAgent)
	}

	var envelope struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, nil, fmt.Errorf("decode JWS envelope: %w", err)
	}

	protectedJSON, err := base64.RawURLEncoding.DecodeString(envelope.Protected)
	if err != nil {
		return nil, nil, fmt.Errorf("decode protected header: %w", err)
	}
	var header map[string]any
	if err := json.Unmarshal(protectedJSON, &header); err != nil {
		return nil, nil, fmt.Errorf("decode protected header JSON: %w", err)
	}
	if header["alg"] != "ES256" {
		return nil, nil, fmt.Errorf("alg = %v, want ES256", header["alg"])
	}
	if header["url"] != wantURL {
		return nil, nil, fmt.Errorf("url = %v, want %s", header["url"], wantURL)
	}
	if kid, _ := header["kid"].(string); strings.TrimSpace(kid) == "" {
		return nil, nil, fmt.Errorf("kid is empty")
	}
	if nonce, _ := header["nonce"].(string); strings.TrimSpace(nonce) == "" {
		return nil, nil, fmt.Errorf("nonce is empty")
	}

	signature, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil {
		return nil, nil, fmt.Errorf("decode signature: %w", err)
	}
	if len(signature) != 64 {
		return nil, nil, fmt.Errorf("signature length = %d, want 64", len(signature))
	}
	digest := sha256.Sum256([]byte(envelope.Protected + "." + envelope.Payload))
	rInt := new(big.Int).SetBytes(signature[:32])
	sInt := new(big.Int).SetBytes(signature[32:])
	if !ecdsa.Verify(publicKey, digest[:], rInt, sInt) {
		return nil, nil, fmt.Errorf("JWS signature verification failed")
	}

	var payload []byte
	if envelope.Payload != "" {
		payload, err = base64.RawURLEncoding.DecodeString(envelope.Payload)
		if err != nil {
			return nil, nil, fmt.Errorf("decode payload: %w", err)
		}
	}
	return header, payload, nil
}

func TestZotrusSM2NewOrderRequestAndJWS(t *testing.T) {
	var (
		mu         sync.Mutex
		handlerErr error
		jwsHeader  map[string]any
		jwsPayload []byte
	)

	env := newZotrusSM2TestEnv(t, func(env *zotrusSM2TestEnv, mux *http.ServeMux) {
		mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			var header map[string]any
			var payload []byte
			if err == nil {
				header, payload, err = verifyZotrusSM2TestJWS(r, body, &env.accountKey.PublicKey, "http://"+r.Host+"/new-order")
			}
			mu.Lock()
			jwsHeader, jwsPayload, handlerErr = header, payload, err
			mu.Unlock()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			base := "http://" + r.Host
			w.Header().Set("Location", "/order/42")
			w.Header().Set("Replay-Nonce", "order-nonce")
			writeZotrusSM2TestJSON(w, http.StatusCreated, map[string]any{
				"status":         "pending",
				"identifiers":    []map[string]string{{"type": "dns", "value": "example.com"}},
				"authorizations": []string{base + "/authz/1"},
				"finalize":       base + "/order/42/finalize",
			})
		})
	})

	notBefore := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	notAfter := time.Date(2026, 4, 2, 3, 4, 5, 0, time.UTC)
	order, orderURL, err := env.client.NewOrder(
		[]string{"example.com"},
		[]byte("ecc-csr"),
		[]byte("sign-csr"),
		[]byte("enc-csr"),
		notBefore,
		notAfter,
	)
	if err != nil {
		t.Fatalf("NewOrder: %v", err)
	}

	mu.Lock()
	gotHeader, gotPayload, gotErr := jwsHeader, jwsPayload, handlerErr
	mu.Unlock()
	if gotErr != nil {
		t.Fatalf("new-order handler: %v", gotErr)
	}
	if gotHeader["nonce"] != "test-nonce" {
		t.Errorf("nonce = %v, want test-nonce", gotHeader["nonce"])
	}
	if gotHeader["kid"] != zotrusSM2TestAccountURI {
		t.Errorf("kid = %v, want %s", gotHeader["kid"], zotrusSM2TestAccountURI)
	}

	var request struct {
		Identifiers []struct {
			Type          string `json:"type"`
			Value         string `json:"value"`
			ChallengeType string `json:"challengeType"`
		} `json:"identifiers"`
		CSR        string `json:"csr"`
		CSRSign    string `json:"csrSign"`
		CSREncrypt string `json:"csrEncrypt"`
		NotBefore  string `json:"notBefore"`
		NotAfter   string `json:"notAfter"`
	}
	if err := json.Unmarshal(gotPayload, &request); err != nil {
		t.Fatalf("decode new-order payload: %v", err)
	}
	if len(request.Identifiers) != 1 {
		t.Fatalf("identifiers length = %d, want 1", len(request.Identifiers))
	}
	identifier := request.Identifiers[0]
	if identifier.Type != "dns" || identifier.Value != "example.com" || identifier.ChallengeType != "dns-01" {
		t.Errorf("identifier = %+v, want dns/example.com/dns-01", identifier)
	}
	if request.CSR != base64.URLEncoding.EncodeToString([]byte("ecc-csr")) {
		t.Errorf("csr = %q, want padded base64url", request.CSR)
	}
	if !strings.HasSuffix(request.CSR, "=") {
		t.Errorf("csr = %q, want base64 padding", request.CSR)
	}
	if request.CSRSign != base64.URLEncoding.EncodeToString([]byte("sign-csr")) {
		t.Errorf("csrSign = %q", request.CSRSign)
	}
	if request.CSREncrypt != base64.URLEncoding.EncodeToString([]byte("enc-csr")) {
		t.Errorf("csrEncrypt = %q", request.CSREncrypt)
	}
	if request.NotBefore != notBefore.Format(time.RFC3339) {
		t.Errorf("notBefore = %q, want %q", request.NotBefore, notBefore.Format(time.RFC3339))
	}
	if request.NotAfter != notAfter.Format(time.RFC3339) {
		t.Errorf("notAfter = %q, want %q", request.NotAfter, notAfter.Format(time.RFC3339))
	}

	if orderURL != env.server.URL+"/order/42" {
		t.Errorf("orderURL = %q, want %q", orderURL, env.server.URL+"/order/42")
	}
	if order.Status != "pending" {
		t.Errorf("order status = %q, want pending", order.Status)
	}
	if got := atomic.LoadInt32(&env.nonceCalls); got != 1 {
		t.Errorf("new-nonce calls = %d, want 1", got)
	}
}

func TestZotrusSM2BadNonceRetry(t *testing.T) {
	var (
		mu         sync.Mutex
		handlerErr error
		callCount  int
		nonces     []string
	)

	env := newZotrusSM2TestEnv(t, func(env *zotrusSM2TestEnv, mux *http.ServeMux) {
		mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			var header map[string]any
			if err == nil {
				header, _, err = verifyZotrusSM2TestJWS(r, body, &env.accountKey.PublicKey, "http://"+r.Host+"/new-order")
			}

			mu.Lock()
			if err != nil {
				handlerErr = err
			}
			callCount++
			currentCall := callCount
			if nonce, ok := header["nonce"].(string); ok {
				nonces = append(nonces, nonce)
			}
			mu.Unlock()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			if currentCall == 1 {
				w.Header().Set("Replay-Nonce", "nonce-retry")
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale nonce"}`)
				return
			}

			w.Header().Set("Location", "/order/7")
			w.Header().Set("Replay-Nonce", "nonce-final")
			writeZotrusSM2TestJSON(w, http.StatusCreated, map[string]any{"status": "pending"})
		})
	})

	_, orderURL, err := env.client.NewOrder(
		[]string{"example.com"},
		[]byte("ecc-csr"),
		[]byte("sign-csr"),
		[]byte("enc-csr"),
		time.Time{},
		time.Time{},
	)
	if err != nil {
		t.Fatalf("NewOrder after badNonce: %v", err)
	}
	if orderURL != env.server.URL+"/order/7" {
		t.Errorf("orderURL = %q", orderURL)
	}

	mu.Lock()
	gotErr, gotCount := handlerErr, callCount
	gotNonces := append([]string(nil), nonces...)
	mu.Unlock()
	if gotErr != nil {
		t.Fatalf("new-order handler: %v", gotErr)
	}
	if gotCount != 2 {
		t.Fatalf("new-order calls = %d, want 2", gotCount)
	}
	if len(gotNonces) != 2 {
		t.Fatalf("captured nonces = %v", gotNonces)
	}
	if gotNonces[0] != "test-nonce" || gotNonces[1] != "nonce-retry" {
		t.Errorf("nonces = %v, want [test-nonce nonce-retry]", gotNonces)
	}
	if got := atomic.LoadInt32(&env.nonceCalls); got != 1 {
		t.Errorf("new-nonce calls = %d, want 1", got)
	}
}

func TestZotrusSM2FetchOrderPostAsGet(t *testing.T) {
	env := newZotrusSM2TestEnv(t, func(env *zotrusSM2TestEnv, mux *http.ServeMux) {
		mux.HandleFunc("/order/9", func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err == nil {
				var payload []byte
				_, payload, err = verifyZotrusSM2TestJWS(r, body, &env.accountKey.PublicKey, "http://"+r.Host+"/order/9")
				if err == nil && len(payload) != 0 {
					err = fmt.Errorf("POST-as-GET payload length = %d, want 0", len(payload))
				}
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Replay-Nonce", "order-read-nonce")
			writeZotrusSM2TestJSON(w, http.StatusOK, map[string]any{
				"status":             "valid",
				"certificate":        "http://" + r.Host + "/cert",
				"certificateSign":    "http://" + r.Host + "/cert-sign",
				"certificateEncrypt": "http://" + r.Host + "/cert-encrypt",
			})
		})
	})

	order, err := env.client.FetchOrder(env.server.URL + "/order/9")
	if err != nil {
		t.Fatalf("FetchOrder: %v", err)
	}
	if order.Status != "valid" {
		t.Errorf("status = %q, want valid", order.Status)
	}
	if order.Certificate != env.server.URL+"/cert" {
		t.Errorf("certificate = %q", order.Certificate)
	}
	if order.CertificateSign != env.server.URL+"/cert-sign" {
		t.Errorf("certificateSign = %q", order.CertificateSign)
	}
	if order.CertificateEncrypt != env.server.URL+"/cert-encrypt" {
		t.Errorf("certificateEncrypt = %q", order.CertificateEncrypt)
	}
}

func TestZotrusSM2DownloadCertificate(t *testing.T) {
	leafDER, leaf := newZotrusSM2TestCertificate(t, "leaf.example.com", 1, false)
	issuerDER, _ := newZotrusSM2TestCertificate(t, "Test SM2 Issuer", 2, true)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	issuerPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER})

	t.Run("bundled chain", func(t *testing.T) {
		var issuerCalls int32
		env := newZotrusSM2TestEnv(t, func(env *zotrusSM2TestEnv, mux *http.ServeMux) {
			mux.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err == nil {
					var payload []byte
					_, payload, err = verifyZotrusSM2TestJWS(r, body, &env.accountKey.PublicKey, "http://"+r.Host+"/cert")
					if err == nil && len(payload) != 0 {
						err = fmt.Errorf("POST-as-GET payload length = %d, want 0", len(payload))
					}
				}
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Replay-Nonce", "cert-nonce")
				w.Header().Set("Content-Type", "application/pem-certificate-chain")
				_, _ = w.Write(leafPEM)
				_, _ = w.Write(issuerPEM)
			})
			mux.HandleFunc("/issuer", func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&issuerCalls, 1)
			})
		})

		gotLeaf, fullchain, err := env.client.DownloadCertificate(env.server.URL + "/cert")
		if err != nil {
			t.Fatalf("DownloadCertificate: %v", err)
		}
		assertZotrusSM2TestLeaf(t, gotLeaf, leaf)
		assertZotrusSM2TestChain(t, fullchain, [][]byte{leafDER, issuerDER})
		if got := atomic.LoadInt32(&issuerCalls); got != 0 {
			t.Errorf("issuer calls = %d, want 0", got)
		}
	})

	t.Run("issuer from up link", func(t *testing.T) {
		var issuerCalls int32
		env := newZotrusSM2TestEnv(t, func(env *zotrusSM2TestEnv, mux *http.ServeMux) {
			mux.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err == nil {
					var payload []byte
					_, payload, err = verifyZotrusSM2TestJWS(r, body, &env.accountKey.PublicKey, "http://"+r.Host+"/cert")
					if err == nil && len(payload) != 0 {
						err = fmt.Errorf("POST-as-GET payload length = %d, want 0", len(payload))
					}
				}
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Replay-Nonce", "cert-nonce")
				w.Header().Set("Content-Type", "application/pem-certificate-chain")
				w.Header().Set("Link", "<http://"+r.Host+"/issuer>;rel=\"up\"")
				_, _ = w.Write(leafPEM)
			})
			mux.HandleFunc("/issuer", func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&issuerCalls, 1)
				body, err := io.ReadAll(r.Body)
				if err == nil {
					var payload []byte
					_, payload, err = verifyZotrusSM2TestJWS(r, body, &env.accountKey.PublicKey, "http://"+r.Host+"/issuer")
					if err == nil && len(payload) != 0 {
						err = fmt.Errorf("POST-as-GET payload length = %d, want 0", len(payload))
					}
				}
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Replay-Nonce", "issuer-nonce")
				w.Header().Set("Content-Type", "application/pem-certificate-chain")
				_, _ = w.Write(issuerPEM)
			})
		})

		gotLeaf, fullchain, err := env.client.DownloadCertificate(env.server.URL + "/cert")
		if err != nil {
			t.Fatalf("DownloadCertificate: %v", err)
		}
		assertZotrusSM2TestLeaf(t, gotLeaf, leaf)
		assertZotrusSM2TestChain(t, fullchain, [][]byte{leafDER, issuerDER})
		if got := atomic.LoadInt32(&issuerCalls); got != 1 {
			t.Errorf("issuer calls = %d, want 1", got)
		}
	})

	t.Run("reject trailing garbage", func(t *testing.T) {
		env := newZotrusSM2TestEnv(t, func(env *zotrusSM2TestEnv, mux *http.ServeMux) {
			mux.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.ReadAll(r.Body); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/pem-certificate-chain")
				_, _ = w.Write(leafPEM)
				_, _ = io.WriteString(w, "trailing garbage")
			})
		})

		if _, _, err := env.client.DownloadCertificate(env.server.URL + "/cert"); err == nil {
			t.Fatal("DownloadCertificate accepted trailing garbage")
		}
	})
}

func newZotrusSM2TestCertificate(t *testing.T, commonName string, serial int64, isCA bool) ([]byte, *smx509.Certificate) {
	t.Helper()

	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate SM2 key: %v", err)
	}
	template := &smx509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour).UTC(),
		NotAfter:              time.Now().Add(24 * time.Hour).UTC(),
		KeyUsage:              smx509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		SignatureAlgorithm:    smx509.SM2WithSM3,
	}
	if isCA {
		template.KeyUsage |= smx509.KeyUsageCertSign
	}
	der, err := smx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create SM2 certificate: %v", err)
	}
	certificate, err := smx509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse SM2 certificate: %v", err)
	}
	return der, certificate
}

func assertZotrusSM2TestLeaf(t *testing.T, got, want *smx509.Certificate) {
	t.Helper()
	if got == nil {
		t.Fatal("leaf is nil")
	}
	if got.Subject.CommonName != want.Subject.CommonName {
		t.Errorf("leaf common name = %q, want %q", got.Subject.CommonName, want.Subject.CommonName)
	}
	if !got.Equal(want) {
		t.Error("leaf certificate does not match downloaded leaf")
	}
}

func assertZotrusSM2TestChain(t *testing.T, fullchain string, wantDER [][]byte) {
	t.Helper()
	certificates, err := parseZotrusSM2CertificatePEM([]byte(fullchain))
	if err != nil {
		t.Fatalf("parse normalized fullchain: %v", err)
	}
	if len(certificates) != len(wantDER) {
		t.Fatalf("fullchain certificate count = %d, want %d", len(certificates), len(wantDER))
	}
	for index, der := range wantDER {
		if !bytes.Equal(certificates[index].Raw, der) {
			t.Errorf("fullchain certificate %d does not match expected DER", index)
		}
	}
}
