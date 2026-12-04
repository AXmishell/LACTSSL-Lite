package api

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestCertificateGetBundle(t *testing.T) {
	ca := newTestCA(t)

	leaf := makeCertificate(t, 1, "leaf.example.com")
	issuer := makeCertificate(t, 2, "issuer.example.com")

	ca.mux.HandleFunc("/cert/1", func(w http.ResponseWriter, r *http.Request) {
		if accept := r.Header.Get("Accept"); !strings.Contains(accept, "application/pem-certificate-chain") {
			t.Errorf("unexpected Accept header: %q", accept)
		}

		if payload := decodePayload(t, readJWS(t, r)); len(payload) != 0 {
			t.Errorf("POST-as-GET payload = %q, want empty", payload)
		}

		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Header().Set("Replay-Nonce", "n1")
		_, _ = w.Write(append(append([]byte{}, leaf...), issuer...))
	})

	core := ca.core(t, ca.base+"/acct/1")

	cert, issuerPEM, err := core.Certificates.Get(ca.base+"/cert/1", true)
	if err != nil {
		t.Fatalf("get certificate bundle: %v", err)
	}

	if countPEMCertificates(cert) != 2 {
		t.Errorf("bundle contains %d certificates, want 2", countPEMCertificates(cert))
	}

	if !bytes.Contains(cert, leaf) || !bytes.Contains(cert, issuer) {
		t.Error("bundle does not contain both certificates")
	}

	if countPEMCertificates(issuerPEM) != 1 || !bytes.Contains(issuerPEM, issuer) {
		t.Error("unexpected issuer PEM")
	}

	single, issuerPEM, err := core.Certificates.Get(ca.base+"/cert/1", false)
	if err != nil {
		t.Fatalf("get single certificate: %v", err)
	}

	if countPEMCertificates(single) != 1 || !bytes.Contains(single, leaf) {
		t.Error("single certificate does not contain only the leaf")
	}

	if countPEMCertificates(issuerPEM) != 1 {
		t.Errorf("issuer contains %d certificates, want 1", countPEMCertificates(issuerPEM))
	}
}

func TestCertificateGetAllAlternates(t *testing.T) {
	ca := newTestCA(t)

	leaf := makeCertificate(t, 1, "leaf.example.com")
	issuer := makeCertificate(t, 2, "issuer.example.com")
	alternate := makeCertificate(t, 3, "alternate.example.com")

	ca.mux.HandleFunc("/cert/1", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Header().Set("Link", `</cert/alt>; rel="alternate"`)
		_, _ = w.Write(append(append([]byte{}, leaf...), issuer...))
	})

	ca.mux.HandleFunc("/cert/alt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(alternate)
	})

	core := ca.core(t, ca.base+"/acct/1")

	certs, err := core.Certificates.GetAll(ca.base+"/cert/1", false)
	if err != nil {
		t.Fatalf("get all certificates: %v", err)
	}

	if len(certs) != 2 {
		t.Fatalf("got %d certificates, want 2", len(certs))
	}

	if _, ok := certs[ca.base+"/cert/1"]; !ok {
		t.Errorf("missing primary certificate: %v", certs)
	}

	alt, ok := certs[ca.base+"/cert/alt"]
	if !ok {
		t.Fatalf("missing alternate certificate: %v", certs)
	}

	if !bytes.Contains(alt.Cert, alternate) {
		t.Error("alternate certificate mismatch")
	}
}

func TestCertificateTrailingGarbageRejected(t *testing.T) {
	ca := newTestCA(t)

	leaf := makeCertificate(t, 1, "leaf.example.com")

	ca.mux.HandleFunc("/cert/garbage", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(append(append([]byte{}, leaf...), []byte("this is not a certificate")...))
	})

	core := ca.core(t, ca.base+"/acct/1")

	_, _, err := core.Certificates.Get(ca.base+"/cert/garbage", true)
	if err == nil {
		t.Fatal("expected an error")
	}

	if !strings.Contains(err.Error(), "trailing garbage") {
		t.Errorf("error = %q", err)
	}
}

func TestCertificateEmptyBodyRejected(t *testing.T) {
	ca := newTestCA(t)

	ca.mux.HandleFunc("/cert/empty", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.WriteHeader(http.StatusOK)
	})

	core := ca.core(t, ca.base+"/acct/1")

	_, _, err := core.Certificates.Get(ca.base+"/cert/empty", true)
	if err == nil {
		t.Fatal("expected an error")
	}

	if !strings.Contains(err.Error(), "PEM certificate") {
		t.Errorf("error = %q", err)
	}
}
