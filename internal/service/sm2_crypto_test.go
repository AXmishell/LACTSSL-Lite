package service

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

func mustSM2TestKey(t *testing.T) *sm2.PrivateKey {
	t.Helper()
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate sm2 key: %v", err)
	}
	return key
}

func selfSignedSM2TestCert(t *testing.T, key *sm2.PrivateKey, serial int64, cn string, dns []string, isCA bool, usage smx509.KeyUsage) *smx509.Certificate {
	t.Helper()
	template := &smx509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              usage,
		DNSNames:              dns,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		SignatureAlgorithm:    smx509.SM2WithSM3,
	}
	der, err := smx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create sm2 certificate: %v", err)
	}
	cert, err := smx509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse generated sm2 certificate: %v", err)
	}
	return cert
}

func sm2TestCertPEM(cert *smx509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func sm2TestPKCS8PEM(t *testing.T, key *sm2.PrivateKey) []byte {
	t.Helper()
	der, err := smx509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal sm2 pkcs#8 key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestSM2GenerateKeyRoundTrip(t *testing.T) {
	key, encoded, err := generateSM2Key()
	if err != nil {
		t.Fatalf("generateSM2Key: %v", err)
	}
	if !strings.Contains(encoded, "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("expected PKCS#8 PEM, got %q", encoded)
	}
	parsed, err := parseSM2PrivateKeyPEM([]byte(encoded))
	if err != nil {
		t.Fatalf("parseSM2PrivateKeyPEM: %v", err)
	}
	if !sm2PublicKeysEqual(key, parsed) {
		t.Fatal("parsed private key does not match generated key")
	}
}

func TestSM2ParsePrivateKeyPEMVariants(t *testing.T) {
	key := mustSM2TestKey(t)

	t.Run("SEC1", func(t *testing.T) {
		der, err := smx509.MarshalECPrivateKey(&key.PrivateKey)
		if err != nil {
			t.Fatalf("marshal sec1 key: %v", err)
		}
		encoded := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		parsed, err := parseSM2PrivateKeyPEM(encoded)
		if err != nil {
			t.Fatalf("parse sec1 key: %v", err)
		}
		if !sm2PublicKeysEqual(key, parsed) {
			t.Fatal("parsed SEC1 key does not match")
		}
	})

	t.Run("leading whitespace and unrelated block", func(t *testing.T) {
		cert := selfSignedSM2TestCert(t, key, 1, "example.com", []string{"example.com"}, false, smx509.KeyUsageDigitalSignature)
		var buf bytes.Buffer
		buf.WriteString(" \r\n\t\n")
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			t.Fatal(err)
		}
		buf.Write(sm2TestPKCS8PEM(t, key))
		parsed, err := parseSM2PrivateKeyPEM(buf.Bytes())
		if err != nil {
			t.Fatalf("parse mixed PEM: %v", err)
		}
		if !sm2PublicKeysEqual(key, parsed) {
			t.Fatal("parsed mixed PEM key does not match")
		}
	})

	t.Run("reject RSA", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatalf("generate rsa key: %v", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		if err != nil {
			t.Fatalf("marshal rsa key: %v", err)
		}
		encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if _, err := parseSM2PrivateKeyPEM(encoded); err == nil {
			t.Fatal("expected RSA private key to be rejected")
		}
	})

	t.Run("no key block", func(t *testing.T) {
		if _, err := parseSM2PrivateKeyPEM([]byte("not a pem")); err == nil {
			t.Fatal("expected missing PEM block error")
		}
	})
}

func TestSM2CreateCSR(t *testing.T) {
	key := mustSM2TestKey(t)
	domains := []string{"www.example.com", "example.com"}
	der, err := createSM2CSR(key, domains)
	if err != nil {
		t.Fatalf("createSM2CSR: %v", err)
	}
	req, err := smx509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	if req.Subject.CommonName != domains[0] {
		t.Fatalf("unexpected common name %q", req.Subject.CommonName)
	}
	if !slices.Equal(req.DNSNames, domains) {
		t.Fatalf("unexpected DNS names %v", req.DNSNames)
	}
	if req.SignatureAlgorithm != smx509.SM2WithSM3 {
		t.Fatalf("unexpected signature algorithm %v", req.SignatureAlgorithm)
	}
	if err := req.CheckSignature(); err != nil {
		t.Fatalf("check csr signature: %v", err)
	}
}

func TestSM2CreateCSRRejectsInvalidDomains(t *testing.T) {
	key := mustSM2TestKey(t)
	cases := []struct {
		name    string
		domains []string
	}{
		{name: "empty", domains: nil},
		{name: "blank", domains: []string{"  "}},
		{name: "wildcard", domains: []string{"*.example.com"}},
		{name: "ipv4", domains: []string{"192.0.2.1"}},
		{name: "ipv6", domains: []string{"2001:db8::1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := createSM2CSR(key, tc.domains); err == nil {
				t.Fatalf("expected domains %v to be rejected", tc.domains)
			}
		})
	}
}

func TestSM2ParseCertificatePEM(t *testing.T) {
	key := mustSM2TestKey(t)
	cert := selfSignedSM2TestCert(t, key, 2, "example.com", []string{"example.com"}, false, smx509.KeyUsageDigitalSignature)

	encoded := append([]byte("\n \t"), sm2TestCertPEM(cert)...)
	parsed, err := parseSM2CertificatePEM(encoded)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	if !bytes.Equal(parsed.Raw, cert.Raw) {
		t.Fatal("parsed certificate does not match")
	}

	if _, err := parseSM2CertificatePEM(sm2TestPKCS8PEM(t, key)); err == nil {
		t.Fatal("expected non-CERTIFICATE block to be rejected")
	}
	if _, err := parseSM2CertificatePEM(nil); err == nil {
		t.Fatal("expected empty input to be rejected")
	}
}

func TestSM2ParseCertificatesPEM(t *testing.T) {
	key := mustSM2TestKey(t)
	first := selfSignedSM2TestCert(t, key, 3, "first.example.com", []string{"first.example.com"}, false, smx509.KeyUsageDigitalSignature)
	second := selfSignedSM2TestCert(t, key, 4, "second.example.com", []string{"second.example.com"}, false, smx509.KeyUsageDigitalSignature)

	var buf bytes.Buffer
	buf.Write(sm2TestCertPEM(first))
	buf.Write(sm2TestPKCS8PEM(t, key))
	buf.WriteString("\n")
	buf.Write(sm2TestCertPEM(second))

	certs, err := parseCertificatesPEM(buf.Bytes())
	if err != nil {
		t.Fatalf("parse certificates: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("expected 2 certificates, got %d", len(certs))
	}
	if !bytes.Equal(certs[0].Raw, first.Raw) || !bytes.Equal(certs[1].Raw, second.Raw) {
		t.Fatal("certificate order was not preserved")
	}

	if _, err := parseCertificatesPEM([]byte("no certificates")); err == nil {
		t.Fatal("expected empty certificate list error")
	}
}

func TestSM2BuildFullchainPEM(t *testing.T) {
	key := mustSM2TestKey(t)
	leaf := selfSignedSM2TestCert(t, key, 5, "leaf.example.com", []string{"leaf.example.com"}, false, smx509.KeyUsageDigitalSignature)
	intermediate := selfSignedSM2TestCert(t, key, 6, "ca.example.com", []string{"ca.example.com"}, true, smx509.KeyUsageCertSign)

	t.Run("order and dedupe", func(t *testing.T) {
		chain, err := buildSM2FullchainPEM(leaf, sm2TestCertPEM(leaf), sm2TestCertPEM(intermediate))
		if err != nil {
			t.Fatalf("build fullchain: %v", err)
		}
		certs, err := parseCertificatesPEM([]byte(chain))
		if err != nil {
			t.Fatalf("parse fullchain: %v", err)
		}
		if len(certs) != 2 {
			t.Fatalf("expected deduped chain of 2, got %d", len(certs))
		}
		if !bytes.Equal(certs[0].Raw, leaf.Raw) {
			t.Fatal("leaf is not first in chain")
		}
		if !bytes.Equal(certs[1].Raw, intermediate.Raw) {
			t.Fatal("extra certificate is not in input order")
		}
	})

	t.Run("leading whitespace", func(t *testing.T) {
		extra := append([]byte(" \r\n\t"), sm2TestCertPEM(intermediate)...)
		if _, err := buildSM2FullchainPEM(leaf, extra); err != nil {
			t.Fatalf("expected leading whitespace to be accepted: %v", err)
		}
	})

	t.Run("trailing garbage", func(t *testing.T) {
		extra := append(sm2TestCertPEM(intermediate), []byte("\nrm -rf /\n")...)
		if _, err := buildSM2FullchainPEM(leaf, extra); err == nil {
			t.Fatal("expected trailing garbage to be rejected")
		}
	})

	t.Run("invalid certificate block", func(t *testing.T) {
		extra := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")})
		if _, err := buildSM2FullchainPEM(leaf, extra); err == nil {
			t.Fatal("expected invalid certificate DER to be rejected")
		}
	})

	t.Run("missing leaf", func(t *testing.T) {
		if _, err := buildSM2FullchainPEM(nil); err == nil {
			t.Fatal("expected nil leaf to be rejected")
		}
	})
}

func TestSM2BuildFullchainPEMCertificateLimit(t *testing.T) {
	key := mustSM2TestKey(t)
	leaf := selfSignedSM2TestCert(t, key, 100, "leaf.example.com", []string{"leaf.example.com"}, false, smx509.KeyUsageDigitalSignature)
	extras := make([][]byte, 0, maxChainCertificates)
	for i := 0; i < maxChainCertificates; i++ {
		cert := selfSignedSM2TestCert(t, key, int64(101+i), "extra.example.com", []string{"extra.example.com"}, true, smx509.KeyUsageCertSign)
		extras = append(extras, sm2TestCertPEM(cert))
	}
	if _, err := buildSM2FullchainPEM(leaf, extras...); err == nil {
		t.Fatalf("expected chain with %d certificates to be rejected", maxChainCertificates+1)
	}
}

func TestSM2ValidateCertificate(t *testing.T) {
	key := mustSM2TestKey(t)
	otherKey := mustSM2TestKey(t)
	cert := selfSignedSM2TestCert(t, key, 7, "www.example.com", []string{"www.example.com", "example.com"}, false, smx509.KeyUsageDigitalSignature)

	if err := validateSM2Certificate(cert, []string{"WWW.Example.COM.", "example.com"}, &key.PublicKey); err != nil {
		t.Fatalf("expected certificate to match domains: %v", err)
	}
	if err := validateSM2Certificate(cert, []string{"other.example.com"}, &key.PublicKey); err == nil {
		t.Fatal("expected domain mismatch to be rejected")
	}
	if err := validateSM2Certificate(cert, []string{"www.example.com"}, &otherKey.PublicKey); err == nil {
		t.Fatal("expected public key mismatch to be rejected")
	}
	if err := validateSM2Certificate(cert, nil, &key.PublicKey); err == nil {
		t.Fatal("expected empty domain list to be rejected")
	}
	if err := validateSM2Certificate(nil, []string{"www.example.com"}, &key.PublicKey); err == nil {
		t.Fatal("expected nil certificate to be rejected")
	}
	if err := validateSM2Certificate(cert, []string{"www.example.com"}, nil); err == nil {
		t.Fatal("expected nil public key to be rejected")
	}
}

func TestSM2ValidateKeyUsage(t *testing.T) {
	cases := []struct {
		name      string
		usage     smx509.KeyUsage
		signature bool
		wantErr   bool
	}{
		{name: "signature digital", usage: smx509.KeyUsageDigitalSignature, signature: true},
		{name: "signature content commitment", usage: smx509.KeyUsageContentCommitment, signature: true},
		{name: "signature only encipherment", usage: smx509.KeyUsageKeyEncipherment, signature: true, wantErr: true},
		{name: "signature unset", usage: 0, signature: true},
		{name: "encipherment key", usage: smx509.KeyUsageKeyEncipherment},
		{name: "encipherment data", usage: smx509.KeyUsageDataEncipherment},
		{name: "encipherment agreement", usage: smx509.KeyUsageKeyAgreement},
		{name: "encipherment digital only", usage: smx509.KeyUsageDigitalSignature, wantErr: true},
		{name: "encipherment unset", usage: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := &smx509.Certificate{KeyUsage: tc.usage}
			err := validateSM2KeyUsage(cert, tc.signature)
			if tc.wantErr && err == nil {
				t.Fatal("expected error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}

	if err := validateSM2KeyUsage(nil, true); err == nil {
		t.Fatal("expected nil certificate to be rejected")
	}
}

func TestSM2LeafForDomains(t *testing.T) {
	key := mustSM2TestKey(t)
	ca := selfSignedSM2TestCert(t, key, 8, "ca.example.com", []string{"example.com"}, true, smx509.KeyUsageCertSign)
	leaf := selfSignedSM2TestCert(t, key, 9, "www.example.com", []string{"www.example.com"}, false, smx509.KeyUsageDigitalSignature)
	cnOnly := selfSignedSM2TestCert(t, key, 10, "cn-only.example.com", nil, false, smx509.KeyUsageDigitalSignature)

	selected, err := sm2LeafForDomains([]*smx509.Certificate{ca, leaf}, []string{"www.example.com"})
	if err != nil {
		t.Fatalf("select leaf: %v", err)
	}
	if selected != leaf {
		t.Fatal("selected wrong certificate")
	}

	selected, err = sm2LeafForDomains([]*smx509.Certificate{ca, cnOnly}, []string{"CN-Only.Example.com."})
	if err != nil {
		t.Fatalf("select CN-only leaf: %v", err)
	}
	if selected != cnOnly {
		t.Fatal("CN-only certificate was not selected")
	}

	if _, err := sm2LeafForDomains([]*smx509.Certificate{ca, leaf}, []string{"missing.example.com"}); err == nil {
		t.Fatal("expected missing domain to fail")
	}
	if _, err := sm2LeafForDomains([]*smx509.Certificate{ca, leaf}, nil); err == nil {
		t.Fatal("expected empty domain list to fail")
	}
}

func TestSM2PublicKeysEqual(t *testing.T) {
	key := mustSM2TestKey(t)
	other := mustSM2TestKey(t)

	if !sm2PublicKeysEqual(&key.PublicKey, &key.PublicKey) {
		t.Fatal("identical public keys should be equal")
	}
	if !sm2PublicKeysEqual(key, &key.PublicKey) {
		t.Fatal("private key should compare equal to its public key")
	}
	if sm2PublicKeysEqual(key, other) {
		t.Fatal("different keys should not be equal")
	}
	if sm2PublicKeysEqual(nil, &key.PublicKey) {
		t.Fatal("nil key should not be equal")
	}
	var typedNil *sm2.PrivateKey
	if sm2PublicKeysEqual(typedNil, &key.PublicKey) {
		t.Fatal("typed nil key should not be equal")
	}
}

func TestSM2CertificateRequiresGMSM(t *testing.T) {
	key := mustSM2TestKey(t)
	cert := selfSignedSM2TestCert(t, key, 11, "example.com", []string{"example.com"}, false, smx509.KeyUsageDigitalSignature)
	if _, err := x509.ParseCertificate(cert.Raw); err == nil {
		t.Fatal("expected standard library x509 to reject SM2 certificate")
	}
}
