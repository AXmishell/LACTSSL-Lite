package certcrypto

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"
)

func TestKeyTypePersistedValues(t *testing.T) {
	want := map[KeyType]string{
		EC256:   "P256",
		EC384:   "P384",
		RSA2048: "2048",
		RSA3072: "3072",
		RSA4096: "4096",
		RSA8192: "8192",
	}

	for keyType, value := range want {
		if string(keyType) != value {
			t.Errorf("KeyType %v = %q, want %q", keyType, string(keyType), value)
		}
	}
}

func TestGeneratePrivateKeyRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		keyType KeyType
		block   string
	}{
		{name: "EC P256", keyType: EC256, block: "EC PRIVATE KEY"},
		{name: "EC P384", keyType: EC384, block: "EC PRIVATE KEY"},
		{name: "RSA 2048", keyType: RSA2048, block: "RSA PRIVATE KEY"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := GeneratePrivateKey(tt.keyType)
			if err != nil {
				t.Fatalf("GeneratePrivateKey(%q) error = %v", tt.keyType, err)
			}

			switch tt.keyType {
			case EC256, EC384:
				ecKey, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("GeneratePrivateKey(%q) returned %T, want *ecdsa.PrivateKey", tt.keyType, key)
				}
				wantCurve := elliptic.P256()
				if tt.keyType == EC384 {
					wantCurve = elliptic.P384()
				}
				if ecKey.Curve != wantCurve {
					t.Errorf("curve = %v, want %v", ecKey.Curve, wantCurve)
				}
			case RSA2048:
				rsaKey, ok := key.(*rsa.PrivateKey)
				if !ok {
					t.Fatalf("GeneratePrivateKey(%q) returned %T, want *rsa.PrivateKey", tt.keyType, key)
				}
				if rsaKey.N.BitLen() != 2048 {
					t.Errorf("RSA bits = %d, want 2048", rsaKey.N.BitLen())
				}
			}

			encoded := PEMEncode(key)
			if len(encoded) == 0 {
				t.Fatal("PEMEncode returned empty output")
			}

			block, rest := pem.Decode(encoded)
			if block == nil {
				t.Fatal("PEMEncode output is not valid PEM")
			}
			if len(bytes.TrimSpace(rest)) != 0 {
				t.Errorf("PEMEncode left trailing data: %q", rest)
			}
			if block.Type != tt.block {
				t.Errorf("PEM block type = %q, want %q", block.Type, tt.block)
			}

			parsed, err := ParsePEMPrivateKey(encoded)
			if err != nil {
				t.Fatalf("ParsePEMPrivateKey() error = %v", err)
			}
			assertSamePublicKey(t, key, parsed)
		})
	}
}

func TestParsePEMPrivateKeyLegacyFormats(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}

	rsaPKCS1 := x509.MarshalPKCS1PrivateKey(rsaKey)
	ecSEC1, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal EC SEC1: %v", err)
	}
	rsaPKCS8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal RSA PKCS#8: %v", err)
	}
	ecPKCS8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal EC PKCS#8: %v", err)
	}
	edPKCS8, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatalf("marshal Ed25519 PKCS#8: %v", err)
	}

	tests := []struct {
		name  string
		block string
		der   []byte
		want  crypto.PrivateKey
	}{
		{name: "RSA PKCS#1", block: "RSA PRIVATE KEY", der: rsaPKCS1, want: rsaKey},
		{name: "EC SEC1", block: "EC PRIVATE KEY", der: ecSEC1, want: ecKey},
		{name: "RSA PKCS#8", block: "PRIVATE KEY", der: rsaPKCS8, want: rsaKey},
		{name: "EC PKCS#8", block: "PRIVATE KEY", der: ecPKCS8, want: ecKey},
		{name: "Ed25519 PKCS#8", block: "PRIVATE KEY", der: edPKCS8, want: edKey},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded := pem.EncodeToMemory(&pem.Block{Type: tt.block, Bytes: tt.der})
			parsed, err := ParsePEMPrivateKey(encoded)
			if err != nil {
				t.Fatalf("ParsePEMPrivateKey() error = %v", err)
			}
			assertSamePublicKey(t, tt.want, parsed)
		})
	}
}

func TestParsePEMPrivateKeySkipsNonKeyBlocks(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}

	var bundle []byte
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x01}})...)
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x02}})...)
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)

	parsed, err := ParsePEMPrivateKey(bundle)
	if err != nil {
		t.Fatalf("ParsePEMPrivateKey() error = %v", err)
	}
	assertSamePublicKey(t, key, parsed)
}

func TestParsePEMPrivateKeyErrors(t *testing.T) {
	t.Run("empty input", func(t *testing.T) {
		if _, err := ParsePEMPrivateKey(nil); err == nil {
			t.Fatal("ParsePEMPrivateKey(nil) error = nil, want error")
		}
	})

	t.Run("no key block", func(t *testing.T) {
		onlyCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x01}})
		if _, err := ParsePEMPrivateKey(onlyCert); err == nil {
			t.Fatal("ParsePEMPrivateKey(cert only) error = nil, want error")
		}
	})

	t.Run("corrupted key block", func(t *testing.T) {
		corrupt := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a key")})
		if _, err := ParsePEMPrivateKey(corrupt); err == nil {
			t.Fatal("ParsePEMPrivateKey(corrupt) error = nil, want error")
		}
	})
}

func TestParsePEMBundle(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	cert := mustSelfSignedCertificate(t, key, "example.com")

	var bundle []byte
	bundle = append(bundle, PEMEncode(key)...)
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "SOME OTHER BLOCK", Bytes: []byte("ignored")})...)
	bundle = append(bundle, PEMEncode(cert)...)

	certs, err := ParsePEMBundle(bundle)
	if err != nil {
		t.Fatalf("ParsePEMBundle() error = %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("ParsePEMBundle() returned %d certificates, want 1", len(certs))
	}
	if certs[0].Subject.CommonName != "example.com" {
		t.Errorf("CommonName = %q, want example.com", certs[0].Subject.CommonName)
	}

	if _, err := ParsePEMBundle(PEMEncode(key)); err == nil {
		t.Fatal("ParsePEMBundle(key only) error = nil, want error")
	}
}

func TestCreateCSR(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}

	der, err := CreateCSR(key, CSROptions{
		Domain:         "example.com",
		SAN:            []string{"example.com", "www.example.com", "127.0.0.1", "::1"},
		MustStaple:     true,
		EmailAddresses: []string{"admin@example.com"},
	})
	if err != nil {
		t.Fatalf("CreateCSR() error = %v", err)
	}

	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature invalid: %v", err)
	}

	if csr.Subject.CommonName != "example.com" {
		t.Errorf("CommonName = %q, want example.com", csr.Subject.CommonName)
	}
	for _, name := range []string{"example.com", "www.example.com"} {
		if !slices.Contains(csr.DNSNames, name) {
			t.Errorf("DNSNames %v does not contain %q", csr.DNSNames, name)
		}
	}
	if len(csr.IPAddresses) != 2 {
		t.Errorf("IPAddresses = %v, want 2 entries", csr.IPAddresses)
	}
	if len(csr.EmailAddresses) != 1 || csr.EmailAddresses[0] != "admin@example.com" {
		t.Errorf("EmailAddresses = %v, want [admin@example.com]", csr.EmailAddresses)
	}

	var mustStaple *pkix.Extension
	for i := range csr.Extensions {
		if csr.Extensions[i].Id.Equal(tlsFeatureExtensionOID) {
			mustStaple = &csr.Extensions[i]
			break
		}
	}
	if mustStaple == nil {
		t.Fatal("TLS Feature extension not found")
	}
	if !bytes.Equal(mustStaple.Value, ocspMustStapleFeature) {
		t.Errorf("TLS Feature value = %x, want %x", mustStaple.Value, ocspMustStapleFeature)
	}

	pemCSR := PEMEncode(csr)
	block, _ := pem.Decode(pemCSR)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("PEMEncode(csr) returned invalid CSR PEM: %v", block)
	}
	if _, err := x509.ParseCertificateRequest(block.Bytes); err != nil {
		t.Errorf("PEMEncode(csr) output does not parse: %v", err)
	}
}

func TestGeneratePrivateKeyInvalid(t *testing.T) {
	if _, err := GeneratePrivateKey(KeyType("invalid")); err == nil {
		t.Fatal("GeneratePrivateKey(invalid) error = nil, want error")
	}
}

func mustSelfSignedCertificate(t *testing.T, key crypto.Signer, domain string) *x509.Certificate {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func assertSamePublicKey(t *testing.T, want, got crypto.PrivateKey) {
	t.Helper()

	wantSigner, ok := want.(crypto.Signer)
	if !ok {
		t.Fatalf("want key %T does not implement crypto.Signer", want)
	}
	gotSigner, ok := got.(crypto.Signer)
	if !ok {
		t.Fatalf("got key %T does not implement crypto.Signer", got)
	}

	wantDER, err := x509.MarshalPKIXPublicKey(wantSigner.Public())
	if err != nil {
		t.Fatalf("marshal want public key: %v", err)
	}
	gotDER, err := x509.MarshalPKIXPublicKey(gotSigner.Public())
	if err != nil {
		t.Fatalf("marshal got public key: %v", err)
	}
	if !bytes.Equal(wantDER, gotDER) {
		t.Error("parsed public key does not match original")
	}
}
