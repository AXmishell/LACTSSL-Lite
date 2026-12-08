package paneltls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestValidateACMEConfigNormalizes(t *testing.T) {
	cfg, err := ValidateACMEConfig(ACMEConfig{
		Domains:      []string{" SSL.Example.COM ", "ssl.example.com"},
		CA:           "",
		KeyType:      "RSA2048",
		DNSAccountID: 2,
		AutoRenew:    true,
		RenewDays:    0,
	})
	if err != nil {
		t.Fatalf("ValidateACMEConfig returned error: %v", err)
	}
	if cfg.CA != "letsencrypt" {
		t.Fatalf("CA = %q, want letsencrypt", cfg.CA)
	}
	if cfg.KeyType != "rsa2048" {
		t.Fatalf("KeyType = %q, want rsa2048", cfg.KeyType)
	}
	if cfg.Challenge != "dns01" {
		t.Fatalf("Challenge = %q, want dns01", cfg.Challenge)
	}
	if cfg.RenewDays != 30 {
		t.Fatalf("RenewDays = %d, want 30", cfg.RenewDays)
	}
	if len(cfg.Domains) != 1 || cfg.Domains[0] != "ssl.example.com" {
		t.Fatalf("Domains = %#v, want [ssl.example.com]", cfg.Domains)
	}
}

func TestValidateACMEConfigAcceptsPrivateCA(t *testing.T) {
	cfg, err := ValidateACMEConfig(ACMEConfig{
		Domains:   []string{"ssl.example.com"},
		CA:        "private-ca:7",
		KeyType:   "ecdsa",
		AutoRenew: true,
	})
	if err != nil {
		t.Fatalf("ValidateACMEConfig returned error: %v", err)
	}
	if cfg.CA != "private-ca:7" {
		t.Fatalf("CA = %q, want private-ca:7", cfg.CA)
	}
}

func TestValidateACMEConfigPrivateCALocalhost(t *testing.T) {
	cfg, err := ValidateACMEConfig(ACMEConfig{
		Domains: []string{"localhost"},
		CA:      "private-ca:7",
		KeyType: "ecdsa",
	})
	if err != nil {
		t.Fatalf("ValidateACMEConfig returned error for private CA localhost: %v", err)
	}
	if cfg.CA != "private-ca:7" {
		t.Fatalf("CA = %q, want private-ca:7", cfg.CA)
	}
	if len(cfg.Domains) != 1 || cfg.Domains[0] != "localhost" {
		t.Fatalf("Domains = %#v, want [localhost]", cfg.Domains)
	}

	if _, err := ValidateACMEConfig(ACMEConfig{
		Domains: []string{"localhost"},
		CA:      "letsencrypt",
		KeyType: "ecdsa",
	}); err == nil {
		t.Fatal("expected public CA to reject localhost")
	}
}

func TestValidateACMEConfigRejectsUnsupportedValues(t *testing.T) {
	cases := []ACMEConfig{
		{},
		{Domains: []string{"bad domain"}},
		{Domains: []string{"ssl.example.com"}, CA: "zotrus"},
		{Domains: []string{"ssl.example.com"}, KeyType: "sm2"},
		{Domains: []string{"ssl.example.com"}, Challenge: "http01"},
		{Domains: []string{"ssl.example.com"}, RenewDays: 99},
		{Domains: []string{"ssl.example.com"}, DNSAccountID: -1},
	}
	for index, cfg := range cases {
		if _, err := ValidateACMEConfig(cfg); err == nil {
			t.Fatalf("case %d: expected error, got nil", index)
		}
	}
}

func TestParseCertificateAndInfo(t *testing.T) {
	certPEM, keyPEM := testCertificate(t, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	loaded, err := parseCertificate(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("parseCertificate returned error: %v", err)
	}
	if loaded.leaf == nil {
		t.Fatal("leaf is nil")
	}
	if err := validateCertificateTime(loaded.leaf, time.Now()); err != nil {
		t.Fatalf("validateCertificateTime returned error: %v", err)
	}
	info := certificateInfo(loaded.leaf)
	if info.Serial == "" {
		t.Fatal("serial is empty")
	}
	if len(info.DNSNames) == 0 || info.DNSNames[0] != "ssl.example.com" {
		t.Fatalf("DNSNames = %#v", info.DNSNames)
	}
}

func TestParseCertificateRejectsExpired(t *testing.T) {
	certPEM, keyPEM := testCertificate(t, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	loaded, err := parseCertificate(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("parseCertificate returned error: %v", err)
	}
	if err := validateCertificateTime(loaded.leaf, time.Now()); err == nil {
		t.Fatal("expected expired certificate error")
	}
}

func TestRestartRequired(t *testing.T) {
	cases := []struct {
		previous bool
		next     bool
		active   bool
		want     bool
	}{
		{previous: false, next: false, active: false, want: false},
		{previous: false, next: true, active: false, want: true},
		{previous: true, next: true, active: true, want: false},
		{previous: true, next: true, active: false, want: true},
		{previous: true, next: false, active: true, want: true},
	}
	for _, tc := range cases {
		if got := restartRequired(tc.previous, tc.next, tc.active); got != tc.want {
			t.Fatalf("restartRequired(%v,%v,%v) = %v, want %v", tc.previous, tc.next, tc.active, got, tc.want)
		}
	}
}

func testCertificate(t *testing.T, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "ssl.example.com"},
		DNSNames:     []string{"ssl.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}
