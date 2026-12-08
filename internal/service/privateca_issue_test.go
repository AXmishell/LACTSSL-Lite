package service

import (
	"crypto/x509"
	"encoding/pem"
	"reflect"
	"testing"

	"lactssl/internal/model"
)

func TestIssuePrivateCertificateLocalhost(t *testing.T) {
	ca, err := GeneratePrivateCA(PrivateCARequest{
		Name:       "test-ca",
		CommonName: "test-ca",
		KeyType:    "ecdsa",
		ValidDays:  365,
	})
	if err != nil {
		t.Fatalf("GeneratePrivateCA returned error: %v", err)
	}
	res, err := IssuePrivateCertificate(ca, PrivateCertRequest{
		Domains:   []string{"localhost"},
		KeyType:   "ecdsa",
		ValidDays: 365,
	})
	if err != nil {
		t.Fatalf("IssuePrivateCertificate returned error: %v", err)
	}
	block, _ := pem.Decode([]byte(res.CertPEM))
	if block == nil {
		t.Fatal("failed to decode issued certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("x509.ParseCertificate returned error: %v", err)
	}
	if !reflect.DeepEqual(cert.DNSNames, []string{"localhost"}) {
		t.Fatalf("DNSNames = %#v, want [localhost]", cert.DNSNames)
	}
}

func TestGeneratePrivateCAHonorsNotForIssuingForRoot(t *testing.T) {
	ca, err := GeneratePrivateCA(PrivateCARequest{
		Name:          "root-ca",
		CommonName:    "root-ca",
		KeyType:       "ecdsa",
		ValidDays:     365,
		NotForIssuing: true,
	})
	if err != nil {
		t.Fatalf("GeneratePrivateCA returned error: %v", err)
	}
	if !ca.NotForIssuing {
		t.Fatal("root CA should keep NotForIssuing")
	}
}

func TestGeneratePrivateCAIgnoresNotForIssuingForIntermediate(t *testing.T) {
	root, err := GeneratePrivateCA(PrivateCARequest{
		Name:          "root-ca",
		CommonName:    "root-ca",
		KeyType:       "ecdsa",
		ValidDays:     365,
		NotForIssuing: true,
	})
	if err != nil {
		t.Fatalf("GeneratePrivateCA(root) returned error: %v", err)
	}
	intermediate, err := GeneratePrivateCA(PrivateCARequest{
		Name:          "intermediate-ca",
		CommonName:    "intermediate-ca",
		KeyType:       "ecdsa",
		ValidDays:     365,
		ParentCertPEM: root.CertPEM,
		ParentKeyPEM:  root.KeyPEM,
		NotForIssuing: true,
	})
	if err != nil {
		t.Fatalf("root marked NotForIssuing should still sign an intermediate CA: %v", err)
	}
	if intermediate.NotForIssuing {
		t.Fatal("intermediate CA should ignore NotForIssuing")
	}
	if _, err := IssuePrivateCertificate(intermediate, PrivateCertRequest{
		Domains:   []string{"example.test"},
		KeyType:   "ecdsa",
		ValidDays: 90,
	}); err != nil {
		t.Fatalf("intermediate CA should still issue SSL certificates: %v", err)
	}
}

func TestIssuePrivateCertificateRejectsNotForIssuingCA(t *testing.T) {
	ca, err := GeneratePrivateCA(PrivateCARequest{
		Name:          "root-ca",
		CommonName:    "root-ca",
		KeyType:       "ecdsa",
		ValidDays:     365,
		NotForIssuing: true,
	})
	if err != nil {
		t.Fatalf("GeneratePrivateCA returned error: %v", err)
	}
	if _, err := IssuePrivateCertificate(ca, PrivateCertRequest{
		Domains:   []string{"example.test"},
		KeyType:   "ecdsa",
		ValidDays: 90,
	}); err == nil {
		t.Fatal("IssuePrivateCertificate should reject a CA marked NotForIssuing")
	}
}

func TestValidateGroupDomainsAllowsSingleLabelForPrivateCA(t *testing.T) {
	groups := []model.CertGroup{{Key: "group", Domains: []string{"localhost"}}}
	if err := validateGroupDomains(groups, false); err != nil {
		t.Fatalf("private CA should accept localhost, got %v", err)
	}
	if err := validateGroupDomains(groups, true); err == nil {
		t.Fatal("public CA should reject localhost")
	}
}

func TestValidTaskDomain(t *testing.T) {
	cases := []struct {
		domain           string
		allowSingleLabel bool
		want             bool
	}{
		{"localhost", true, true},
		{"localhost", false, false},
		{"example.com", true, true},
		{"example.com", false, true},
		{"*.localhost", true, true},
		{"*.localhost", false, false},
		{"bad_domain", true, false},
	}
	for _, tc := range cases {
		if got := validTaskDomain(tc.domain, tc.allowSingleLabel); got != tc.want {
			t.Fatalf("validTaskDomain(%q, %v) = %v, want %v", tc.domain, tc.allowSingleLabel, got, tc.want)
		}
	}
}
