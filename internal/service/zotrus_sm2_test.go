package service

import (
	"testing"

	"github.com/emmansun/gmsm/smx509"

	"lactssl/internal/model"
)

func TestZotrusOrderKeyType(t *testing.T) {
	cases := map[string]string{
		"":         "P256",
		"ecdsa":    "P256",
		"ecdsa384": "P384",
		"rsa2048":  "2048",
		"rsa4096":  "4096",
		"sm2":      "sm2",
		"SM2":      "sm2",
		" sm2 ":    "sm2",
	}
	for input, want := range cases {
		if got := zotrusOrderKeyType(input); got != want {
			t.Fatalf("zotrusOrderKeyType(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestHasEnabledDeployNode(t *testing.T) {
	nodes := []model.PipelineNode{
		{Type: model.PipelineApply, Enabled: true},
		{Type: model.PipelineDeploy, Enabled: false},
	}
	if hasEnabledDeployNode(nodes) {
		t.Fatal("disabled deploy node should not block SM2 issuance")
	}
	nodes = append(nodes, model.PipelineNode{Type: model.PipelineDeploy, Enabled: true})
	if !hasEnabledDeployNode(nodes) {
		t.Fatal("enabled deploy node should block SM2 issuance")
	}
}

func TestValidateSM2Bundle(t *testing.T) {
	signKey := mustSM2TestKey(t)
	encKey := mustSM2TestKey(t)
	signCert := selfSignedSM2TestCert(t, signKey, 1, "sm2.example.com", []string{"sm2.example.com"}, false, smx509.KeyUsageDigitalSignature)
	encCert := selfSignedSM2TestCert(t, encKey, 2, "sm2.example.com", []string{"sm2.example.com"}, false, smx509.KeyUsageKeyEncipherment)

	bundle := &model.CertificateBundle{
		SM2SignCertPEM:      string(sm2TestCertPEM(signCert)),
		SM2SignKeyPEM:       string(sm2TestPKCS8PEM(t, signKey)),
		SM2SignFullchainPEM: string(sm2TestCertPEM(signCert)),
		SM2EncCertPEM:       string(sm2TestCertPEM(encCert)),
		SM2EncKeyPEM:        string(sm2TestPKCS8PEM(t, encKey)),
		SM2EncFullchainPEM:  string(sm2TestCertPEM(encCert)),
	}
	if err := validateSM2Bundle(bundle, []string{"sm2.example.com"}); err != nil {
		t.Fatalf("valid SM2 bundle rejected: %v", err)
	}
	if err := validateSM2Bundle(bundle, []string{"other.example.com"}); err == nil {
		t.Fatal("SM2 bundle with mismatched domain should be rejected")
	}

	bundle.SM2SignKeyPEM = string(sm2TestPKCS8PEM(t, encKey))
	if err := validateSM2Bundle(bundle, []string{"sm2.example.com"}); err == nil {
		t.Fatal("SM2 bundle with mismatched sign key should be rejected")
	}
}
