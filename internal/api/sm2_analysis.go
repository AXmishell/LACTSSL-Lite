package api

import (
	"crypto/ecdsa"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/emmansun/gmsm/smx509"

	"lactssl/internal/i18n"
)

// parseSM2PEMChain 解析一段可能包含 SM2 证书的 PEM 链。
// 标准库 crypto/x509 无法解析 SM2 曲线，这里统一使用 gmsm 的 smx509。
func parseSM2PEMChain(data string) ([]*smx509.Certificate, error) {
	rest := []byte(data)
	var certs []*smx509.Certificate
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := smx509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, i18n.E("api.error.parse_cert_failed", "error", err.Error())
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, i18n.E("api.error.no_valid_cert")
	}
	return certs, nil
}

// analyzeSM2PEM 与 analyzePEM 输出相同的分析结构，但使用 smx509 解析 SM2 证书。
func analyzeSM2PEM(fullchain string, locales ...i18n.Locale) (*certAnalysis, error) {
	current := i18n.Default
	if len(locales) > 0 {
		current = locales[0]
	}
	certs, err := parseSM2PEMChain(fullchain)
	if err != nil {
		return nil, err
	}
	var leaf *smx509.Certificate
	for _, c := range certs {
		if !c.IsCA {
			leaf = c
			break
		}
	}
	if leaf == nil {
		leaf = certs[0]
	}
	algorithm := leaf.SignatureAlgorithm.String()
	publicAlgorithm := sm2PublicKeyAlgorithm(leaf)
	analysis := &certAnalysis{
		Subject:            leaf.Subject.String(),
		Issuer:             leaf.Issuer.String(),
		Serial:             strings.ToUpper(leaf.SerialNumber.Text(16)),
		SignatureAlgorithm: algorithm,
		PublicKeyAlgorithm: publicAlgorithm,
		NotBefore:          leaf.NotBefore,
		NotAfter:           leaf.NotAfter,
		DNSNames:           leaf.DNSNames,
		DaysLeft:           int(time.Until(leaf.NotAfter).Hours() / 24),
		ValidityDays:       int(leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24),
	}
	if analysis.DNSNames == nil {
		analysis.DNSNames = []string{}
	}
	for _, name := range leaf.DNSNames {
		if strings.HasPrefix(name, "*.") {
			analysis.IsWildcard = true
			break
		}
	}
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); ok && pub.Curve != nil {
		analysis.KeyBits = pub.Curve.Params().BitSize
	}

	type issueDef struct {
		key     string
		params  map[string]any
		penalty int
	}
	issues := []issueDef{}
	if time.Now().After(leaf.NotAfter) {
		issues = append(issues, issueDef{key: "cert.issue.expired", penalty: 50})
	} else if analysis.DaysLeft <= 30 {
		issues = append(issues, issueDef{key: "cert.issue.expiring", params: map[string]any{"days": analysis.DaysLeft}, penalty: 15})
	}
	if leaf.Subject.String() == leaf.Issuer.String() {
		issues = append(issues, issueDef{key: "cert.issue.self_signed", penalty: 20})
	}
	if strings.Contains(strings.ToUpper(algorithm), "SHA1") {
		issues = append(issues, issueDef{key: "cert.issue.sha1", penalty: 20})
	}
	if analysis.ValidityDays > 398 {
		issues = append(issues, issueDef{key: "cert.issue.validity", penalty: 10})
	}
	if len(leaf.DNSNames) == 0 {
		issues = append(issues, issueDef{key: "cert.issue.no_san", penalty: 10})
	}
	if len(certs) > 1 && leaf.Issuer.String() != certs[1].Subject.String() {
		issues = append(issues, issueDef{key: "cert.issue.chain", penalty: 10})
	}

	score := 100
	for _, issue := range issues {
		score -= issue.penalty
	}
	if score < 0 {
		score = 0
	}
	analysis.Score = score
	switch {
	case score >= 90:
		analysis.Level = "excellent"
	case score >= 70:
		analysis.Level = "good"
	case score >= 50:
		analysis.Level = "warning"
	default:
		analysis.Level = "danger"
	}
	analysis.Issues = make([]string, len(issues))
	for index, issue := range issues {
		analysis.Issues[index] = i18n.T(current, issue.key, issue.params)
	}

	for _, c := range certs {
		item := chainItem{
			Subject:      c.Subject.String(),
			Issuer:       c.Issuer.String(),
			IsCA:         c.IsCA,
			NotBefore:    c.NotBefore,
			NotAfter:     c.NotAfter,
			Signature:    c.SignatureAlgorithm.String(),
			SerialNumber: strings.ToUpper(c.SerialNumber.Text(16)),
			PublicKey:    sm2PublicKeyAlgorithm(c),
		}
		analysis.Chain = append(analysis.Chain, item)
	}
	return analysis, nil
}

func sm2PublicKeyAlgorithm(cert *smx509.Certificate) string {
	if cert == nil {
		return ""
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && pub.Curve != nil {
		name := strings.ToLower(pub.Curve.Params().Name)
		if name == "sm2p256v1" || strings.Contains(name, "sm2") {
			return "SM2"
		}
		return fmt.Sprintf("ECDSA %d", pub.Curve.Params().BitSize)
	}
	if cert.PublicKeyAlgorithm == smx509.ECDSA {
		return "ECDSA"
	}
	return cert.PublicKeyAlgorithm.String()
}
