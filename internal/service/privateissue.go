package service

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"time"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

// PrivateCertRequest 描述使用私有 CA 签发终端证书所需的参数。
type PrivateCertRequest struct {
	Domains   []string
	KeyType   string
	ValidDays int
}

// IssuePrivateCertificate 使用私有 CA 为域名签发一张 TLS 服务器证书。
func IssuePrivateCertificate(ca *model.PrivateCA, req PrivateCertRequest) (*ACMEResult, error) {
	if ca == nil {
		return nil, i18n.E("task.error.private_ca_not_found")
	}
	if err := validateCAIssuingPolicy(ca); err != nil {
		return nil, err
	}
	if len(req.Domains) == 0 {
		return nil, i18n.E("service.acme.domains_empty")
	}
	keyType := normalizePrivateCAKeyType(req.KeyType)
	if keyType == "" {
		return nil, i18n.E("task.error.key_type_unsupported")
	}

	caKey, err := parsePrivateKey(ca.KeyPEM)
	if err != nil {
		return nil, err
	}
	caCert, err := parseFirstCertificate(ca.CertPEM)
	if err != nil {
		return nil, err
	}
	if !caCert.IsCA || (caCert.KeyUsage != 0 && caCert.KeyUsage&x509.KeyUsageCertSign == 0) {
		return nil, i18n.E("service.private_ca.cert_not_ca")
	}
	if !publicKeysEqual(caCert.PublicKey, publicKey(caKey)) {
		return nil, i18n.E("service.private_ca.key_mismatch")
	}
	if err := validateCAKeyStrength(caCert.PublicKey); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if now.After(caCert.NotAfter) {
		return nil, i18n.E("service.private_ca.cert_expired")
	}

	// 统一走标识符规范化：IP 放入 IPAddresses，域名放入 DNSNames，
	// 避免把 1.2.3.4 写成 dNSName 导致客户端校验失败。
	identifiers := make([]CertificateIdentifier, 0, len(req.Domains))
	for _, domain := range req.Domains {
		value := strings.TrimSpace(domain)
		if ip := net.ParseIP(value); ip != nil {
			identifiers = append(identifiers, CertificateIdentifier{Type: "ip", Value: ip.String()})
			continue
		}
		identifiers = append(identifiers, CertificateIdentifier{Type: "dns", Value: value})
	}
	_, dnsNames, ipAddresses, err := normalizeCertificateIdentifiers(identifiers)
	if err != nil {
		return nil, err
	}
	if err := validateIssuingCAUsage(caCert, dnsNames, ipAddresses); err != nil {
		return nil, err
	}
	commonName := req.Domains[0]
	if len(dnsNames) > 0 {
		commonName = dnsNames[0]
	}

	leafKey, err := generateCAKey(keyType)
	if err != nil {
		return nil, i18n.E("service.private_ca.generate_key_failed", "error", err.Error())
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, i18n.E("service.private_ca.generate_serial_failed", "error", err.Error())
	}
	serial.SetBit(serial, 127, 1)

	days := req.ValidDays
	if days <= 0 {
		days = 365
	}
	notAfter := now.AddDate(0, 0, days)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}

	keyUsage := x509.KeyUsageDigitalSignature
	if strings.HasPrefix(keyType, "rsa") {
		keyUsage |= x509.KeyUsageKeyEncipherment
	}
	authorityKeyID := caCert.SubjectKeyId
	if len(authorityKeyID) == 0 {
		authorityKeyID = subjectKeyID(caKey)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          subjectKeyID(leafKey),
		AuthorityKeyId:        authorityKeyID,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddresses,
		CRLDistributionPoints: append([]string(nil), caCert.CRLDistributionPoints...),
		OCSPServer:            append([]string(nil), caCert.OCSPServer...),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, publicKey(leafKey), caKey)
	if err != nil {
		return nil, i18n.E("service.private_ca.create_cert_failed", "error", err.Error())
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, i18n.E("service.private_ca.create_cert_failed", "error", err.Error())
	}
	keyPEM, err := encodePrivateKey(leafKey)
	if err != nil {
		return nil, i18n.E("service.private_ca.encode_key_failed", "error", err.Error())
	}
	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))

	return &ACMEResult{
		CertPEM:      leafPEM,
		KeyPEM:       string(keyPEM),
		FullchainPEM: leafPEM,
		Issuer:       issuer,
		Serial:       strings.ToUpper(leaf.SerialNumber.Text(16)),
		NotBefore:    leaf.NotBefore,
		NotAfter:     leaf.NotAfter,
	}, nil
}
