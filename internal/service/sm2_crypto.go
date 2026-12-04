package service

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// generateSM2Key 生成 SM2 私钥，并返回 PKCS#8 PEM 编码。
// 使用 PKCS#8 是为了兼容更多国密 CA；SEC1 仅作为解析时的兼容格式。
func generateSM2Key() (*sm2.PrivateKey, string, error) {
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate sm2 key: %w", err)
	}
	der, err := smx509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("marshal sm2 private key: %w", err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if encoded == nil {
		return nil, "", errors.New("encode sm2 private key PEM")
	}
	return key, string(encoded), nil
}

// createSM2CSR 为给定域名创建 SM2 证书请求。
// 零信的三证书流程只接受普通域名，因此通配符和 IP 地址在这里直接拒绝。
func createSM2CSR(key *sm2.PrivateKey, domains []string) ([]byte, error) {
	if key == nil {
		return nil, errors.New("sm2 private key is required")
	}
	if len(domains) == 0 {
		return nil, errors.New("at least one domain is required")
	}
	cleaned := make([]string, 0, len(domains))
	for _, domain := range domains {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			return nil, errors.New("domain must not be empty")
		}
		if strings.Contains(domain, "*") {
			return nil, fmt.Errorf("wildcard domain is not supported: %s", domain)
		}
		if net.ParseIP(domain) != nil {
			return nil, fmt.Errorf("IP address is not supported: %s", domain)
		}
		cleaned = append(cleaned, domain)
	}

	subject := pkix.Name{}
	// X.509 CN 最长 64 个字符；超长域名只放到 SAN 中。
	if len(cleaned[0]) <= 64 {
		subject.CommonName = cleaned[0]
	}
	template := &smx509.CertificateRequest{
		Subject:            subject,
		DNSNames:           cleaned,
		SignatureAlgorithm: smx509.SM2WithSM3,
	}
	der, err := smx509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, fmt.Errorf("create sm2 certificate request: %w", err)
	}
	return der, nil
}

// parseSM2PrivateKeyPEM 解析 PEM 中的第一个私钥块，支持 PKCS#8 与 SEC1。
// 其他类型的 PEM 块（例如证书）会被跳过，便于直接处理上游返回的混合内容。
func parseSM2PrivateKeyPEM(value []byte) (*sm2.PrivateKey, error) {
	rest := value
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "PRIVATE KEY":
			parsed, err := smx509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse pkcs#8 private key: %w", err)
			}
			return sm2PrivateKeyFromParsed(parsed)
		case "EC PRIVATE KEY":
			ecKey, err := smx509.ParseECPrivateKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse ec private key: %w", err)
			}
			return sm2PrivateKeyFromEC(ecKey)
		}
	}
	return nil, errors.New("no sm2 private key PEM block found")
}

// sm2PrivateKeyFromParsed 将 smx509.ParsePKCS8PrivateKey 的结果转换为 SM2 私钥。
func sm2PrivateKeyFromParsed(parsed any) (*sm2.PrivateKey, error) {
	switch key := parsed.(type) {
	case *sm2.PrivateKey:
		if key == nil {
			return nil, errors.New("sm2 private key is empty")
		}
		return key, nil
	case *ecdsa.PrivateKey:
		return sm2PrivateKeyFromEC(key)
	case *rsa.PrivateKey:
		return nil, errors.New("RSA private key is not an SM2 key")
	default:
		return nil, fmt.Errorf("unsupported private key type %T", parsed)
	}
}

// sm2PrivateKeyFromEC 将 SM2 曲线上的 ECDSA 私钥转换为 SM2 私钥。
func sm2PrivateKeyFromEC(key *ecdsa.PrivateKey) (*sm2.PrivateKey, error) {
	if key == nil {
		return nil, errors.New("ec private key is empty")
	}
	converted, err := new(sm2.PrivateKey).FromECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("convert to sm2 private key: %w", err)
	}
	return converted, nil
}

// parseSM2CertificatePEM 解析单个 SM2 证书，只接受 CERTIFICATE PEM 块。
func parseSM2CertificatePEM(value []byte) (*smx509.Certificate, error) {
	value = bytes.TrimSpace(value)
	if len(value) == 0 {
		return nil, errors.New("certificate PEM is empty")
	}
	block, _ := pem.Decode(value)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("unexpected PEM block type %q", block.Type)
	}
	cert, err := smx509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse sm2 certificate: %w", err)
	}
	return cert, nil
}

// parseCertificatesPEM 解析 PEM 中所有 CERTIFICATE 块，忽略其他类型的块。
func parseCertificatesPEM(value []byte) ([]*smx509.Certificate, error) {
	rest := value
	var certs []*smx509.Certificate
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := smx509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse sm2 certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate PEM block found")
	}
	return certs, nil
}

// buildSM2FullchainPEM 将 leaf 与 extras 中的证书按顺序合并为完整链。
// 与 NormalizeCertificateChain 一样，只允许 CERTIFICATE 块和块间空白，
// 拒绝任意尾随文本，避免把非证书内容原样部署到用户路径。
func buildSM2FullchainPEM(leaf *smx509.Certificate, extras ...[]byte) (string, error) {
	if leaf == nil || len(leaf.Raw) == 0 {
		return "", errors.New("leaf certificate is required")
	}
	leafBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	if leafBlock == nil {
		return "", errors.New("encode leaf certificate PEM")
	}

	total := len(leafBlock)
	if total > maxChainPEMBytes {
		return "", fmt.Errorf("certificate chain exceeds %d bytes", maxChainPEMBytes)
	}
	for _, part := range extras {
		total += len(part)
		if total > maxChainPEMBytes {
			return "", fmt.Errorf("certificate chain exceeds %d bytes", maxChainPEMBytes)
		}
	}

	parts := make([][]byte, 0, len(extras)+1)
	parts = append(parts, leafBlock)
	parts = append(parts, extras...)

	var (
		out   bytes.Buffer
		seen  = make(map[[sha256.Size]byte]bool)
		count int
	)
	for _, part := range parts {
		rest := part
		for {
			// pem.Decode 会跳过前导垃圾，因此必须先确认当前位置就是证书头。
			rest = bytes.TrimLeft(rest, " \t\r\n")
			if len(rest) == 0 {
				break
			}
			if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
				return "", errInvalidChainPEM
			}
			block, next := pem.Decode(rest)
			if block == nil || block.Type != "CERTIFICATE" {
				return "", errInvalidChainPEM
			}
			if _, err := smx509.ParseCertificate(block.Bytes); err != nil {
				return "", fmt.Errorf("invalid certificate in chain: %w", err)
			}
			sum := sha256.Sum256(block.Bytes)
			if !seen[sum] {
				seen[sum] = true
				count++
				if count > maxChainCertificates {
					return "", fmt.Errorf("certificate chain exceeds %d certificates", maxChainCertificates)
				}
				out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}))
			}
			rest = next
		}
	}
	if out.Len() == 0 {
		return "", errors.New("certificate chain is empty")
	}
	return out.String(), nil
}

// sm2PublicKeysEqual 比较两个公钥。SM2 曲线不受标准库支持，因此先尝试
// crypto/x509，失败后再回退到 gmsm 的 smx509 编码。
func sm2PublicKeysEqual(first, second crypto.PublicKey) bool {
	first = unwrapSM2PublicKey(first)
	second = unwrapSM2PublicKey(second)
	if first == nil || second == nil {
		return false
	}
	if firstDER, err := x509.MarshalPKIXPublicKey(first); err == nil {
		if secondDER, err := x509.MarshalPKIXPublicKey(second); err == nil {
			return bytes.Equal(firstDER, secondDER)
		}
	}
	firstDER, firstErr := smx509.MarshalPKIXPublicKey(first)
	secondDER, secondErr := smx509.MarshalPKIXPublicKey(second)
	if firstErr != nil || secondErr != nil {
		return false
	}
	return bytes.Equal(firstDER, secondDER)
}

// unwrapSM2PublicKey 接受 *sm2.PrivateKey 等签名者，并取出其公钥。
// *sm2.PrivateKey 的 Public() 实际返回 *ecdsa.PublicKey（SM2 曲线）。
func unwrapSM2PublicKey(key crypto.PublicKey) crypto.PublicKey {
	if key == nil {
		return nil
	}
	value := reflect.ValueOf(key)
	if value.Kind() == reflect.Ptr && value.IsNil() {
		return nil
	}
	if signer, ok := key.(interface{ Public() crypto.PublicKey }); ok {
		return signer.Public()
	}
	return key
}

// validateSM2Certificate 校验证书是否精确覆盖请求域名，且公钥与私钥匹配。
func validateSM2Certificate(leaf *smx509.Certificate, domains []string, publicKey crypto.PublicKey) error {
	if leaf == nil {
		return errors.New("certificate is required")
	}
	if publicKey == nil {
		return errors.New("public key is required")
	}
	normalized, err := normalizeSM2Domains(domains)
	if err != nil {
		return err
	}
	if !sm2CertificateCoversDomains(leaf, normalized) {
		return errors.New("certificate does not cover requested domains")
	}
	if leaf.PublicKey == nil || !sm2PublicKeysEqual(leaf.PublicKey, publicKey) {
		return errors.New("certificate public key does not match the supplied key")
	}
	return nil
}

// validateSM2KeyUsage 校验签名证书或加密证书的 KeyUsage。
func validateSM2KeyUsage(leaf *smx509.Certificate, signature bool) error {
	if leaf == nil {
		return errors.New("certificate is required")
	}
	// KeyUsage 为 0 表示证书未声明用途；部分国密 CA 会省略该扩展，
	// 为了兼容这类证书这里直接放行，由后续部署/握手阶段再验证。
	if leaf.KeyUsage == 0 {
		return nil
	}
	if signature {
		if leaf.KeyUsage&(smx509.KeyUsageDigitalSignature|smx509.KeyUsageContentCommitment) == 0 {
			return errors.New("certificate is not valid for digital signature")
		}
		return nil
	}
	if leaf.KeyUsage&(smx509.KeyUsageKeyEncipherment|smx509.KeyUsageDataEncipherment|smx509.KeyUsageKeyAgreement) == 0 {
		return errors.New("certificate is not valid for key encipherment")
	}
	return nil
}

// sm2LeafForDomains 从证书链中选择非 CA 且覆盖请求域名的终端证书。
func sm2LeafForDomains(certs []*smx509.Certificate, domains []string) (*smx509.Certificate, error) {
	normalized, err := normalizeSM2Domains(domains)
	if err != nil {
		return nil, err
	}
	for _, cert := range certs {
		if cert == nil || cert.IsCA {
			continue
		}
		if sm2CertificateCoversDomains(cert, normalized) {
			return cert, nil
		}
	}
	return nil, errors.New("no leaf certificate covers requested domains")
}

// normalizeSM2Domains 清理并校验请求域名列表。
func normalizeSM2Domains(domains []string) ([]string, error) {
	if len(domains) == 0 {
		return nil, errors.New("at least one domain is required")
	}
	normalized := make([]string, 0, len(domains))
	for _, domain := range domains {
		domain = normalizeSM2Domain(domain)
		if domain == "" {
			return nil, errors.New("domain must not be empty")
		}
		normalized = append(normalized, domain)
	}
	return normalized, nil
}

// normalizeSM2Domain 统一大小写并去掉末尾的点，用于证书域名比较。
func normalizeSM2Domain(domain string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(domain)), ".")
}

// sm2CertificateCoversDomains 判断证书的 SAN 或 CN 是否精确覆盖全部域名。
func sm2CertificateCoversDomains(cert *smx509.Certificate, domains []string) bool {
	if cert == nil {
		return false
	}
	allowed := make(map[string]bool, len(cert.DNSNames)+1)
	for _, name := range cert.DNSNames {
		if normalized := normalizeSM2Domain(name); normalized != "" {
			allowed[normalized] = true
		}
	}
	if normalized := normalizeSM2Domain(cert.Subject.CommonName); normalized != "" {
		allowed[normalized] = true
	}
	for _, domain := range domains {
		if !allowed[normalizeSM2Domain(domain)] {
			return false
		}
	}
	return true
}
