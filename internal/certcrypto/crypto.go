// Package certcrypto 提供证书私钥、PEM 与 CSR 的生成和解析工具。
//
// 该包提供私钥、PEM 与 CSR 工具；KeyType 的字符串取值保持不变，
// 因为历史数据库和 API 中已经持久化了这些值。
package certcrypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
)

// KeyType 表示私钥算法以及密钥长度或曲线。
type KeyType string

// 这些字符串值会持久化到数据库和 API 中，禁止修改。
const (
	EC256   KeyType = "P256"
	EC384   KeyType = "P384"
	RSA2048 KeyType = "2048"
	RSA3072 KeyType = "3072"
	RSA4096 KeyType = "4096"
	RSA8192 KeyType = "8192"
)

// tlsFeatureExtensionOID 是 TLS Feature 扩展（RFC 7633）的 OID。
var tlsFeatureExtensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}

// ocspMustStapleFeature 是 status_request(5) 的 DER 编码。
var ocspMustStapleFeature = []byte{0x30, 0x03, 0x02, 0x01, 0x05}

// GeneratePrivateKey 根据 keyType 生成对应算法和长度的私钥。
func GeneratePrivateKey(keyType KeyType) (crypto.PrivateKey, error) {
	switch keyType {
	case EC256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case EC384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case RSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case RSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case RSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case RSA8192:
		return rsa.GenerateKey(rand.Reader, 8192)
	default:
		return nil, fmt.Errorf("invalid key type: %q", string(keyType))
	}
}

// PEMEncode 将私钥、CSR 或证书请求编码为 PEM。
//
// 私钥沿用历史格式：ECDSA 使用 SEC1（EC PRIVATE KEY），RSA 使用 PKCS#1
// （RSA PRIVATE KEY），以兼容已存储的密钥。不支持的类型返回 nil。
func PEMEncode(data any) []byte {
	switch value := data.(type) {
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(value)
		if err != nil {
			return nil
		}
		return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	case *rsa.PrivateKey:
		return pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(value),
		})
	case *x509.CertificateRequest:
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: value.Raw})
	case *x509.Certificate:
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: value.Raw})
	default:
		return nil
	}
}

// ParsePEMPrivateKey 从 PEM 数据中解析私钥。
//
// 支持 PRIVATE KEY（PKCS#8，含 RSA/ECDSA/Ed25519）、RSA PRIVATE KEY
// （PKCS#1）和 EC PRIVATE KEY（SEC1）。解析时会跳过非私钥 PEM 块。
func ParsePEMPrivateKey(key []byte) (crypto.PrivateKey, error) {
	var (
		sawKeyBlock bool
		rest        = key
	)

	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining

		if !isPrivateKeyBlock(block.Type) {
			continue
		}
		sawKeyBlock = true

		parsed, err := parsePrivateKeyBlock(block)
		if err == nil {
			return parsed, nil
		}
	}

	if sawKeyBlock {
		return nil, errors.New("failed to parse private key: unsupported or corrupted private key PEM block")
	}

	return nil, errors.New("no private key PEM block found")
}

func isPrivateKeyBlock(blockType string) bool {
	switch blockType {
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
		return true
	default:
		return strings.HasSuffix(blockType, " PRIVATE KEY")
	}
}

func parsePrivateKeyBlock(block *pem.Block) (crypto.PrivateKey, error) {
	switch block.Type {
	case "RSA PRIVATE KEY":
		if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return key, nil
		}
	case "EC PRIVATE KEY":
		if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return key, nil
		}
	}

	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		switch key := key.(type) {
		case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey:
			return key, nil
		default:
			return nil, fmt.Errorf("unsupported private key type in PKCS#8 wrapping: %T", key)
		}
	}

	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}

	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}

	return nil, errors.New("failed to parse private key")
}

// ParsePEMBundle 从 PEM 数据中解析所有证书块，忽略其他类型的块。
func ParsePEMBundle(bundle []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	rest := bundle

	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining

		if block.Type != "CERTIFICATE" {
			continue
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certificates = append(certificates, cert)
	}

	if len(certificates) == 0 {
		return nil, errors.New("no certificates were found while parsing the bundle")
	}

	return certificates, nil
}

// CSROptions 控制证书签名请求的内容。
type CSROptions struct {
	Domain         string
	SAN            []string
	MustStaple     bool
	EmailAddresses []string
}

// CreateCSR 生成 DER 编码的证书签名请求。
//
// Domain 写入 CommonName；SAN 中可解析为 IP 的值写入 IP SAN，其余写入
// DNS SAN；MustStaple 通过 TLS Feature 扩展声明 OCSP Must-Staple。
func CreateCSR(privateKey crypto.PrivateKey, opts CSROptions) ([]byte, error) {
	var (
		dnsNames    []string
		ipAddresses []net.IP
	)

	for _, altName := range opts.SAN {
		if ip := net.ParseIP(altName); ip != nil {
			ipAddresses = append(ipAddresses, ip)
		} else {
			dnsNames = append(dnsNames, altName)
		}
	}

	template := x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: opts.Domain},
		DNSNames:       dnsNames,
		EmailAddresses: opts.EmailAddresses,
		IPAddresses:    ipAddresses,
	}

	if opts.MustStaple {
		template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
			Id:    tlsFeatureExtensionOID,
			Value: ocspMustStapleFeature,
		})
	}

	return x509.CreateCertificateRequest(rand.Reader, &template, privateKey)
}
