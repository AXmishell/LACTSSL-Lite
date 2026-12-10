// Package util 提供加密、域名处理等通用工具。
package util

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// PrefixV1 是旧版密文前缀；v1（security.salt）兼容已移除，仅用于识别旧数据。
	PrefixV1 = "enc:v1:"
	// PrefixV2 是密钥环（keyring）加密的密文前缀，格式为
	// enc:v2:<keyID>:<base64(nonce||ciphertext||tag)>。
	PrefixV2 = "enc:v2:"
)

// Codec 是数据库敏感字段的加解密接口。*Cipher 仍用于面板 TLS 等独立密钥场景，
// keyring.Vault 提供 v2 字段加密；v1 字段兼容已移除。
type Codec interface {
	Encrypt(string) (string, error)
	Decrypt(string) (string, error)
}

// Cipher 使用 AES-GCM 加密数据库中的敏感配置。
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher 从任意长度的密钥派生 AES-256 密钥。
func NewCipher(secret []byte) (*Cipher, error) {
	sum := sha256.Sum256(secret)
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// Encrypt 加密明文并返回带前缀的字符串。
func (c *Cipher) Encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	out := c.aead.Seal(nonce, nonce, []byte(plain), nil)
	return PrefixV1 + base64.StdEncoding.EncodeToString(out), nil
}

// Decrypt 解密字符串；无前缀时按明文返回，便于兼容旧数据。
// v2 密文必须交给 keyring.Vault 解密；未知 enc: 前缀一律失败，避免把
// 无法识别的密文当作明文返回。
func (c *Cipher) Decrypt(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if strings.HasPrefix(value, PrefixV2) {
		return "", errors.New("enc:v2 密文需要密钥环（Vault）解密")
	}
	if strings.HasPrefix(value, PrefixV1) {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, PrefixV1))
		if err != nil {
			return "", err
		}
		ns := c.aead.NonceSize()
		if len(raw) < ns {
			return "", errors.New("密文长度不正确")
		}
		plain, err := c.aead.Open(nil, raw[:ns], raw[ns:], nil)
		if err != nil {
			return "", err
		}
		return string(plain), nil
	}
	if strings.HasPrefix(value, "enc:") {
		return "", fmt.Errorf("未知的密文前缀: %q", cipherPrefix(value))
	}
	return value, nil
}

// cipherPrefix 提取 enc: 前缀的前两段，仅用于错误提示，不暴露密文正文。
func cipherPrefix(value string) string {
	parts := strings.SplitN(value, ":", 3)
	if len(parts) >= 2 {
		return parts[0] + ":" + parts[1] + ":"
	}
	return "enc:"
}

// RandomHex 生成指定字节数的随机十六进制串。
func RandomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// VerificationToken 生成 ACME 验证用的 token 与对应 TXT 记录名。
func VerificationToken() (string, string, error) {
	value, err := RandomHex(24)
	if err != nil {
		return "", "", err
	}
	return value, "lactssl-verify-" + value, nil
}

// IsEncrypted 判断字符串是否为本包支持的密文（v1 或 v2）。
func IsEncrypted(value string) bool {
	return strings.HasPrefix(value, PrefixV1) || strings.HasPrefix(value, PrefixV2)
}

// IsV2 判断字符串是否为 v2 密文。
func IsV2(value string) bool {
	return strings.HasPrefix(value, PrefixV2)
}

// HashToken 对重置令牌等短期凭证做不可逆摘要。
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// FileSHA256 计算文件的 SHA-256 摘要。
func FileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// SplitList 按逗号、分号、空白或换行拆分多值配置，并丢弃空项。
func SplitList(value string) []string {
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// TruncateRunes 按 rune 截断字符串，避免切坏多字节字符。
func TruncateRunes(value string, limit int) string {
	if limit <= 0 || len(value) <= limit {
		return value
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

// NormalizeDomains 清洗域名列表，去重并去除协议、路径和空白。
func NormalizeDomains(input []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, item := range input {
		for _, part := range strings.FieldsFunc(item, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' || r == ';'
		}) {
			d := strings.ToLower(strings.TrimSpace(part))
			d = strings.TrimPrefix(d, "https://")
			d = strings.TrimPrefix(d, "http://")
			if idx := strings.IndexAny(d, "/:"); idx >= 0 {
				d = d[:idx]
			}
			d = strings.TrimSuffix(d, ".")
			if d == "" {
				continue
			}
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	return out
}

// ValidDomain 做基础域名格式校验，支持通配符。
func ValidDomain(domain string) bool {
	d := strings.TrimPrefix(domain, "*.")
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	if strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return false
	}
	for _, part := range strings.Split(d, ".") {
		if part == "" || len(part) > 63 {
			return false
		}
		if strings.HasPrefix(part, "-") || strings.HasSuffix(part, "-") {
			return false
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// ValidDNSName 校验 DNS 名称，允许私有 PKI 中常见的单标签域名与通配符域名。
// 公共 ACME CA 仍应使用 ValidDomain，要求至少包含一个点。
func ValidDNSName(value string) bool {
	if value == "" || len(value) > 253 {
		return false
	}
	name := strings.TrimPrefix(value, "*.")
	if name == "" {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if part == "" || len(part) > 63 || strings.HasPrefix(part, "-") || strings.HasSuffix(part, "-") {
			return false
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// MaskSecret 用于日志或提示信息中隐藏敏感值。
func MaskSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "****"
	}
	return s[:2] + "****" + s[len(s)-2:]
}

// JoinURL 拼接基础地址与路径，避免出现双斜杠。
func JoinURL(base, path string) string {
	base = strings.TrimRight(base, "/")
	if path == "" {
		return base
	}
	return base + "/" + strings.TrimLeft(path, "/")
}

// FormatDuration 返回中文可读时长。
func FormatDuration(d interface{ Hours() float64 }) string {
	h := d.Hours()
	if h < 1 {
		return fmt.Sprintf("%.0f 分钟", h*60)
	}
	if h < 24 {
		return fmt.Sprintf("%.1f 小时", h)
	}
	return fmt.Sprintf("%.1f 天", h/24)
}
