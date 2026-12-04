// Package keyring 实现数据库敏感字段的 v2 加密方案。
//
// 设计要点：
//   - 随机 32 字节 DEK 直接加密数据；
//   - DEK 使用由独立口令经 Argon2id 派生的 KEK 包装；
//   - 同一 DEK 也使用恢复密钥经 HKDF-SHA256 派生的第二个 KEK 包装；
//   - 数据库只保存 KDF 参数、盐和包装后的 DEK，不保存口令或恢复密钥。
package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"

	"lactssl/internal/util"
)

const (
	// DEKSize 是数据加密密钥长度（AES-256）。
	DEKSize = 32
	// RecoveryKeySize 是恢复密钥的随机字节数。
	RecoveryKeySize = 32

	// DefaultArgonTime 是 Argon2id 默认迭代次数。
	DefaultArgonTime uint32 = 3
	// DefaultArgonMemory 是 Argon2id 默认内存开销（KiB）。
	DefaultArgonMemory uint32 = 64 * 1024
	// DefaultArgonParallelism 是 Argon2id 默认并行度。
	DefaultArgonParallelism uint8 = 2
	// DefaultKeyLen 是派生 KEK 的默认长度。
	DefaultKeyLen uint32 = 32

	// RecoveryKeyPrefix 是恢复密钥的人类可读前缀。
	RecoveryKeyPrefix = "LACTSSL-Lite-RK1-"

	// 包装 AAD 前缀。AAD 绑定用途与密钥 ID，防止包装密文被跨用途重放。
	wrapAADPrefix = "LACTSSL-Lite-DB-V2"
	// recoveryHKDFInfo 是恢复密钥派生 KEK 的 HKDF info。
	recoveryHKDFInfo = "lactssl/recovery-wrap-v1"
	// dekCheckLabel 是 DEK 校验值的 HMAC 标签。
	dekCheckLabel = "lactssl-dek-check-v2"

	// nonceSize 是 AES-GCM 的随机 nonce 长度。
	nonceSize = 12
	// recoveryChecksumSize 是恢复密钥校验和长度。
	recoveryChecksumSize = 2
	// saltSize 是 KDF 随机盐长度。
	saltSize = 16
)

// Argon2id 默认参数。测试可以在包内临时降低开销。
var (
	argonTimeCost    = DefaultArgonTime
	argonMemoryCost  = DefaultArgonMemory
	argonParallelism = DefaultArgonParallelism
)

// KDFParams 描述包装 DEK 所使用的密钥派生参数。
// 口令包装使用 argon2id；恢复密钥包装使用 hkdf-sha256（盐仍写入 Salt）。
type KDFParams struct {
	Name        string `json:"name"` // "argon2id" 或 "hkdf-sha256"
	Salt        string `json:"salt"` // base64
	Time        uint32 `json:"time"`
	Memory      uint32 `json:"memory"` // KiB
	Parallelism uint8  `json:"parallelism"`
	KeyLen      uint32 `json:"key_len"`
}

// WrappedDEK 是使用某个 KEK 包装后的 DEK。
type WrappedDEK struct {
	KDF        KDFParams `json:"kdf"`
	Nonce      string    `json:"nonce"`
	Ciphertext string    `json:"ciphertext"`
}

// KeyMetadata 是 crypto_keys 表中的一条密钥记录。
type KeyMetadata struct {
	ID             string     `json:"id"`
	Version        int        `json:"version"`
	Status         string     `json:"status"`    // active/retired
	Algorithm      string     `json:"algorithm"` // aes-256-gcm
	CheckValue     string     `json:"check_value"`
	PassphraseWrap WrappedDEK `json:"passphrase_wrap"`
	RecoveryWrap   WrappedDEK `json:"recovery_wrap"`
	CreatedAt      time.Time  `json:"created_at"`
	RotatedAt      *time.Time `json:"rotated_at,omitempty"`
	RetiredAt      *time.Time `json:"retired_at,omitempty"`
}

// crockford 是 Crockford Base32：去掉 I/L/O/U，适合人工抄写。
var crockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// NewRecoveryKey 生成一个带校验和的恢复密钥。
func NewRecoveryKey() (string, error) {
	payload := make([]byte, RecoveryKeySize)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		return "", err
	}
	return encodeRecoveryKey(payload), nil
}

// encodeRecoveryKey 把 32 字节恢复密钥编码为 LACTSSL-Lite-RK1-XXXXX-... 形式。
func encodeRecoveryKey(payload []byte) string {
	checksum := recoveryChecksum(payload)
	raw := make([]byte, 0, len(payload)+len(checksum))
	raw = append(raw, payload...)
	raw = append(raw, checksum...)
	body := crockford.EncodeToString(raw)
	groups := make([]string, 0, (len(body)+4)/5)
	for len(body) > 5 {
		groups = append(groups, body[:5])
		body = body[5:]
	}
	if body != "" {
		groups = append(groups, body)
	}
	return RecoveryKeyPrefix + strings.Join(groups, "-")
}

func recoveryChecksum(payload []byte) []byte {
	sum := sha256.Sum256(payload)
	return sum[:recoveryChecksumSize]
}

// NormalizeRecoveryKey 接受大小写、空格、连字符等变体，返回标准分组形式。
func NormalizeRecoveryKey(value string) (string, error) {
	payload, err := ParseRecoveryKey(value)
	if err != nil {
		return "", err
	}
	return encodeRecoveryKey(payload), nil
}

// ParseRecoveryKey 解析并校验恢复密钥，返回 32 字节随机载荷。
func ParseRecoveryKey(value string) ([]byte, error) {
	compact := compactRecoveryKey(value)
	// 前缀要使用与 compact 相同的规则归一化，否则大小写/连字符会导致永远无法匹配。
	prefix := compactRecoveryKey(RecoveryKeyPrefix)
	if !strings.HasPrefix(compact, prefix) {
		return nil, errors.New("恢复密钥前缀无效")
	}
	body := compact[len(prefix):]
	body = strings.Map(func(r rune) rune {
		switch r {
		case 'I', 'L':
			return '1'
		case 'O':
			return '0'
		default:
			return r
		}
	}, body)
	if body == "" {
		return nil, errors.New("恢复密钥内容为空")
	}
	raw, err := crockford.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("恢复密钥编码无效: %w", err)
	}
	if len(raw) != RecoveryKeySize+recoveryChecksumSize {
		return nil, errors.New("恢复密钥长度不正确")
	}
	// 拒绝非标准编码（例如尾部填充位被篡改），保证格式唯一。
	if crockford.EncodeToString(raw) != body {
		return nil, errors.New("恢复密钥编码不规范")
	}
	payload := raw[:RecoveryKeySize]
	checksum := raw[RecoveryKeySize:]
	if subtle.ConstantTimeCompare(checksum, recoveryChecksum(payload)) != 1 {
		return nil, errors.New("恢复密钥校验和不匹配")
	}
	return payload, nil
}

// compactRecoveryKey 去掉所有非字母数字字符并转大写。
func compactRecoveryKey(value string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(value)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// DeriveKEK 用 Argon2id 从口令派生 KEK。
func DeriveKEK(params KDFParams, secret string) ([]byte, error) {
	if secret == "" {
		return nil, errors.New("加密口令不能为空")
	}
	if params.Name != "" && !strings.EqualFold(params.Name, "argon2id") {
		return nil, fmt.Errorf("不支持的 KDF: %s", params.Name)
	}
	salt, err := base64.StdEncoding.DecodeString(params.Salt)
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return nil, errors.New("KDF 盐无效")
	}
	timeCost := params.Time
	if timeCost == 0 {
		timeCost = argonTimeCost
	}
	memory := params.Memory
	if memory == 0 {
		memory = argonMemoryCost
	}
	parallelism := params.Parallelism
	if parallelism == 0 {
		parallelism = argonParallelism
	}
	keyLen := params.KeyLen
	if keyLen == 0 {
		keyLen = DefaultKeyLen
	}
	// 参数来自数据库/备份，限制上限，避免被篡改的元数据在解锁时
	// 触发超大内存分配或长时间 CPU 消耗。
	if timeCost > 10 || memory < 8*1024 || memory > 256*1024 || parallelism > 16 || keyLen != DefaultKeyLen {
		return nil, errors.New("KDF 参数超出安全范围")
	}
	return argon2.IDKey([]byte(secret), salt, timeCost, memory, parallelism, keyLen), nil
}

// DeriveRecoveryKEK 用 HKDF-SHA256 从高熵恢复密钥派生 KEK。
// 恢复密钥本身是 256 位随机值，无需 Argon2id 的抗暴力成本。
func DeriveRecoveryKEK(params KDFParams, recoveryKey string) ([]byte, error) {
	if params.Name != "" && !strings.EqualFold(params.Name, "hkdf-sha256") {
		return nil, fmt.Errorf("不支持的 KDF: %s", params.Name)
	}
	salt, err := base64.StdEncoding.DecodeString(params.Salt)
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return nil, errors.New("恢复密钥 KDF 盐无效")
	}
	material, err := ParseRecoveryKey(recoveryKey)
	if err != nil {
		return nil, err
	}
	keyLen := int(params.KeyLen)
	if keyLen <= 0 {
		keyLen = int(DefaultKeyLen)
	}
	if keyLen != int(DefaultKeyLen) {
		return nil, errors.New("恢复密钥 KDF 长度无效")
	}
	kek := make([]byte, keyLen)
	reader := hkdf.New(sha256.New, material, salt, []byte(recoveryHKDFInfo))
	if _, err := io.ReadFull(reader, kek); err != nil {
		return nil, err
	}
	return kek, nil
}

// WrapDEK 使用 KEK 包装 DEK。AAD 绑定密钥 ID 与用途，防止跨记录重放。
func WrapDEK(dek, kek []byte, keyID, purpose string) (WrappedDEK, error) {
	if len(dek) != DEKSize {
		return WrappedDEK{}, errors.New("DEK 长度不正确")
	}
	if len(kek) != 32 {
		return WrappedDEK{}, errors.New("KEK 长度不正确")
	}
	if !validKeyID(keyID) {
		return WrappedDEK{}, errors.New("密钥 ID 无效")
	}
	if purpose == "" {
		return WrappedDEK{}, errors.New("包装用途不能为空")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return WrappedDEK{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return WrappedDEK{}, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return WrappedDEK{}, err
	}
	sealed := aead.Seal(nil, nonce, dek, wrapAAD(keyID, purpose))
	return WrappedDEK{
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

// UnwrapDEK 使用 KEK 解开包装后的 DEK。
func UnwrapDEK(w WrappedDEK, kek []byte, keyID, purpose string) ([]byte, error) {
	if len(kek) != 32 {
		return nil, errors.New("KEK 长度不正确")
	}
	if !validKeyID(keyID) {
		return nil, errors.New("密钥 ID 无效")
	}
	if purpose == "" {
		return nil, errors.New("包装用途不能为空")
	}
	nonce, err := base64.StdEncoding.DecodeString(w.Nonce)
	if err != nil {
		return nil, errors.New("包装 nonce 无效")
	}
	sealed, err := base64.StdEncoding.DecodeString(w.Ciphertext)
	if err != nil {
		return nil, errors.New("包装密文无效")
	}
	if len(nonce) != nonceSize {
		return nil, errors.New("包装 nonce 长度不正确")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	dek, err := aead.Open(nil, nonce, sealed, wrapAAD(keyID, purpose))
	if err != nil {
		return nil, err
	}
	if len(dek) != DEKSize {
		return nil, errors.New("DEK 长度不正确")
	}
	return dek, nil
}

// CheckValue 返回 DEK 的校验值，用于解锁时确认包装确实解出了正确的密钥。
func CheckValue(dek []byte) string {
	mac := hmac.New(sha256.New, dek)
	_, _ = mac.Write([]byte(dekCheckLabel))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// EncodeV2 生成 enc:v2:<keyID>:<base64(nonce||ciphertext||tag)>。
func EncodeV2(keyID string, nonce, ciphertext []byte) string {
	raw := make([]byte, 0, len(nonce)+len(ciphertext))
	raw = append(raw, nonce...)
	raw = append(raw, ciphertext...)
	return util.PrefixV2 + keyID + ":" + base64.StdEncoding.EncodeToString(raw)
}

// DecodeV2 解析 v2 密文，返回密钥 ID、nonce 与密文（含 GCM tag）。
func DecodeV2(value string) (keyID string, nonce, ciphertext []byte, err error) {
	if !strings.HasPrefix(value, util.PrefixV2) {
		return "", nil, nil, errors.New("不是 v2 密文")
	}
	rest := strings.TrimPrefix(value, util.PrefixV2)
	index := strings.IndexByte(rest, ':')
	if index <= 0 {
		return "", nil, nil, errors.New("v2 密文格式无效")
	}
	keyID = rest[:index]
	if !validKeyID(keyID) {
		return "", nil, nil, errors.New("v2 密钥 ID 无效")
	}
	raw, err := base64.StdEncoding.DecodeString(rest[index+1:])
	if err != nil {
		return "", nil, nil, errors.New("v2 密文编码无效")
	}
	if len(raw) < nonceSize {
		return "", nil, nil, errors.New("v2 密文长度不正确")
	}
	return keyID, raw[:nonceSize], raw[nonceSize:], nil
}

func wrapAAD(keyID, purpose string) []byte {
	return []byte(wrapAADPrefix + "|" + purpose + "|" + keyID)
}

func dataAAD(keyID string) []byte {
	return []byte(wrapAADPrefix + "|data|" + keyID)
}

func validKeyID(keyID string) bool {
	if keyID == "" || len(keyID) > 128 {
		return false
	}
	return !strings.ContainsAny(keyID, ":|")
}

// newKeyID 生成随机密钥标识。
func newKeyID() (string, error) {
	buf := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return "k" + hex.EncodeToString(buf), nil
}

func newSalt() ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	return salt, nil
}

func randomBytes(size int) ([]byte, error) {
	buf := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// passphraseParams 构造口令包装的 Argon2id 参数。
func passphraseParams(salt []byte) KDFParams {
	return KDFParams{
		Name:        "argon2id",
		Salt:        base64.StdEncoding.EncodeToString(salt),
		Time:        argonTimeCost,
		Memory:      argonMemoryCost,
		Parallelism: argonParallelism,
		KeyLen:      DefaultKeyLen,
	}
}

// recoveryParams 构造恢复密钥包装的 HKDF 参数。
func recoveryParams(salt []byte) KDFParams {
	return KDFParams{
		Name:   "hkdf-sha256",
		Salt:   base64.StdEncoding.EncodeToString(salt),
		KeyLen: DefaultKeyLen,
	}
}
