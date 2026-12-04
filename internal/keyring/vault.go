package keyring

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"lactssl/internal/db"
	"lactssl/internal/util"
)

var (
	// ErrLocked 表示密钥环尚未解锁，无法进行 v2 加解密。
	ErrLocked = errors.New("数据库加密尚未解锁")
	// ErrNotInitialized 表示尚未执行 Bootstrap。
	ErrNotInitialized = errors.New("数据库加密尚未初始化")
	// ErrInvalidPassphrase 表示口令无法解开 DEK。
	ErrInvalidPassphrase = errors.New("数据库加密口令不正确")
	// ErrInvalidRecoveryKey 表示恢复密钥格式错误或无法解开 DEK。
	ErrInvalidRecoveryKey = errors.New("恢复密钥无效")
	// ErrAlreadyInitialized 表示已经存在活动密钥。
	ErrAlreadyInitialized = errors.New("数据库加密已初始化")
)

// Vault 持有解锁后的 DEK，并负责 v2 数据加解密与密钥元数据管理。
// 进程内只保存 DEK；口令与恢复密钥不会写入配置或数据库。
type Vault struct {
	mu       sync.RWMutex
	store    *MetadataStore
	legacy   *util.Cipher
	meta     *KeyMetadata
	dek      []byte
	unlocked bool
	now      func() time.Time
}

// New 创建 Vault 并加载当前活动密钥元数据，但不会自动解锁。
func New(conn *db.Handle, legacy *util.Cipher) (*Vault, error) {
	if conn == nil {
		return nil, errors.New("数据库连接不能为空")
	}
	store := NewMetadataStore(conn)
	meta, err := store.Active(context.Background())
	if err != nil {
		return nil, fmt.Errorf("读取数据库加密元数据失败: %w", err)
	}
	return &Vault{store: store, legacy: legacy, meta: meta, now: time.Now}, nil
}

// Initialized 返回是否已经存在活动密钥。
func (v *Vault) Initialized() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.meta != nil
}

// Unlocked 返回 DEK 是否已加载。
func (v *Vault) Unlocked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.unlocked && len(v.dek) == DEKSize
}

// CanMigrate 返回是否已初始化 v2 且当前已解锁，供 API 判断能否触发
// v1/明文到 v2 的数据迁移。
func (v *Vault) CanMigrate() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.meta != nil && v.unlocked && len(v.dek) == DEKSize
}

// KeyID 返回活动密钥 ID；未初始化时返回空字符串。
func (v *Vault) KeyID() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.meta == nil {
		return ""
	}
	return v.meta.ID
}

// Metadata 返回活动密钥元数据的副本。
func (v *Vault) Metadata() *KeyMetadata {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return cloneMetadata(v.meta)
}

// Bootstrap 首次初始化密钥环，返回仅展示一次的恢复密钥。
func (v *Vault) Bootstrap(ctx context.Context, passphrase string) (string, error) {
	if passphrase == "" {
		return "", ErrInvalidPassphrase
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	existing, err := v.store.Active(ctx)
	if err != nil {
		return "", err
	}
	if existing != nil {
		return "", ErrAlreadyInitialized
	}

	keyID, err := newKeyID()
	if err != nil {
		return "", err
	}
	dek, err := randomBytes(DEKSize)
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			zeroBytes(dek)
		}
	}()

	passSalt, err := newSalt()
	if err != nil {
		return "", err
	}
	passParams := passphraseParams(passSalt)
	passKEK, err := DeriveKEK(passParams, passphrase)
	if err != nil {
		return "", err
	}
	passWrap, err := WrapDEK(dek, passKEK, keyID, "passphrase")
	zeroBytes(passKEK)
	if err != nil {
		return "", err
	}
	passWrap.KDF = passParams

	recoverySalt, err := newSalt()
	if err != nil {
		return "", err
	}
	recoveryParamsValue := recoveryParams(recoverySalt)
	recoveryKey, err := NewRecoveryKey()
	if err != nil {
		return "", err
	}
	recoveryKEK, err := DeriveRecoveryKEK(recoveryParamsValue, recoveryKey)
	if err != nil {
		return "", err
	}
	recoveryWrap, err := WrapDEK(dek, recoveryKEK, keyID, "recovery")
	zeroBytes(recoveryKEK)
	if err != nil {
		return "", err
	}
	recoveryWrap.KDF = recoveryParamsValue

	meta := &KeyMetadata{
		ID:             keyID,
		Version:        1,
		Status:         "active",
		Algorithm:      "aes-256-gcm",
		CheckValue:     CheckValue(dek),
		PassphraseWrap: passWrap,
		RecoveryWrap:   recoveryWrap,
		CreatedAt:      v.nowUTC(),
	}
	if err := v.store.Put(ctx, meta); err != nil {
		return "", err
	}
	ok = true
	v.meta = meta
	v.setDEKLocked(dek)
	return recoveryKey, nil
}

// Unlock 使用口令解锁密钥环。
func (v *Vault) Unlock(ctx context.Context, passphrase string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	meta := v.meta
	if meta == nil {
		return ErrNotInitialized
	}
	dek, err := unwrapPassphrase(meta, passphrase)
	if err != nil {
		return ErrInvalidPassphrase
	}
	// 解锁后重新读取元数据，确保包装参数是数据库中的最新版本。
	if latest, err := v.store.Get(ctx, meta.ID); err == nil && latest != nil {
		v.meta = latest
	}
	v.setDEKLocked(dek)
	return nil
}

// UnlockWithRecovery 使用恢复密钥解锁。newPassphrase 非空时同时重置口令路径。
func (v *Vault) UnlockWithRecovery(ctx context.Context, recoveryKey, newPassphrase string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	meta := v.meta
	if meta == nil {
		return ErrNotInitialized
	}
	dek, err := unwrapRecovery(meta, recoveryKey)
	if err != nil {
		return ErrInvalidRecoveryKey
	}
	if newPassphrase != "" {
		if err := v.rewrapPassphraseLocked(ctx, meta, dek, newPassphrase); err != nil {
			zeroBytes(dek)
			return err
		}
	}
	v.setDEKLocked(dek)
	return nil
}

// ChangePassphrase 校验旧口令后，使用新盐重新包装同一 DEK。
func (v *Vault) ChangePassphrase(ctx context.Context, oldPass, newPass string) error {
	if newPass == "" {
		return errors.New("新口令不能为空")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	meta := v.meta
	if meta == nil {
		return ErrNotInitialized
	}
	dek, err := unwrapPassphrase(meta, oldPass)
	if err != nil {
		return ErrInvalidPassphrase
	}
	if err := v.rewrapPassphraseLocked(ctx, meta, dek, newPass); err != nil {
		zeroBytes(dek)
		return err
	}
	v.setDEKLocked(dek)
	return nil
}

// Recover 使用恢复密钥重置口令并生成新的恢复密钥，供 /crypto/recover 使用。
// 两个包装路径都指向同一个 DEK；成功后 Vault 保持解锁并返回仅展示一次的新恢复密钥。
func (v *Vault) Recover(ctx context.Context, recoveryKey, newPassphrase string) (string, error) {
	if newPassphrase == "" {
		return "", errors.New("新口令不能为空")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	meta := v.meta
	if meta == nil {
		return "", ErrNotInitialized
	}
	dek, err := unwrapRecovery(meta, recoveryKey)
	if err != nil {
		return "", ErrInvalidRecoveryKey
	}
	ok := false
	defer func() {
		if !ok {
			zeroBytes(dek)
		}
	}()

	passSalt, err := newSalt()
	if err != nil {
		return "", err
	}
	passParams := passphraseParams(passSalt)
	passKEK, err := DeriveKEK(passParams, newPassphrase)
	if err != nil {
		return "", err
	}
	passWrap, err := WrapDEK(dek, passKEK, meta.ID, "passphrase")
	zeroBytes(passKEK)
	if err != nil {
		return "", err
	}
	passWrap.KDF = passParams

	recoverySalt, err := newSalt()
	if err != nil {
		return "", err
	}
	recoveryParamsValue := recoveryParams(recoverySalt)
	newRecoveryKey, err := NewRecoveryKey()
	if err != nil {
		return "", err
	}
	recoveryKEK, err := DeriveRecoveryKEK(recoveryParamsValue, newRecoveryKey)
	if err != nil {
		return "", err
	}
	recoveryWrap, err := WrapDEK(dek, recoveryKEK, meta.ID, "recovery")
	zeroBytes(recoveryKEK)
	if err != nil {
		return "", err
	}
	recoveryWrap.KDF = recoveryParamsValue

	if err := v.store.UpdateWraps(ctx, meta.ID, passWrap, recoveryWrap); err != nil {
		return "", err
	}
	meta.PassphraseWrap = passWrap
	meta.RecoveryWrap = recoveryWrap
	ok = true
	v.setDEKLocked(dek)
	return newRecoveryKey, nil
}

// Lock 清除内存中的 DEK。
func (v *Vault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	zeroBytes(v.dek)
	v.dek = nil
	v.unlocked = false
}

// Encrypt 加密数据。写入格式取决于初始化状态：
//   - 已存在活动密钥且已解锁：写入 enc:v2；
//   - 已存在活动密钥但未解锁：返回 ErrLocked；
//   - 尚未初始化且提供旧版 Cipher：回退写入 enc:v1，保证管理员设置
//     加密口令前系统仍可正常使用，之后可再迁移为 v2；
//   - 尚未初始化且没有旧版 Cipher：返回 ErrNotInitialized。
func (v *Vault) Encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.meta != nil {
		if !v.unlocked || len(v.dek) != DEKSize {
			return "", ErrLocked
		}
		keyID := v.meta.ID
		aead, err := newDataAEAD(v.dek)
		if err != nil {
			return "", err
		}
		nonce := make([]byte, nonceSize)
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return "", err
		}
		sealed := aead.Seal(nil, nonce, []byte(plain), dataAAD(keyID))
		return EncodeV2(keyID, nonce, sealed), nil
	}
	if v.legacy != nil {
		return v.legacy.Encrypt(plain)
	}
	return "", ErrNotInitialized
}

// Decrypt 解密数据；v1 使用旧版 Cipher，无前缀按明文返回。
// v1 不要求 Vault 解锁，便于已初始化 v2 的安装仍能读取旧数据完成迁移；
// 是否允许在锁定状态访问敏感接口由 API 层控制。
// 未知 enc: 前缀一律失败，避免把无法识别的密文当作明文使用。
func (v *Vault) Decrypt(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if strings.HasPrefix(value, util.PrefixV2) {
		return v.decryptV2(value)
	}
	if strings.HasPrefix(value, util.PrefixV1) {
		if v.legacy == nil {
			return "", errors.New("旧版密文需要 security.salt 才能解密")
		}
		return v.legacy.Decrypt(value)
	}
	if strings.HasPrefix(value, "enc:") {
		return "", fmt.Errorf("未知的密文前缀: %q", safePrefix(value))
	}
	return value, nil
}

func (v *Vault) decryptV2(value string) (string, error) {
	keyID, nonce, ciphertext, err := DecodeV2(value)
	if err != nil {
		return "", err
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.unlocked || len(v.dek) != DEKSize || v.meta == nil {
		return "", ErrLocked
	}
	if keyID != v.meta.ID {
		return "", fmt.Errorf("密文使用的密钥 %s 不是当前活动密钥", keyID)
	}
	aead, err := newDataAEAD(v.dek)
	if err != nil {
		return "", err
	}
	plain, err := aead.Open(nil, nonce, ciphertext, dataAAD(keyID))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// rewrapPassphraseLocked 用新盐与新口令包装 DEK，并持久化。调用方必须持有写锁。
func (v *Vault) rewrapPassphraseLocked(ctx context.Context, meta *KeyMetadata, dek []byte, passphrase string) error {
	salt, err := newSalt()
	if err != nil {
		return err
	}
	params := passphraseParams(salt)
	kek, err := DeriveKEK(params, passphrase)
	if err != nil {
		return err
	}
	wrap, err := WrapDEK(dek, kek, meta.ID, "passphrase")
	zeroBytes(kek)
	if err != nil {
		return err
	}
	wrap.KDF = params
	if err := v.store.UpdateWraps(ctx, meta.ID, wrap, meta.RecoveryWrap); err != nil {
		return err
	}
	meta.PassphraseWrap = wrap
	return nil
}

// setDEKLocked 替换内存中的 DEK。调用方必须持有写锁。
func (v *Vault) setDEKLocked(dek []byte) {
	zeroBytes(v.dek)
	v.dek = dek
	v.unlocked = true
}

func (v *Vault) nowUTC() time.Time {
	if v.now == nil {
		return time.Now().UTC()
	}
	return v.now().UTC()
}

func unwrapPassphrase(meta *KeyMetadata, passphrase string) ([]byte, error) {
	kek, err := DeriveKEK(meta.PassphraseWrap.KDF, passphrase)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(kek)
	dek, err := UnwrapDEK(meta.PassphraseWrap, kek, meta.ID, "passphrase")
	if err != nil {
		return nil, err
	}
	if !checkValueEqual(meta.CheckValue, dek) {
		zeroBytes(dek)
		return nil, ErrInvalidPassphrase
	}
	return dek, nil
}

func unwrapRecovery(meta *KeyMetadata, recoveryKey string) ([]byte, error) {
	kek, err := DeriveRecoveryKEK(meta.RecoveryWrap.KDF, recoveryKey)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(kek)
	dek, err := UnwrapDEK(meta.RecoveryWrap, kek, meta.ID, "recovery")
	if err != nil {
		return nil, err
	}
	if !checkValueEqual(meta.CheckValue, dek) {
		zeroBytes(dek)
		return nil, ErrInvalidRecoveryKey
	}
	return dek, nil
}

func checkValueEqual(expected string, dek []byte) bool {
	return subtle.ConstantTimeCompare([]byte(expected), []byte(CheckValue(dek))) == 1
}

func newDataAEAD(dek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func cloneMetadata(meta *KeyMetadata) *KeyMetadata {
	if meta == nil {
		return nil
	}
	out := *meta
	if meta.RotatedAt != nil {
		value := *meta.RotatedAt
		out.RotatedAt = &value
	}
	if meta.RetiredAt != nil {
		value := *meta.RetiredAt
		out.RetiredAt = &value
	}
	return &out
}

func zeroBytes(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
}

func safePrefix(value string) string {
	parts := strings.SplitN(value, ":", 3)
	if len(parts) >= 2 {
		return parts[0] + ":" + parts[1] + ":"
	}
	return "enc:"
}
