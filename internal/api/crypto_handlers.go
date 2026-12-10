package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/keyring"
	"lactssl/internal/ratelimit"
)

// minPassphraseLength 是数据库加密口令的最小字符数。
// 口令与账户密码独立，不会写入 config.yaml。
const minPassphraseLength = 8

// validPassphrase 按字符数校验加密口令长度。
func validPassphrase(passphrase string) bool {
	return utf8.RuneCountInString(passphrase) >= minPassphraseLength
}

// databaseLocked 判断 v2 加密是否“已初始化但当前进程未解锁”。
// Keys 为 nil 表示旧版兼容模式（测试/嵌入式），永远不会处于锁定状态。
func (s *Server) databaseLocked() bool {
	return s.Keys != nil && s.Keys.Initialized() && !s.Keys.Unlocked()
}

// lockedStateAllowedRoutes 是数据库锁定期间仍允许访问的受保护接口。
// 这些接口都要求已登录：解锁/恢复用于登录后完成解锁，Me/Logout 用于
// 前端识别状态并清理会话。
var lockedStateAllowedRoutes = map[string]bool{
	"GET /api/auth/me":         true,
	"POST /api/auth/logout":    true,
	"GET /api/crypto/status":   true,
	"POST /api/crypto/unlock":  true,
	"POST /api/crypto/recover": true,
}

// cryptoStatus 返回密钥环状态。该接口始终公开，供登录页与解锁页判断下一步。
func (s *Server) cryptoStatus(c *gin.Context) {
	// 状态与登录态/解锁态相关，禁止浏览器或中间代理缓存。
	c.Header("Cache-Control", "no-store")
	if s.Keys == nil {
		ok(c, gin.H{
			"initialized":      false,
			"unlocked":         true,
			"locked":           false,
			"recovery_key_set": false,
			"key_id":           "",
		})
		return
	}
	initialized := s.Keys.Initialized()
	// 未初始化时保持旧版兼容语义：数据仍可读写，因此对外报告已解锁。
	unlocked := !initialized || s.Keys.Unlocked()
	meta := s.Keys.Metadata()
	ok(c, gin.H{
		"initialized":      initialized,
		"unlocked":         unlocked,
		"locked":           initialized && !unlocked,
		"recovery_key_set": meta != nil && strings.TrimSpace(meta.RecoveryWrap.Ciphertext) != "",
		"key_id":           s.Keys.KeyID(),
	})
}

// cryptoUnlock 使用独立口令解锁数据库加密。该接口要求先登录：锁定态允许
// 密码/通行密钥登录，未登录请求不能直接尝试加密口令。Argon2id 在 keyring
// 内执行，这里额外按 IP 做严格限流。
func (s *Server) cryptoUnlock(c *gin.Context) {
	if s.Keys == nil || !s.Keys.Initialized() {
		failKey(c, http.StatusBadRequest, "api.error.encryption_not_initialized")
		return
	}
	if getUser(c) == nil {
		failKey(c, http.StatusUnauthorized, "api.error.unauthorized")
		return
	}
	// 已解锁时不再校验口令：否则运行期会长期暴露一个匿名口令验证 oracle。
	if s.Keys.Unlocked() {
		ok(c, gin.H{"unlocked": true, "already": true})
		return
	}
	rateKey := "crypto:unlock:" + s.clientRateKey(c)
	if allowed, wait := s.allow(ratelimit.CryptoUnlock, rateKey); !allowed {
		rateLimited(c, wait)
		return
	}
	var body struct {
		Passphrase string `json:"passphrase"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if strings.TrimSpace(body.Passphrase) == "" {
		failKey(c, http.StatusBadRequest, "api.error.passphrase_required")
		return
	}
	// 进程级失败退避：多 IP 分布式爆破可绕过单 IP 限流，这里累计全局失败并施加
	// 渐进延迟。延迟可被请求取消打断，避免客户端断开后仍占用处理协程。
	if delay := s.unlockGuard.Delay(time.Now()); delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-c.Request.Context().Done():
			timer.Stop()
			return
		}
	}
	// 全局并发上限：Argon2id 每次约占用 64 MiB 内存，必须限制同时执行的解锁请求数，
	// 否则多 IP 并发可耗尽进程内存。达到上限时立即返回 429，不排队等待。
	if !s.unlockSlots.TryAcquire() {
		rateLimited(c, time.Second)
		return
	}
	// defer 必须在 Unlock 之前注册，保证成功、失败及提前返回的所有路径都会释放槽位。
	defer s.unlockSlots.Release()
	if err := s.Keys.Unlock(c.Request.Context(), body.Passphrase); err != nil {
		switch {
		case errors.Is(err, keyring.ErrInvalidPassphrase):
			s.unlockGuard.RecordFailure(time.Now())
			s.Store.AddLogKey("auth", 0, "warning", "log.auth.unlock_failed", map[string]any{"ip": s.clientIP(c)})
			failKey(c, http.StatusBadRequest, "api.error.passphrase_invalid")
		case errors.Is(err, keyring.ErrNotInitialized):
			failKey(c, http.StatusBadRequest, "api.error.encryption_not_initialized")
		default:
			s.logger().Warn("解锁数据库加密失败", "error", err, "request_id", c.GetString(requestIDKey))
			s.Store.AddLogKey("auth", 0, "warning", "log.auth.unlock_failed", map[string]any{"ip": s.clientIP(c)})
			failKey(c, http.StatusInternalServerError, "api.error.operation_failed")
		}
		return
	}
	s.limiter.Reset(rateKey)
	s.unlockGuard.Reset()
	s.Store.AddLogKey("auth", 0, "info", "log.auth.unlock_success", map[string]any{"ip": s.clientIP(c)})
	s.startSecretMigration()
	ok(c, gin.H{"unlocked": true})
}

// cryptoRecover 使用恢复密钥重置口令并返回新的恢复密钥。
// 与解锁一致，该接口要求先登录；旧恢复密钥在成功后立即失效，
// 新密钥只在此响应中出现一次。
func (s *Server) cryptoRecover(c *gin.Context) {
	if s.Keys == nil || !s.Keys.Initialized() {
		failKey(c, http.StatusBadRequest, "api.error.encryption_not_initialized")
		return
	}
	if getUser(c) == nil {
		failKey(c, http.StatusUnauthorized, "api.error.unauthorized")
		return
	}
	rateKey := "crypto:recover:" + s.clientRateKey(c)
	if allowed, wait := s.allow(ratelimit.CryptoRecover, rateKey); !allowed {
		rateLimited(c, wait)
		return
	}
	var body struct {
		RecoveryKey   string `json:"recovery_key"`
		NewPassphrase string `json:"new_passphrase"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if strings.TrimSpace(body.RecoveryKey) == "" {
		failKey(c, http.StatusBadRequest, "api.error.recovery_key_invalid")
		return
	}
	if !validPassphrase(body.NewPassphrase) {
		failKey(c, http.StatusBadRequest, "api.error.passphrase_length")
		return
	}
	newKey, err := s.Keys.Recover(c.Request.Context(), body.RecoveryKey, body.NewPassphrase)
	if err != nil {
		switch {
		case errors.Is(err, keyring.ErrInvalidRecoveryKey):
			s.Store.AddLogKey("auth", 0, "warning", "log.auth.recover_failed", map[string]any{"ip": s.clientIP(c)})
			failKey(c, http.StatusBadRequest, "api.error.recovery_key_invalid")
		case errors.Is(err, keyring.ErrNotInitialized):
			failKey(c, http.StatusBadRequest, "api.error.encryption_not_initialized")
		default:
			s.logger().Warn("使用恢复密钥重置数据库加密失败", "error", err, "request_id", c.GetString(requestIDKey))
			s.Store.AddLogKey("auth", 0, "warning", "log.auth.recover_failed", map[string]any{"ip": s.clientIP(c)})
			failKey(c, http.StatusInternalServerError, "api.error.operation_failed")
		}
		return
	}
	s.limiter.Reset(rateKey)
	s.Store.AddLogKey("auth", 0, "info", "log.auth.recover_success", map[string]any{"ip": s.clientIP(c)})
	s.startSecretMigration()
	ok(c, gin.H{"unlocked": true, "recovery_key": newKey})
}

// cryptoInitialize 在旧版安装升级后首次启用 v2 加密。
// 需要登录会话；成功后立即执行 v1/明文到 v2 的迁移。
func (s *Server) cryptoInitialize(c *gin.Context) {
	if s.Keys == nil {
		failKey(c, http.StatusBadRequest, "api.error.encryption_not_initialized")
		return
	}
	if s.Keys.Initialized() {
		failKey(c, http.StatusBadRequest, "api.error.encryption_already_initialized")
		return
	}
	var body struct {
		Passphrase string `json:"passphrase"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if !validPassphrase(body.Passphrase) {
		failKey(c, http.StatusBadRequest, "api.error.passphrase_length")
		return
	}
	recoveryKey, err := s.Keys.Bootstrap(c.Request.Context(), body.Passphrase)
	if err != nil {
		if errors.Is(err, keyring.ErrAlreadyInitialized) {
			failKey(c, http.StatusBadRequest, "api.error.encryption_already_initialized")
			return
		}
		s.logger().Warn("初始化数据库加密失败", "error", err, "request_id", c.GetString(requestIDKey))
		failKey(c, http.StatusInternalServerError, "api.error.encryption_setup_failed")
		return
	}
	s.startSecretMigration()
	ok(c, gin.H{"recovery_key": recoveryKey})
}

// cryptoChangePassphrase 修改独立的加密口令，必须先完成账户再认证。
func (s *Server) cryptoChangePassphrase(c *gin.Context) {
	if s.Keys == nil || !s.Keys.Initialized() {
		failKey(c, http.StatusBadRequest, "api.error.encryption_not_initialized")
		return
	}
	if !s.Keys.Unlocked() {
		failKey(c, http.StatusLocked, "api.error.database_locked")
		return
	}
	var body struct {
		CurrentPassphrase string `json:"current_passphrase"`
		NewPassphrase     string `json:"new_passphrase"`
		Password          string `json:"password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if !s.requireReauthFresh(c, getUser(c), body.Password) {
		return
	}
	if strings.TrimSpace(body.CurrentPassphrase) == "" {
		failKey(c, http.StatusBadRequest, "api.error.passphrase_required")
		return
	}
	if !validPassphrase(body.NewPassphrase) {
		failKey(c, http.StatusBadRequest, "api.error.passphrase_length")
		return
	}
	if err := s.Keys.ChangePassphrase(c.Request.Context(), body.CurrentPassphrase, body.NewPassphrase); err != nil {
		if errors.Is(err, keyring.ErrInvalidPassphrase) {
			failKey(c, http.StatusBadRequest, "api.error.passphrase_invalid")
			return
		}
		s.logger().Warn("修改数据库加密口令失败", "error", err, "request_id", c.GetString(requestIDKey))
		failKey(c, http.StatusInternalServerError, "api.error.operation_failed")
		return
	}
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.passphrase_changed", nil)})
}

// startSecretMigration 在后台把 v1/明文敏感字段迁移为 v2。
// 只在密钥环已初始化且已解锁时执行；日志只记录计数，不输出任何密文或明文。
func (s *Server) startSecretMigration() {
	if s.Store == nil || s.Keys == nil || !s.Keys.CanMigrate() {
		return
	}
	if !s.cryptoMigrationMu.TryLock() {
		return
	}
	s.goSafe("crypto-migrate", func() {
		defer s.cryptoMigrationMu.Unlock()
		report, err := s.Store.MigrateSecretsV2(context.Background())
		if err != nil {
			s.logger().Warn("数据库敏感字段迁移失败", "error", err)
			return
		}
		s.logger().Info("数据库敏感字段迁移完成",
			"scanned", report.Scanned,
			"rewritten", report.Rewritten,
			"skipped", report.Skipped,
			"failed", report.Failed,
		)
		// 启动时数据库处于锁定状态会跳过部署目标迁移；解锁并完成敏感字段迁移后
		// 再执行一次，保证旧版部署凭据仍能被规范化。
		if s.Manager != nil {
			if err := s.Manager.MigrateDeployConfigSplit(); err != nil {
				s.logger().Warn("部署参数拆分迁移失败", "error", err)
			}
			if err := s.Manager.MigrateDeployTargets(); err != nil {
				s.logger().Warn("部署目标迁移失败", "error", err)
			}
			if err := s.Manager.MigrateLocalDeployTargets(); err != nil {
				s.logger().Warn("本地文件部署目标迁移失败", "error", err)
			}
		}
	})
}
