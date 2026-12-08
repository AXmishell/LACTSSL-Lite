package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"lactssl/internal/auth"
	"lactssl/internal/i18n"
	"lactssl/internal/keyring"
	"lactssl/internal/model"
	"lactssl/internal/ratelimit"
	"lactssl/internal/util"
)

func getUser(c *gin.Context) *model.User {
	v, exists := c.Get("user")
	if !exists {
		return nil
	}
	user, _ := v.(*model.User)
	return user
}

func validEmail(email string) bool {
	addr, err := mail.ParseAddress(email)
	if err != nil {
		return false
	}
	return strings.EqualFold(addr.Address, email)
}

// minPasswordLength 是账户密码的最小长度；bcrypt 上限仍为 72 字节。
const minPasswordLength = 8

func validPassword(password string) bool {
	// 长度按字符数计算（与界面文案一致），同时保留 bcrypt 的 72 字节上限。
	return utf8.RuneCountInString(password) >= minPasswordLength && len(password) <= 72
}

func (s *Server) setupStatus(c *gin.Context) {
	count, err := s.Store.CountUsers()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	payload := gin.H{
		"initialized":            count > 0,
		"encryption_initialized": false,
		"encryption_locked":      false,
		"recovery_key_set":       false,
	}
	if s.Keys != nil {
		initialized := s.Keys.Initialized()
		meta := s.Keys.Metadata()
		payload["encryption_initialized"] = initialized
		payload["encryption_locked"] = initialized && !s.Keys.Unlocked()
		payload["recovery_key_set"] = meta != nil && strings.TrimSpace(meta.RecoveryWrap.Ciphertext) != ""
	}
	ok(c, payload)
}

func (s *Server) handleSetup(c *gin.Context) {
	if allowed, wait := s.allow(ratelimit.Setup, "setup:"+s.clientRateKey(c)); !allowed {
		rateLimited(c, wait)
		return
	}
	if !s.requireSetupToken(c) {
		return
	}
	// 与匿名恢复共用锁，保证“检查无账户 + 创建首个账户”期间不会被恢复包插入。
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	count, err := s.Store.CountUsers()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if count > 0 {
		failKey(c, http.StatusBadRequest, "api.error.already_initialized")
		return
	}
	var body struct {
		Email      string `json:"email"`
		Password   string `json:"password"`
		Passphrase string `json:"passphrase"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	body.Email = strings.ToLower(strings.TrimSpace(body.Email))
	if !validEmail(body.Email) {
		failKey(c, http.StatusBadRequest, "api.error.invalid_email")
		return
	}
	if !validPassword(body.Password) {
		failKey(c, http.StatusBadRequest, "api.error.password_length")
		return
	}
	// 新安装使用独立于账户密码的加密口令；旧版嵌入式/测试未注入密钥环时跳过。
	if s.Keys != nil && !validPassphrase(body.Passphrase) {
		failKey(c, http.StatusBadRequest, "api.error.passphrase_length")
		return
	}
	hash, err := auth.HashPassword(body.Password)
	if err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.hash_failed")
		return
	}
	user, err := s.Store.CreateFirstUser(body.Email, hash)
	if err != nil {
		if _, localized := err.(*i18n.Error); localized {
			failErr(c, http.StatusBadRequest, err)
			return
		}
		failKey(c, http.StatusInternalServerError, "api.error.create_account_failed")
		return
	}
	// 初始化完成后丢弃此前可能被匿名暂存的恢复包，避免下次重启覆盖新账户。
	if s.Backup != nil {
		_ = s.Backup.CancelPending()
	}
	// 一次性初始化令牌使用后立即失效。
	s.SetSetupToken("")
	// 首次使用时把邮箱作为 ACME 账户邮箱的默认值。
	_ = s.Store.SetSetting("acme.email", body.Email)
	_ = s.Store.SetSetting("language", string(locale(c)))
	// 账户创建后立即初始化 v2 加密，并在响应中返回仅展示一次的恢复密钥。
	// 初始化失败时保留已创建的账户（用户仍可登录后在设置中重新初始化），
	// 但必须明确报错，不能静默继续运行在未加密状态。
	recoveryKey := ""
	if s.Keys != nil {
		recoveryKey, err = s.Keys.Bootstrap(c.Request.Context(), body.Passphrase)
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
	}
	expire, err := s.issueSession(c, user)
	if err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.token_failed")
		return
	}
	s.Store.AddLogKey("auth", 0, "info", "log.auth.setup", map[string]any{"email": user.Email})
	// 初始化只建立首个设备历史，不发提醒（此时通常还未配置 SMTP）。
	s.notifyLogin(c, user, model.SecurityEventLoginPassword, "password", true)
	resp := gin.H{"expire_at": expire, "user": user}
	if s.Keys != nil {
		resp["recovery_key"] = recoveryKey
	}
	ok(c, resp)
}

// loginRequiresTOTP 判断本次登录是否必须校验 TOTP。
// 锁定态下 TOTP 密钥以 v2 加密存储、当前进程无法读取，此时跳过 TOTP，
// 由登录后的加密口令作为第二因子。只要密钥可读（包括解锁与登录并发发生
// 的竞态），仍强制执行 TOTP；密钥为空且已解锁时也走校验，避免静默降级。
func (s *Server) loginRequiresTOTP(user *model.User) bool {
	if user == nil || !user.TOTPEnabled {
		return false
	}
	return user.TOTPSecret != "" || !s.databaseLocked()
}

func (s *Server) handleLogin(c *gin.Context) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	// 锁定态允许先登录再解锁：密码哈希不加密，可直接校验；TOTP 密钥是
	// v2 加密列，锁定时不可读，因此锁定态登录跳过 TOTP，由加密口令作为
	// 第二因子。数据库已解锁时仍按原逻辑强制校验 TOTP。
	email := strings.ToLower(strings.TrimSpace(body.Email))

	// 登录限流：IP 维度在密码校验前扣减，成功后归还；账户维度只对失败扣减，
	// 这样即使账户配额被攻击者耗尽，正确密码仍可登录，避免账户被恶意锁定。
	ipKey := "login:ip:" + s.clientRateKey(c)
	if allowed, wait := s.allow(ratelimit.LoginIP, ipKey); !allowed {
		rateLimited(c, wait)
		return
	}
	acctKey := "login:acct:" + util.HashToken(email)[:16]

	user, err := s.Store.GetUserByEmail(email)
	passwordOK := false
	if err == nil && user != nil {
		passwordOK = auth.VerifyPassword(user.PasswordHash, body.Password)
	} else {
		// 用户不存在时也执行一次 bcrypt，避免通过响应耗时枚举邮箱。
		auth.VerifyDummy(body.Password)
	}
	if !passwordOK {
		accountID := int64(0)
		if user != nil {
			accountID = user.ID
		}
		// 先记录失败再做限流判断：即使已经触发限流，错误的凭据也应计入聚合。
		s.notifyLoginFailure(c, accountID, "password")
		if allowed, wait := s.allow(ratelimit.LoginAccount, acctKey); !allowed {
			rateLimited(c, wait)
			return
		}
		s.Store.AddLogKey("auth", 0, "warning", "log.auth.login_failed", map[string]any{"ip": s.clientIP(c)})
		failKey(c, http.StatusUnauthorized, "api.error.bad_credentials")
		return
	}
	if s.loginRequiresTOTP(user) {
		if strings.TrimSpace(body.TOTP) == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"success":       false,
				"code":          "api.error.totp_required",
				"message":       i18n.T(locale(c), "api.error.totp_required", nil),
				"totp_required": true,
			})
			return
		}
		totpKey := "login:totp:" + acctKey
		if auth.ValidateTOTPPurpose(user.TOTPSecret, body.TOTP, auth.TOTPPurposeLogin) != auth.TOTPValid {
			s.notifyLoginFailure(c, user.ID, "totp")
			if allowed, wait := s.allow(ratelimit.LoginTOTP, totpKey); !allowed {
				rateLimited(c, wait)
				return
			}
			s.Store.AddLogKey("auth", 0, "warning", "log.auth.totp_login_failed", map[string]any{"ip": s.clientIP(c)})
			failKey(c, http.StatusUnauthorized, "api.error.totp_invalid")
			return
		}
		s.limiter.Reset(totpKey)
	}
	expire, err := s.issueSession(c, user)
	if err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.token_failed")
		return
	}
	s.limiter.Reset(ipKey)
	s.limiter.Reset(acctKey)
	s.resetLoginFailures(c, user.ID)
	s.Store.AddLogKey("auth", user.ID, "info", "log.auth.login_success", map[string]any{"ip": s.clientIP(c)})
	s.notifyLogin(c, user, model.SecurityEventLoginPassword, "password", false)
	// unlock_required 让前端在登录成功后确认是否先进入 /unlock。
	ok(c, gin.H{"expire_at": expire, "user": user, "unlock_required": s.databaseLocked()})
}

// handleLogout 清除会话 Cookie。令牌本身无状态，客户端也可能已过期，因此不要求登录，
// 但仍要求 CSRF 头，避免被跨站请求强制退出。
func (s *Server) handleLogout(c *gin.Context) {
	if !s.validCSRF(c) {
		failKey(c, http.StatusForbidden, "api.error.unauthorized")
		return
	}
	// 退出时同步撤销服务端会话，令牌在 Cookie 清除后也不会再被复用。
	if token := s.sessionToken(c); token != "" {
		if claims, err := s.Auth.Parse(token); err == nil {
			_, _ = s.Store.RevokeSession(claims.UserID, sessionIDForToken(claims, token), "logout")
		}
	}
	s.clearSessionCookie(c)
	s.clearCSRFCookie(c)
	ok(c, gin.H{"ok": true})
}

func (s *Server) handleMe(c *gin.Context) {
	user := getUser(c)
	if user == nil {
		failKey(c, http.StatusUnauthorized, "api.error.not_logged_in")
		return
	}
	user.StrongAuth = sessionStrongAuth(c)
	ok(c, user)
}

// handleChangePassword 修改账户密码。必须现场再认证（密码 + 启用时的 TOTP）。
func (s *Server) handleChangePassword(c *gin.Context) {
	user := getUser(c)
	var body struct {
		Password    string `json:"password"`
		OldPassword string `json:"old_password"`
		TOTP        string `json:"totp"`
		NewPassword string `json:"new_password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	// 兼容旧客户端曾使用 old_password 字段；新接口统一使用 password。
	reauthPassword := body.Password
	if reauthPassword == "" {
		reauthPassword = body.OldPassword
	}
	if !s.requireReauthFresh(c, user, reauthPassword, body.TOTP) {
		return
	}
	if !validPassword(body.NewPassword) {
		failKey(c, http.StatusBadRequest, "api.error.new_password_length")
		return
	}
	hash, err := auth.HashPassword(body.NewPassword)
	if err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.hash_failed")
		return
	}
	passkeys, _ := s.Store.CountPasskeys(user.ID)
	sessions, _ := s.Store.ListSessions(user.ID, time.Now().UTC())
	if err := s.Store.UpdatePassword(user.ID, hash); err != nil {
		s.logger().Warn("修改密码失败", "error", err.Error(), "request_id", c.GetString(requestIDKey))
		failKey(c, http.StatusInternalServerError, "api.error.change_password_failed")
		return
	}
	// 改密会提升 TokenVersion，旧令牌全部失效；同时删除全部会话与通行密钥
	// （由 Store.UpdatePassword 完成），让使用旧凭据的设备一并失效。
	_ = s.Store.DeleteUserSessions(user.ID)
	s.clearSessionCookie(c)
	s.clearCSRFCookie(c)
	s.Store.AddLogKey("auth", user.ID, "info", "log.auth.password_changed", nil)
	s.notifySecurityEvent(c, user.ID, model.SecurityEventPasswordChanged, map[string]string{
		"sessions": fmt.Sprint(len(sessions)),
		"passkeys": fmt.Sprint(passkeys),
	})
	ok(c, gin.H{"relogin": true})
}

func (s *Server) handleChangeEmail(c *gin.Context) {
	user := getUser(c)
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if !s.requireReauthFresh(c, user, body.Password, body.TOTP) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if !validEmail(email) {
		failKey(c, http.StatusBadRequest, "api.error.invalid_email")
		return
	}
	oldEmail := user.Email
	if err := s.Store.UpdateEmail(user.ID, email); err != nil {
		s.logger().Warn("修改邮箱失败", "error", err.Error(), "request_id", c.GetString(requestIDKey))
		failKey(c, http.StatusInternalServerError, "api.error.change_email_failed")
		return
	}
	// 换邮箱必须通知旧地址：否则攻击者先换邮箱、再走密码重置，原管理员
	// 将完全收不到提醒。新旧邮箱分别落一条事件，避免单个收件人失败影响另一个。
	// 这里在后续会话签发之前发送，确保即使签发失败也已留下告警。
	event := s.securityEvent(c, user.ID, model.SecurityEventEmailChanged, map[string]string{
		"old_email": oldEmail,
		"new_email": email,
	})
	event.AccountEmail = email
	event.Recipients = []string{oldEmail}
	// 换邮箱是接管账户的关键一步，必须绕开每小时上限。
	event.BypassRateLimit = true
	s.notifySecurity(event)
	if !strings.EqualFold(oldEmail, email) {
		event.Recipients = []string{email}
		s.notifySecurity(event)
	}
	updated, err := s.Store.GetUserByID(user.ID)
	if err != nil || updated == nil {
		s.logger().Warn("读取更新后的账户失败", "error", err, "request_id", c.GetString(requestIDKey))
		failKey(c, http.StatusInternalServerError, "api.error.operation_failed")
		return
	}
	// 换邮箱会提升 TokenVersion，旧令牌全部失效，同时清理旧会话记录。
	_ = s.Store.DeleteUserSessions(user.ID)
	expire, err := s.issueSessionStrong(c, updated, sessionStrongAuth(c))
	if err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.token_failed")
		return
	}
	updated.StrongAuth = sessionStrongAuth(c)
	s.Store.AddLogKey("auth", user.ID, "info", "log.auth.email_changed", map[string]any{"email": email})
	ok(c, gin.H{"expire_at": expire, "user": updated})
}

func (s *Server) handleTOTPSetup(c *gin.Context) {
	user := getUser(c)
	var body struct {
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	// 兼容不带请求体的旧客户端；新增认证器必须先再认证。
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if !s.requireReauthFresh(c, user, body.Password, body.TOTP) {
		return
	}
	if user.TOTPEnabled {
		failKey(c, http.StatusBadRequest, "api.error.totp_already_enabled")
		return
	}
	secret, url, err := auth.GenerateTOTP(user.Email)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if err := s.Store.SetTOTP(user.ID, secret, false); err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.save_totp_failed")
		return
	}
	ok(c, gin.H{"secret": secret, "url": url})
}

func (s *Server) handleTOTPEnable(c *gin.Context) {
	user := getUser(c)
	var body struct {
		Code     string `json:"code"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	// 启用 TOTP 会把账号登录绑定到新的认证器，必须先证明当前身份。
	// 此时 TOTP 尚未启用，requireReauthFresh 会校验当前密码。
	if !s.requireReauthFresh(c, user, body.Password, body.TOTP) {
		return
	}
	// 启用前仍需校验一次验证码，确认新密钥已正确导入认证器。
	if user.TOTPSecret == "" {
		failKey(c, http.StatusBadRequest, "api.error.totp_secret_missing")
		return
	}
	if auth.ValidateTOTPPurpose(user.TOTPSecret, body.Code, auth.TOTPPurposeEnroll) != auth.TOTPValid {
		failKey(c, http.StatusBadRequest, "api.error.totp_invalid")
		return
	}
	if err := s.Store.SetTOTP(user.ID, user.TOTPSecret, true); err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.enable_totp_failed")
		return
	}
	s.Store.AddLogKey("auth", user.ID, "info", "log.auth.totp_enabled", nil)
	s.notifySecurityEvent(c, user.ID, model.SecurityEventTOTPEnabled, nil)
	ok(c, gin.H{"enabled": true})
}

func (s *Server) handleTOTPDisable(c *gin.Context) {
	user := getUser(c)
	var body struct {
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if !s.requireReauthFresh(c, user, body.Password, body.TOTP) {
		return
	}
	if err := s.Store.SetTOTP(user.ID, "", false); err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.disable_totp_failed")
		return
	}
	s.Store.AddLogKey("auth", user.ID, "warning", "log.auth.totp_disabled", nil)
	s.notifySecurityEvent(c, user.ID, model.SecurityEventTOTPDisabled, nil)
	ok(c, gin.H{"enabled": false})
}
