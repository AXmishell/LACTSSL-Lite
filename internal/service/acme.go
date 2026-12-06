package service

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	acmeclient "lactssl/internal/acme/client"
	"lactssl/internal/acme/compat"
	acme "lactssl/internal/acme/main"
	acmeapi "lactssl/internal/acme/main/api"
	"lactssl/internal/certcrypto"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
	pluginapi "lactssl/internal/plugin"
	"lactssl/internal/store"
)

// ACMERequest 描述一次证书签发请求。
type ACMERequest struct {
	Domains []string
	// DNSAccount 是单账户兼容字段；DNSRoutes 非空时按域名路由到多个账户。
	DNSAccount *model.DNSAccount
	DNSRoutes  []model.DNSRoute
	// TaskID 是发起签发的任务 ID，仅用于把底层日志关联到任务；0 表示无关联任务。
	TaskID  int64
	CA      string
	KeyType string
	Email   string
	EABKid  string
	EABHMAC string
	// Challenge 选择验证方式：dns01（默认）或 http01。
	Challenge string
	// HTTP01 是 HTTP-01 验证文件的写入实现；Challenge 为 http01 时必填。
	HTTP01 acmeclient.HTTP01Provider
}

// ACMEResult 是签发结果。
type ACMEResult struct {
	CertPEM      string
	KeyPEM       string
	FullchainPEM string
	Issuer       string
	Serial       string
	NotBefore    time.Time
	NotAfter     time.Time
}

// ACMERegistration 是一次 ACME 账户注册的结果。
type ACMERegistration struct {
	CA         string
	Email      string
	AccountURI string
}

// acmeUser 保存 ACME 账户的邮箱、私钥与注册结果。
type acmeUser struct {
	email string
	key   crypto.PrivateKey
	reg   *acmeclient.Registration
}

// RateLimitError 表示上游 CA 返回的速率限制错误。
// 保留 RetryAt 与原始错误链，任务层据此安排重试时间，而不是按普通失败处理。
type RateLimitError struct {
	RetryAt time.Time
	Detail  string
	Err     error
}

func (e *RateLimitError) Error() string {
	return i18n.T(i18n.Default, "service.acme.rate_limited", map[string]any{
		"time": e.RetryAt.Local().Format("2006-01-02 15:04:05"),
	})
}

func (e *RateLimitError) Unwrap() error { return e.Err }

// LocalizedMessage 让 i18n 在保留错误链的同时持久化可翻译消息。
func (e *RateLimitError) LocalizedMessage() (string, map[string]any) {
	return "service.acme.rate_limited", map[string]any{
		"time": e.RetryAt.Local().Format("2006-01-02 15:04:05"),
	}
}

var retryAfterDetailPattern = regexp.MustCompile(`(?i)retry after\s+([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} UTC)`)

// rateLimitErrorFrom 识别上游返回的限流错误。
// 识别失败返回 nil，调用方继续按普通签发错误处理。
func rateLimitErrorFrom(err error) *RateLimitError {
	if err == nil {
		return nil
	}
	now := time.Now().UTC()
	var limited *acme.RateLimitedError
	if errors.As(err, &limited) {
		retryAt := now.Add(6 * time.Hour)
		if delay, parseErr := acmeapi.ParseRetryAfter(limited.RetryAfter); parseErr == nil && delay > 0 {
			retryAt = now.Add(delay)
		} else if parsed, ok := parseRetryAfterDetail(limited.Detail); ok {
			retryAt = parsed
		}
		return &RateLimitError{RetryAt: retryAt, Detail: limited.Detail, Err: err}
	}
	// 部分兼容 ACME 的 CA 返回 429，但 type 不是 rateLimited，也按限流处理。
	var problem *acme.ProblemDetails
	if errors.As(err, &problem) && problem.HTTPStatus == http.StatusTooManyRequests {
		retryAt := now.Add(6 * time.Hour)
		if parsed, ok := parseRetryAfterDetail(problem.Detail); ok {
			retryAt = parsed
		}
		return &RateLimitError{RetryAt: retryAt, Detail: problem.Detail, Err: err}
	}

	// 少数中间层会把 ProblemDetails 转成普通字符串，
	// 这里按错误文本兜底识别，避免限流被误判为普通签发失败。
	message := err.Error()
	if !strings.Contains(message, "rateLimited") && !strings.Contains(strings.ToLower(message), "too many certificates") {
		return nil
	}
	retryAt, ok := parseRetryAfterDetail(message)
	if !ok {
		retryAt = now.Add(6 * time.Hour)
	}
	return &RateLimitError{RetryAt: retryAt, Detail: message, Err: err}
}

// parseRetryAfterDetail 解析 LE 错误详情中的 “retry after YYYY-MM-DD HH:MM:SS UTC”。
func parseRetryAfterDetail(message string) (time.Time, bool) {
	match := retryAfterDetailPattern.FindStringSubmatch(message)
	if len(match) != 2 {
		return time.Time{}, false
	}
	parsed, err := time.Parse("2006-01-02 15:04:05 MST", match[1])
	if err != nil {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

// acmeTaskAttrs 仅在任务 ID 非 0 时追加 task_id 字段。
func acmeTaskAttrs(taskID int64) []any {
	if taskID == 0 {
		return nil
	}
	return []any{"task_id", taskID}
}

// acmeEmailDomain 只返回邮箱域名，避免把完整邮箱写入底层日志。
func acmeEmailDomain(email string) string {
	email = strings.TrimSpace(email)
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return ""
	}
	return strings.ToLower(email[at+1:])
}

// acmeStageFromError 根据上游错误文本细化签发阶段，便于定位失败环节。
func acmeStageFromError(stage string, err error) string {
	for current := err; current != nil; current = errors.Unwrap(current) {
		message := current.Error()
		switch {
		case strings.Contains(message, "finalize ACME order"):
			return "finalize"
		case strings.Contains(message, "download certificate"):
			return "download_cert"
		case strings.Contains(message, "create ACME order"):
			return "new_order"
		case strings.Contains(message, "generate certificate private key"):
			return "generate_key"
		case strings.Contains(message, "create certificate signing request"):
			return "create_csr"
		}
	}
	return stage
}

// Manager 是核心业务调度器。
type Manager struct {
	Store  *store.Store
	acmeMu sync.Mutex
	// accountMu 串行化 ACME 账户密钥加载、客户端创建与注册，
	// 避免并发首次注册同一上游账户。
	accountMu sync.Mutex
	// running 保存 taskID -> *taskRun，供停止任务时取消运行中的上下文。
	running sync.Map
	queued  sync.Map
	// startedAt 是管理器创建时间，用于区分上次进程遗留的 running 任务和
	// 当前进程已经手动启动的任务。
	startedAt time.Time
	// monitorRunning 对同一监控项的并发检查去重：手动点击与定时任务
	// 可能同时触发，避免重复外拨、重复写库与重复通知。
	monitorRunning sync.Map
	batchSem       chan struct{}
	// dnsLocks 按 DNS 账户串行化挑战写入，避免同一服务商凭据并发冲突。
	dnsLocks keyedLocks
	// ProtectedPaths 是受保护的文件或目录（数据目录、配置文件、程序目录）。
	// 避免部署参数把证书/私钥覆盖到数据库、config.yaml 或程序二进制上。
	ProtectedPaths []string
	// SecretsReady 返回敏感数据当前是否可读写。v2 加密已初始化但未解锁时
	// 返回 false；后台 worker 会暂停并在解锁后自动恢复。
	// 为 nil 时视为始终就绪，兼容测试与旧版部署。
	SecretsReady func() bool
	// resumeOnce 保证“进程启动时的中断任务恢复”只在敏感数据可用后执行一次。
	// 数据库锁定启动时不能跳过，否则 running 任务会永久卡住。
	resumeOnce sync.Once

	// 安全通知 worker 懒启动：只有真正写入过安全事件才创建一个后台协程。
	securityOnce sync.Once
	securityWake chan struct{}
	// mailSender / channelSender 允许测试注入投递实现；生产环境使用 SendMail / SendNotifyChannel。
	mailSender    func(SMTPConfig, string, string, string) error
	channelSender func(string, NotifyChannelConfig, string, string) error
	// securityRateMu 串行化“每小时计数 + 摘要判断 + 事件插入”。
	securityRateMu    sync.Mutex
	securityFailureMu sync.Mutex
	securityFailures  map[string]*securityFailureState
}

// New 创建业务管理器。
func New(st *store.Store) *Manager {
	return &Manager{
		Store:         st,
		batchSem:      make(chan struct{}, 4),
		startedAt:     time.Now().UTC(),
		mailSender:    SendMail,
		channelSender: SendNotifyChannel,
	}
}

// Locale 返回系统设置中保存的语言，供后台任务与邮件使用。
func (m *Manager) Locale() i18n.Locale {
	value, _ := m.Store.GetSetting("language")
	return i18n.Normalize(value)
}

// 签发阶段全局串行，避免 DNS 服务商环境变量互相干扰。
func (m *Manager) Obtain(ctx context.Context, req ACMERequest) (result *ACMEResult, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	keyType := certificateKeyType(req.KeyType)
	domainsText := strings.Join(req.Domains, ",")
	start := time.Now()
	stage := "validate_request"

	entryAttrs := []any{"layer", "service", "ca", req.CA, "key_type", string(keyType), "domains", domainsText}
	entryAttrs = append(entryAttrs, acmeTaskAttrs(req.TaskID)...)
	acmeLogger().Debug("开始申请 ACME 证书", entryAttrs...)

	// 统一在返回处记录失败日志，避免遗漏任何错误分支；
	// 不改变原有错误返回，调用方行为保持不变。
	defer func() {
		if err == nil {
			return
		}
		limited := rateLimitErrorFrom(err)
		failureStage := acmeStageFromError(stage, err)
		failureAttrs := []any{"layer", "service", "stage", failureStage, "ca", req.CA, "domains", domainsText, "error", SafeError(err)}
		failureAttrs = append(failureAttrs, acmeTaskAttrs(req.TaskID)...)
		// 用户停止任务不是签发故障，避免在系统日志中制造误导性的错误记录。
		if errors.Is(err, context.Canceled) {
			acmeLogger().Debug("ACME 证书申请已取消", failureAttrs...)
			return
		}
		if limited != nil {
			// 智能维护开启时记录可解析的 429 观测；仍然只影响展示，不改变重试逻辑。
			m.observeRateLimit(req.CA, limited)
			acmeLogger().Warn("ACME 证书申请失败", failureAttrs...)
			rateAttrs := []any{"layer", "service", "ca", req.CA, "retry_at", limited.RetryAt.Format(time.RFC3339), "detail", SanitizeErrorText(limited.Detail)}
			rateAttrs = append(rateAttrs, acmeTaskAttrs(req.TaskID)...)
			acmeLogger().Warn("ACME 签发触发上游限流", rateAttrs...)
			return
		}
		acmeLogger().Error("ACME 证书申请失败", failureAttrs...)
	}()

	if len(req.Domains) == 0 {
		return nil, i18n.E("service.acme.domains_empty")
	}
	stage = "resolve_ca"
	ca, err := m.ResolveCA(req.CA)
	if err != nil {
		return nil, err
	}

	m.acmeMu.Lock()
	defer m.acmeMu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	stage = "resolve_dns"
	http01 := isHTTP01Challenge(req.Challenge)
	var provider acmeclient.Provider
	if http01 {
		// HTTP-01 不需要也不允许解析 DNS 路由或持有 DNS 锁：验证文件由
		// 站点侧 presenter 写入，失败时不会留下任何 DNS 记录。
		if req.HTTP01 == nil {
			return nil, errors.New("http-01 challenge requires an HTTP-01 provider")
		}
	} else {
		routes, accounts, err := m.resolveACMEDNSRoutes(req)
		if err != nil {
			return nil, err
		}
		routedProvider, undo, err := newRoutedDNSProvider(routes, accounts)
		if err != nil {
			return nil, err
		}
		defer undo()
		// 按 DNS 账户加锁，避免任务签发同时向同一服务商写入/清理 TXT 记录。
		// 多账户按 ID 排序后依次加锁。
		unlockDNS := m.lockDNSAccounts(DNSRouteAccountIDs(routes))
		defer unlockDNS()
		provider = routedProvider
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	stage = "create_client"
	client, _, err := m.newACMEClient(ctx, ca, req.Email, keyType, provider, req.EABKid, req.EABHMAC)
	if err != nil {
		if limited := rateLimitErrorFrom(err); limited != nil {
			return nil, limited
		}
		return nil, err
	}
	if http01 {
		stage = "configure_http01"
		if err := client.SetChallengeType("http-01"); err != nil {
			return nil, fmt.Errorf("configure http-01 challenge type: %w", err)
		}
		if err := client.SetHTTP01Provider(req.HTTP01); err != nil {
			return nil, fmt.Errorf("configure http-01 provider: %w", err)
		}
	}

	stage = "new_order"
	resource, err := client.ObtainContext(ctx, req.Domains)
	if err != nil {
		if limited := rateLimitErrorFrom(err); limited != nil {
			return nil, limited
		}
		return nil, i18n.Wrap("service.acme.issue_failed", err, "error", err.Error())
	}

	stage = "download_cert"
	leaf, err := pickLeaf(resource.Certificate, req.Domains)
	if err != nil {
		return nil, err
	}

	// 上游 CA 响应不可信：只保留 CERTIFICATE 块并重新编码，拒绝任何尾随
	// 文本。否则恶意 CA 可把脚本/authorized_keys/cron 内容塞进 FullchainPEM，
	// 再由本地部署原样写到目标路径。
	fullchain, err := BuildFullchainPEM(leaf, resource.Certificate, resource.IssuerCertificate)
	if err != nil {
		return nil, i18n.Wrap("service.acme.chain_parse_failed", err, "error", err.Error())
	}

	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}

	result = &ACMEResult{
		CertPEM:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})),
		KeyPEM:       string(resource.PrivateKey),
		FullchainPEM: fullchain,
		Issuer:       issuer,
		Serial:       strings.ToUpper(leaf.SerialNumber.Text(16)),
		NotBefore:    leaf.NotBefore,
		NotAfter:     leaf.NotAfter,
	}
	stage = "validate_result"
	if err := validateACMEResult(req.Domains, result); err != nil {
		return nil, err
	}
	successAttrs := []any{
		"layer", "service",
		"ca", req.CA,
		"domains", domainsText,
		"issuer", result.Issuer,
		"not_after", result.NotAfter.Format(time.RFC3339),
		"duration_ms", time.Since(start).Milliseconds(),
	}
	successAttrs = append(successAttrs, acmeTaskAttrs(req.TaskID)...)
	acmeLogger().Info("ACME 证书申请成功", successAttrs...)
	return result, nil
}

// ObtainWithStoredCredentials 使用系统设置中的 ACME 邮箱与指定 CA 的 EAB
// 凭据执行签发。它供不经过任务流程的调用方（例如面板 TLS 证书）复用与任务
// 相同的 ACME 账户，避免要求调用方自行读取和传递 EAB 密钥。
func (m *Manager) ObtainWithStoredCredentials(ctx context.Context, req ACMERequest) (*ACMEResult, error) {
	if strings.TrimSpace(req.Email) == "" {
		req.Email, _ = m.Store.GetSetting("acme.email")
	}
	if strings.TrimSpace(req.EABKid) == "" || strings.TrimSpace(req.EABHMAC) == "" {
		kid, hmac := m.loadCAEABSettings(req.CA)
		if strings.TrimSpace(req.EABKid) == "" {
			req.EABKid = kid
		}
		if strings.TrimSpace(req.EABHMAC) == "" {
			req.EABHMAC = hmac
		}
	}
	return m.Obtain(ctx, req)
}

// RegisterAccount 立即注册（或复用）指定 CA 的 ACME 账户。需要 EAB 的 CA
// 使用已保存的 EAB 凭据，不需要 EAB 的公共 CA（如 Let's Encrypt）直接注册。
// 公共CA配置页据此在保存凭据或手动注册时提前验证配置，
// 而不是等到首次签发才暴露错误。
func (m *Manager) RegisterAccount(caValue string) (registration *ACMERegistration, err error) {
	var email string
	var accountURI string
	defer func() {
		if err == nil {
			return
		}
		acmeLogger().Error("ACME 账户注册失败",
			"layer", "service",
			"ca", caValue,
			"account_uri", accountURI,
			"email_domain", acmeEmailDomain(email),
			"error", SafeError(err),
		)
	}()

	ca, err := m.ResolveCA(caValue)
	if err != nil {
		return nil, err
	}
	eabKid, eabHMAC := m.loadCAEABSettings(ca.Value)
	if ca.EAB && (strings.TrimSpace(eabKid) == "" || strings.TrimSpace(eabHMAC) == "") {
		return nil, i18n.E("service.acme.eab_required", "ca", ca.Localized(m.Locale()).Label)
	}
	email, _ = m.Store.GetSetting("acme.email")
	keyTypeValue, _ := m.Store.GetSetting("acme.key_type")

	// 注册失败时清除旧的账户 URI，避免页面继续显示“已注册”。
	_, user, err := m.newACMEClient(context.Background(), ca, strings.TrimSpace(email), certificateKeyType(keyTypeValue), nil, eabKid, eabHMAC)
	if err != nil {
		_ = m.Store.DeleteSetting(CAAccountURISettingKey(ca.Value))
		return nil, err
	}
	if user == nil || user.reg == nil || strings.TrimSpace(user.reg.URI) == "" {
		_ = m.Store.DeleteSetting(CAAccountURISettingKey(ca.Value))
		return nil, i18n.E("service.acme.register_failed", "error", "server response is missing the account URI")
	}
	accountURI = strings.TrimSpace(user.reg.URI)
	if err := m.Store.SetSetting(CAAccountURISettingKey(ca.Value), accountURI); err != nil {
		return nil, i18n.E("service.acme.account_uri_save_failed", "error", err.Error())
	}
	acmeLogger().Info("ACME 账户注册成功",
		"layer", "service",
		"ca", ca.Value,
		"account_uri", accountURI,
		"email_domain", acmeEmailDomain(email),
	)
	return &ACMERegistration{CA: ca.Value, Email: strings.TrimSpace(email), AccountURI: accountURI}, nil
}

// newACMEClient 创建并注册 ACME v2 客户端。账户密钥与注册过程串行化，
// 避免并发首次注册产生不同账户。
func (m *Manager) newACMEClient(ctx context.Context, ca CADef, email string, keyType certcrypto.KeyType, provider acmeclient.Provider, eabKid, eabHMAC string) (*acmeclient.Client, *acmeUser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.accountMu.Lock()
	defer m.accountMu.Unlock()
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}

	user, err := m.loadACMEUser(ca.Value, email)
	if err != nil {
		return nil, nil, err
	}

	// 兼容不返回 challenge `Link: rel="up"` 的上游（如零信 ZoTrus）。
	client, err := acmeclient.NewClientWithContext(ctx, acmecompat.WithHTTPClient(&http.Client{Timeout: 60 * time.Second}), "LACTSSL-Lite/1.0", caDirectoryURL(ca, keyType), user.key, keyType)
	if err != nil {
		return nil, nil, i18n.Wrap("service.acme.client_init_failed", err, "error", err.Error())
	}
	if provider != nil {
		if err := client.SetDNS01Provider(provider); err != nil {
			return nil, nil, i18n.E("service.acme.dns01_config_failed", "error", err.Error())
		}
	}

	// 注册前记录是否已有账户 URI，用于区分首次注册与复用。
	existingURI, _ := m.Store.GetSetting(CAAccountURISettingKey(ca.Value))
	reused := strings.TrimSpace(existingURI) != ""

	var reg *acmeclient.Registration
	if ca.EAB {
		if eabKid == "" || eabHMAC == "" {
			return nil, nil, i18n.E("service.acme.eab_required", "ca", ca.Localized(m.Locale()).Label)
		}
		reg, err = client.RegisterWithExternalAccountBindingContext(ctx, email, strings.TrimSpace(eabKid), normalizeEABKey(eabHMAC))
	} else {
		reg, err = client.RegisterContext(ctx, email)
	}
	if err != nil {
		return nil, nil, i18n.Wrap("service.acme.register_failed", err, "error", err.Error())
	}
	user.reg = reg
	// 记录账户 URI，使公共CA页面的注册状态与真实注册结果保持一致，
	// 包括首次签发时才惰性注册的情况。
	accountURI := ""
	if reg != nil {
		accountURI = strings.TrimSpace(reg.URI)
		if accountURI != "" {
			_ = m.Store.SetSetting(CAAccountURISettingKey(ca.Value), accountURI)
		}
	}
	acmeLogger().Info("ACME 账户已就绪",
		"layer", "service",
		"ca", ca.Value,
		"account_uri", accountURI,
		"email_domain", acmeEmailDomain(email),
		"reused", reused,
	)
	return client, user, nil
}

// validateACMEResult 校验上游返回的证书确实覆盖请求域名，且私钥与证书匹配。
// 防止 CA/代理返回错误域名的证书或不匹配的私钥后被静默部署。
func validateACMEResult(domains []string, result *ACMEResult) error {
	if result == nil {
		return i18n.E("service.acme.chain_parse_failed", "error", "empty result")
	}
	leaf, err := parseFirstCertificate(result.CertPEM)
	if err != nil {
		return i18n.Wrap("service.acme.chain_parse_failed", err, "error", err.Error())
	}
	for _, domain := range domains {
		if !certificateCoversDomain(leaf, domain) {
			return i18n.E("service.acme.result_domain_mismatch", "domain", domain)
		}
	}
	key, err := certcrypto.ParsePEMPrivateKey([]byte(result.KeyPEM))
	if err != nil {
		return i18n.Wrap("service.acme.account_key_parse_failed", err, "error", err.Error())
	}
	if !publicKeysEqual(leaf.PublicKey, publicKey(key)) {
		return i18n.E("service.acme.result_key_mismatch")
	}
	return nil
}

// certificateCoversDomain 判断证书是否精确覆盖指定域名或 IP 标识符。
func certificateCoversDomain(cert *x509.Certificate, domain string) bool {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if ip := net.ParseIP(domain); ip != nil {
		for _, candidate := range cert.IPAddresses {
			if candidate.Equal(ip) {
				return true
			}
		}
		return false
	}
	if strings.EqualFold(cert.Subject.CommonName, domain) {
		return true
	}
	for _, name := range cert.DNSNames {
		if strings.EqualFold(name, domain) {
			return true
		}
	}
	return false
}

// caDirectoryURL 返回 CA 针对指定密钥类型的 ACME 目录。
// 默认使用 URL；配置了 RSAURL 的 CA（如 SSL.com）在 RSA 私钥下切换到 RSA 端点。
func caDirectoryURL(ca CADef, keyType certcrypto.KeyType) string {
	if ca.RSAURL != "" && (keyType == certcrypto.RSA2048 || keyType == certcrypto.RSA4096) {
		return ca.RSAURL
	}
	return ca.URL
}

// isHTTP01Challenge 判断请求是否使用 HTTP-01 验证。
// 空值与 dns-01 保持原有 DNS 流程。
func isHTTP01Challenge(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "http01", "http-01":
		return true
	default:
		return false
	}
}

// certificateKeyType 把界面上的私钥类型转换为证书密钥类型。
func certificateKeyType(value string) certcrypto.KeyType {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "rsa2048":
		return certcrypto.RSA2048
	case "rsa4096":
		return certcrypto.RSA4096
	case "ecdsa384":
		return certcrypto.EC384
	default:
		return certcrypto.EC256
	}
}

// normalizeEABKey 兼容用户粘贴的带 padding 或标准 Base64 字符集的 HMAC Key。
func normalizeEABKey(value string) string {
	value = strings.TrimSpace(value)
	value = strings.ReplaceAll(value, "+", "-")
	value = strings.ReplaceAll(value, "/", "_")
	return strings.TrimRight(value, "=")
}

// loadACMEUser 加载或生成指定 CA 的 ACME 账户密钥。
func (m *Manager) loadACMEUser(ca, email string) (*acmeUser, error) {
	keyName := CAAccountKeySettingKey(ca)
	value, err := m.Store.GetSecret(keyName)
	if err != nil {
		return nil, err
	}
	var privateKey crypto.PrivateKey
	if strings.TrimSpace(value) != "" {
		privateKey, err = certcrypto.ParsePEMPrivateKey([]byte(value))
		if err != nil {
			return nil, i18n.E("service.acme.account_key_parse_failed", "error", err.Error())
		}
	} else {
		privateKey, err = certcrypto.GeneratePrivateKey(certcrypto.EC256)
		if err != nil {
			return nil, i18n.E("service.acme.account_key_generate_failed", "error", err.Error())
		}
		encoded := certcrypto.PEMEncode(privateKey)
		if err := m.Store.SetSecret(keyName, string(encoded)); err != nil {
			return nil, i18n.E("service.acme.account_key_save_failed", "error", err.Error())
		}
	}
	return &acmeUser{email: email, key: privateKey}, nil
}

// pickLeaf 从证书链中选择终端证书。
func pickLeaf(bundle []byte, domains []string) (*x509.Certificate, error) {
	certs, err := certcrypto.ParsePEMBundle(bundle)
	if err != nil || len(certs) == 0 {
		return nil, i18n.E("service.acme.chain_parse_failed", "error", err.Error())
	}
	for _, c := range certs {
		if c.IsCA {
			continue
		}
		for _, d := range domains {
			if strings.EqualFold(c.Subject.CommonName, d) {
				return c, nil
			}
			for _, name := range c.DNSNames {
				if strings.EqualFold(name, d) {
					return c, nil
				}
			}
			if ip := net.ParseIP(strings.TrimSpace(d)); ip != nil {
				for _, candidate := range c.IPAddresses {
					if candidate.Equal(ip) {
						return c, nil
					}
				}
			}
		}
	}
	return nil, i18n.E("service.acme.result_domain_mismatch", "domain", strings.Join(domains, ","))
}

// newDNSProvider 根据服务商插件构造 DNS Provider。
// 所有服务商都由 Lua 插件提供，配置直接交给插件进程，
// 主进程不修改环境变量。
func newDNSProvider(name string, cfg map[string]string) (acmeclient.Provider, func(), error) {
	plugin, ok := pluginapi.LookupDNS(name)
	if !ok {
		return nil, func() {}, i18n.E("service.acme.dns_provider_unavailable", "provider", name)
	}
	provider, err := plugin.New(cfg)
	if err != nil {
		return nil, func() {}, i18n.E("service.acme.dns_provider_init_failed", "error", err.Error())
	}
	return provider, func() {}, nil
}
