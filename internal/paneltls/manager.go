// Package paneltls 管理 Web 面板自身的 HTTPS 证书。
//
// 面板证书与业务证书完全分离：业务证书用于部署到网站，面板证书只用于保护
// 管理界面本身。配置保存在 settings 表，使用 SQLCipher 数据库密钥派生的
// 独立密钥加密，因此数据库处于 v2 锁定状态时仍能在启动阶段加载证书并继续
// 提供 HTTPS。
package paneltls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lactssl/internal/i18n"
	"lactssl/internal/service"
	"lactssl/internal/store"
	"lactssl/internal/util"
)

const settingKey = "panel_tls.config"

// Source 表示面板证书的来源。
type Source string

const (
	SourceManual Source = "manual"
	SourceACME   Source = "acme"
)

// ACMEConfig 是面板证书通过项目 ACME 能力申请时保存的参数。
type ACMEConfig struct {
	Domains      []string `json:"domains"`
	CA           string   `json:"ca"`
	KeyType      string   `json:"key_type"`
	Challenge    string   `json:"challenge"`
	DNSAccountID int64    `json:"dns_account_id"`
	AutoRenew    bool     `json:"auto_renew"`
	RenewDays    int      `json:"renew_days"`
}

// Config 是面板 TLS 的持久化配置。CertPEM/KeyPEM 只保存在加密的设置值中，
// 不通过接口返回。
type Config struct {
	Enabled   bool       `json:"enabled"`
	Source    Source     `json:"source"`
	CertPEM   string     `json:"cert_pem"`
	KeyPEM    string     `json:"key_pem"`
	ACME      ACMEConfig `json:"acme"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// CertificateInfo 是接口可展示的证书元数据。
type CertificateInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	DNSNames           []string  `json:"dns_names"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	Serial             string    `json:"serial"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
}

// Status 是面板 TLS 的运行状态。
type Status struct {
	Enabled     bool             `json:"enabled"`
	Active      bool             `json:"active"`
	Source      Source           `json:"source"`
	Certificate *CertificateInfo `json:"certificate,omitempty"`
	ACME        ACMEConfig       `json:"acme"`
	UpdatedAt   *time.Time       `json:"updated_at,omitempty"`
}

type loadedCertificate struct {
	cert *tls.Certificate
	leaf *x509.Certificate
}

// Manager 持有面板 TLS 配置、当前证书与自动续期状态。
type Manager struct {
	store  *store.Store
	acme   *service.Manager
	tasks  *service.TaskService
	sealer *util.Cipher
	logger *slog.Logger
	now    func() time.Time

	mu    sync.RWMutex
	cfg   Config
	cert  atomic.Pointer[loadedCertificate]
	issue sync.Mutex

	active atomic.Bool
}

// New 创建面板 TLS 管理器并从数据库加载已有配置。
// 已启用但无法解析的证书会让启动失败，避免在管理员以为 HTTPS 已开启时
// 静默降级为明文 HTTP。
func New(st *store.Store, acme *service.Manager, tasks *service.TaskService, secret []byte, logger *slog.Logger) (*Manager, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}
	sealer, err := util.NewCipher(append([]byte("lactssl-panel-tls\x00"), secret...))
	if err != nil {
		return nil, fmt.Errorf("初始化面板 TLS 加密组件失败: %w", err)
	}
	if logger == nil {
		logger = slog.Default()
	}
	m := &Manager{
		store:  st,
		acme:   acme,
		tasks:  tasks,
		sealer: sealer,
		logger: logger,
		now:    time.Now,
	}
	if err := m.load(); err != nil {
		return nil, err
	}
	return m, nil
}

// Start 启动自动续期检查。没有启用 ACME 来源或关闭自动续期时只保留一个
// 低频空转协程，不产生任何网络请求。
func (m *Manager) Start(ctx context.Context) {
	if m == nil {
		return
	}
	go func() {
		// 启动后稍等片刻再检查，避免与初始化/解锁流程争抢账户密钥。
		// 半小时一轮既能在解锁后尽快续期，又不会产生额外网络开销。
		timer := time.NewTimer(1 * time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				m.renewIfNeeded(ctx)
				timer.Reset(30 * time.Minute)
			}
		}
	}()
}

// Enabled 返回配置是否启用。
func (m *Manager) Enabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Enabled
}

// HasCertificate 返回是否已加载可用证书。
func (m *Manager) HasCertificate() bool {
	return m != nil && m.cert.Load() != nil
}

// Active 返回当前 HTTP 监听是否正在使用面板证书。
func (m *Manager) Active() bool {
	return m != nil && m.active.Load()
}

// SetActive 由 HTTP 监听层在重建监听器后调用。
func (m *Manager) SetActive(active bool) {
	if m != nil {
		m.active.Store(active)
	}
}

// GetCertificate 返回当前证书，支持证书文件更新后无需重启即可生效。
func (m *Manager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if m == nil {
		return nil, errors.New("面板 TLS 未初始化")
	}
	current := m.cert.Load()
	if current == nil || current.cert == nil {
		return nil, errors.New("面板 TLS 证书未配置")
	}
	return current.cert, nil
}

// Status 返回不含私钥的状态快照。
func (m *Manager) Status() Status {
	if m == nil {
		return Status{}
	}
	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()
	acmeConfig := cfg.ACME
	if acmeConfig.Domains == nil {
		acmeConfig.Domains = []string{}
	}
	status := Status{
		Enabled: cfg.Enabled,
		Active:  m.active.Load(),
		Source:  cfg.Source,
		ACME:    acmeConfig,
	}
	if !cfg.UpdatedAt.IsZero() {
		updated := cfg.UpdatedAt
		status.UpdatedAt = &updated
	}
	if current := m.cert.Load(); current != nil && current.leaf != nil {
		info := certificateInfo(current.leaf)
		status.Certificate = &info
	}
	return status
}

// Certificate 返回当前证书元数据；没有证书时返回 nil。
func (m *Manager) Certificate() *CertificateInfo {
	if m == nil {
		return nil
	}
	current := m.cert.Load()
	if current == nil || current.leaf == nil {
		return nil
	}
	info := certificateInfo(current.leaf)
	return &info
}

// ApplyManual 保存并应用手动填写的证书。旧证书在替换前仍保持可用；
// 只有新证书通过校验后才写入数据库与内存。
func (m *Manager) ApplyManual(enabled bool, certPEM, keyPEM string) (Status, bool, error) {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return m.Status(), false, errors.New("certificate and private key are required")
	}
	current, err := parseCertificate([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return m.Status(), false, err
	}
	if err := validateCertificateTime(current.leaf, m.now()); err != nil {
		return m.Status(), false, err
	}

	m.mu.Lock()
	next := m.cfg
	next.Enabled = enabled
	next.Source = SourceManual
	next.CertPEM = strings.TrimSpace(certPEM) + "\n"
	next.KeyPEM = strings.TrimSpace(keyPEM) + "\n"
	next.UpdatedAt = m.now().UTC()
	if err := m.persistLocked(next); err != nil {
		m.mu.Unlock()
		return m.Status(), false, err
	}
	previousEnabled := m.cfg.Enabled
	m.cfg = next
	m.cert.Store(current)
	m.mu.Unlock()

	m.logger.Info("面板 TLS 手动证书已更新", "enabled", enabled, "source", SourceManual)
	return m.Status(), restartRequired(previousEnabled, enabled, m.active.Load()), nil
}

// SetEnabled 切换 HTTPS 开关。启用前必须已经配置证书。
func (m *Manager) SetEnabled(enabled bool) (Status, bool, error) {
	m.mu.Lock()
	if enabled {
		current := m.cert.Load()
		if current == nil || current.leaf == nil {
			m.mu.Unlock()
			return m.Status(), false, errors.New("certificate is required before enabling HTTPS")
		}
		if err := validateCertificateTime(current.leaf, m.now()); err != nil {
			m.mu.Unlock()
			return m.Status(), false, err
		}
	}
	previousEnabled := m.cfg.Enabled
	next := m.cfg
	next.Enabled = enabled
	next.UpdatedAt = m.now().UTC()
	if err := m.persistLocked(next); err != nil {
		m.mu.Unlock()
		return m.Status(), false, err
	}
	m.cfg = next
	m.mu.Unlock()

	m.logger.Info("面板 TLS 开关已更新", "enabled", enabled)
	return m.Status(), restartRequired(previousEnabled, enabled, m.active.Load()), nil
}

// IssueACME 调用项目已有的签发能力申请面板证书。普通 CA 走 ACME DNS-01
// 验证；选择私有 CA 时由本机直接签发，因此同样不需要占用 80/443 端口。
func (m *Manager) IssueACME(ctx context.Context, cfg ACMEConfig, enabled bool) (Status, bool, error) {
	if m == nil {
		return Status{}, false, errors.New("ACME issuer is unavailable")
	}
	normalized, err := ValidateACMEConfig(cfg)
	if err != nil {
		return m.Status(), false, err
	}
	if !m.issue.TryLock() {
		return m.Status(), false, errors.New("another panel certificate request is running")
	}
	defer m.issue.Unlock()

	result, err := m.obtain(ctx, normalized)
	if err != nil {
		return m.Status(), false, err
	}
	certPEM := result.FullchainPEM
	if strings.TrimSpace(certPEM) == "" {
		certPEM = result.CertPEM
	}
	current, err := parseCertificate([]byte(certPEM), []byte(result.KeyPEM))
	if err != nil {
		return m.Status(), false, err
	}
	if err := validateCertificateTime(current.leaf, m.now()); err != nil {
		return m.Status(), false, err
	}

	m.mu.Lock()
	previousEnabled := m.cfg.Enabled
	next := m.cfg
	next.Enabled = enabled
	next.Source = SourceACME
	next.CertPEM = strings.TrimSpace(certPEM) + "\n"
	next.KeyPEM = strings.TrimSpace(result.KeyPEM) + "\n"
	next.ACME = normalized
	next.UpdatedAt = m.now().UTC()
	if err := m.persistLocked(next); err != nil {
		m.mu.Unlock()
		return m.Status(), false, err
	}
	m.cfg = next
	m.cert.Store(current)
	m.mu.Unlock()

	m.logger.Info("面板 TLS 证书已更新",
		"domains", strings.Join(normalized.Domains, ","),
		"ca", normalized.CA,
		"not_after", current.leaf.NotAfter.Format(time.RFC3339),
	)
	return m.Status(), restartRequired(previousEnabled, enabled, m.active.Load()), nil
}

// obtain 根据 CA 类型选择签发方式：private-ca:<id> 使用本机私有 CA，
// 其余 CA 复用任务流程使用的 ACME 客户端。
func (m *Manager) obtain(ctx context.Context, cfg ACMEConfig) (*service.ACMEResult, error) {
	if caID, private := service.ParsePrivateCAValue(cfg.CA); private {
		ca, err := m.store.GetPrivateCA(caID)
		if err != nil {
			return nil, i18n.E("task.error.private_ca_not_found")
		}
		result, err := service.IssuePrivateCertificate(ca, service.PrivateCertRequest{
			Domains:   cfg.Domains,
			KeyType:   cfg.KeyType,
			ValidDays: 365,
		})
		if err != nil {
			return nil, err
		}
		chain, err := service.BuildCAChainPEM(m.store, ca)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(chain) != "" {
			result.FullchainPEM = strings.TrimRight(result.CertPEM, "\n") + "\n" + chain
		}
		return result, nil
	}
	if m.acme == nil || m.tasks == nil {
		return nil, errors.New("ACME issuer is unavailable")
	}
	routes, err := m.tasks.ResolveDNSRoutes(cfg.Domains, cfg.DNSAccountID)
	if err != nil {
		return nil, err
	}
	return m.acme.ObtainWithStoredCredentials(ctx, service.ACMERequest{
		Domains:   cfg.Domains,
		DNSRoutes: routes,
		CA:        cfg.CA,
		KeyType:   cfg.KeyType,
		Challenge: cfg.Challenge,
	})
}

func (m *Manager) renewIfNeeded(ctx context.Context) {
	if m == nil {
		return
	}
	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()
	if !cfg.Enabled || cfg.Source != SourceACME || !cfg.ACME.AutoRenew {
		return
	}
	current := m.cert.Load()
	if current == nil || current.leaf == nil {
		return
	}
	renewDays := cfg.ACME.RenewDays
	if renewDays <= 0 {
		renewDays = 30
	}
	// 短寿命证书在寿命 2/3 处续期，避免因为“提前 30 天”永远成立而每 6
	// 小时重复签发、撞上上游速率限制。已过期或已进入续期窗口时立即执行，
	// 不使用任务调度器的“至少 1 分钟后”钳制，否则 6 小时一轮的检查会错过。
	now := m.now()
	lifetime := current.leaf.NotAfter.Sub(current.leaf.NotBefore)
	if lifetime <= 0 {
		lifetime = current.leaf.NotAfter.Sub(now)
	}
	margin := time.Duration(renewDays) * 24 * time.Hour
	if margin >= lifetime {
		margin = lifetime / 3
	}
	if now.Before(current.leaf.NotAfter.Add(-margin)) {
		return
	}
	if m.acme != nil && m.acme.SecretsReady != nil && !m.acme.SecretsReady() {
		m.logger.Warn("面板 TLS 自动续期已跳过：数据库敏感数据处于锁定状态")
		return
	}
	renewCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	m.logger.Info("开始自动续期面板 TLS 证书", "domains", strings.Join(cfg.ACME.Domains, ","))
	if _, _, err := m.IssueACME(renewCtx, cfg.ACME, true); err != nil {
		m.logger.Error("面板 TLS 自动续期失败", "error", err)
	}
}

func (m *Manager) load() error {
	raw, err := m.store.GetSetting(settingKey)
	if err != nil {
		return fmt.Errorf("读取面板 TLS 配置失败: %w", err)
	}
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	plain, err := m.sealer.Decrypt(raw)
	if err != nil {
		return fmt.Errorf("解密面板 TLS 配置失败: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal([]byte(plain), &cfg); err != nil {
		return fmt.Errorf("解析面板 TLS 配置失败: %w", err)
	}
	m.cfg = cfg
	if cfg.CertPEM == "" || cfg.KeyPEM == "" {
		if cfg.Enabled {
			return errors.New("面板 TLS 已启用但缺少证书或私钥")
		}
		return nil
	}
	current, err := parseCertificate([]byte(cfg.CertPEM), []byte(cfg.KeyPEM))
	if err != nil {
		if cfg.Enabled {
			return fmt.Errorf("面板 TLS 证书无效: %w", err)
		}
		m.logger.Warn("面板 TLS 已保存的证书无效，但配置未启用", "error", err)
		return nil
	}
	m.cert.Store(current)
	if cfg.Enabled {
		if err := validateCertificateTime(current.leaf, m.now()); err != nil {
			m.logger.Warn("面板 TLS 证书当前不可用，仍将按配置启用", "error", err)
		}
	}
	return nil
}

func (m *Manager) persistLocked(cfg Config) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("编码面板 TLS 配置失败: %w", err)
	}
	sealed, err := m.sealer.Encrypt(string(raw))
	if err != nil {
		return fmt.Errorf("加密面板 TLS 配置失败: %w", err)
	}
	if err := m.store.SetSetting(settingKey, sealed); err != nil {
		return fmt.Errorf("保存面板 TLS 配置失败: %w", err)
	}
	return nil
}

// ValidateACMEConfig 规范化并校验面板证书申请参数。
func ValidateACMEConfig(cfg ACMEConfig) (ACMEConfig, error) {
	domains := util.NormalizeDomains(cfg.Domains)
	if len(domains) == 0 {
		return ACMEConfig{}, errors.New("at least one domain is required")
	}
	// 先解析 CA，私有 CA（private-ca:<id>）允许单标签域名（如 localhost）；
	// 公共 ACME CA 仍要求多标签域名。
	ca := strings.TrimSpace(cfg.CA)
	if ca == "" {
		ca = "letsencrypt"
	}
	_, privateCA := service.ParsePrivateCAValue(ca)
	for _, domain := range domains {
		if privateCA {
			if !util.ValidDNSName(domain) {
				return ACMEConfig{}, fmt.Errorf("invalid domain: %s", domain)
			}
			continue
		}
		if !util.ValidDomain(domain) {
			return ACMEConfig{}, fmt.Errorf("invalid domain: %s", domain)
		}
	}
	// 零信依赖专有客户端和 SM2 流程，不适用于面板证书。
	if strings.EqualFold(ca, "zotrus") {
		return ACMEConfig{}, errors.New("Zotrus CA is not supported for the panel certificate")
	}
	keyType := strings.ToLower(strings.TrimSpace(cfg.KeyType))
	if keyType == "" {
		keyType = "ecdsa"
	}
	switch keyType {
	case "ecdsa", "ecdsa384", "rsa2048", "rsa4096":
	default:
		return ACMEConfig{}, fmt.Errorf("unsupported key type: %s", keyType)
	}
	challenge := strings.ToLower(strings.TrimSpace(cfg.Challenge))
	if challenge == "" {
		challenge = "dns01"
	}
	if challenge != "dns01" && challenge != "dns-01" {
		return ACMEConfig{}, errors.New("panel certificate requires DNS-01 challenge")
	}
	challenge = "dns01"
	renewDays := cfg.RenewDays
	if renewDays == 0 {
		renewDays = 30
	}
	if renewDays < 1 || renewDays > 60 {
		return ACMEConfig{}, errors.New("renew_days must be between 1 and 60")
	}
	if cfg.DNSAccountID < 0 {
		return ACMEConfig{}, errors.New("dns_account_id is invalid")
	}
	return ACMEConfig{
		Domains:      domains,
		CA:           ca,
		KeyType:      keyType,
		Challenge:    challenge,
		DNSAccountID: cfg.DNSAccountID,
		AutoRenew:    cfg.AutoRenew,
		RenewDays:    renewDays,
	}, nil
}

func parseCertificate(certPEM, keyPEM []byte) (*loadedCertificate, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("证书或私钥格式不正确: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("证书链为空")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("解析证书失败: %w", err)
	}
	pair.Leaf = leaf
	return &loadedCertificate{cert: &pair, leaf: leaf}, nil
}

func validateCertificateTime(leaf *x509.Certificate, now time.Time) error {
	if leaf == nil {
		return errors.New("证书为空")
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("证书已于 %s 过期", leaf.NotAfter.Format("2006-01-02 15:04:05"))
	}
	if now.Add(5 * time.Minute).Before(leaf.NotBefore) {
		return fmt.Errorf("证书尚未生效: %s", leaf.NotBefore.Format("2006-01-02 15:04:05"))
	}
	return nil
}

func certificateInfo(leaf *x509.Certificate) CertificateInfo {
	if leaf == nil {
		return CertificateInfo{}
	}
	return CertificateInfo{
		Subject:            leaf.Subject.String(),
		Issuer:             leaf.Issuer.String(),
		DNSNames:           append([]string(nil), leaf.DNSNames...),
		NotBefore:          leaf.NotBefore,
		NotAfter:           leaf.NotAfter,
		Serial:             strings.ToUpper(leaf.SerialNumber.Text(16)),
		SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: leaf.PublicKeyAlgorithm.String(),
	}
}

// restartRequired 判断是否需要在证书更新后重建 HTTP 监听器。
// 只在 HTTPS 开关状态变化时返回 true；已处于 HTTPS 时替换证书由
// GetCertificate 动态读取，不需要断开连接。
func restartRequired(previousEnabled, nextEnabled, active bool) bool {
	return previousEnabled != nextEnabled || nextEnabled != active
}
