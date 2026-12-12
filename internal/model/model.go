// Package model 定义数据库实体与接口返回结构。
package model

import "time"

// User 是系统唯一的个人账户。
type User struct {
	ID           int64  `json:"id"`
	Email        string `json:"email"`
	PasswordHash string `json:"-"`
	TOTPSecret   string `json:"-"`
	TOTPEnabled  bool   `json:"totp_enabled"`
	TokenVersion int    `json:"-"`
	// StrongAuth 表示当前请求的会话已通过通行密钥登录。
	// 仅用于接口返回，不落库到用户表。
	StrongAuth bool      `json:"strong_auth,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Passkey 保存一个通行密钥（WebAuthn 凭据）。
// Credential 是 webauthn.Credential 的 JSON 序列化结果，包含公钥、计数器等非敏感信息。
type Passkey struct {
	ID           int64      `json:"id"`
	UserID       int64      `json:"-"`
	Name         string     `json:"name"`
	CredentialID string     `json:"credential_id"`
	Credential   string     `json:"-"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at"`
}

// Session 是一次登录对应的服务端会话记录。
// ID 与 JWT 的 jti 对应，撤销后该令牌立即失效。
type Session struct {
	ID     string `json:"id"`
	UserID int64  `json:"-"`
	// IP 是会话当前有效 IP。guarded 策略切换后更新，strict 下始终等于登录 IP。
	IP string `json:"ip"`
	// LoginIP 始终保留登录时使用的 IP，便于审计与策略回显。
	LoginIP string `json:"login_ip"`
	// PreviousIP / IPSwitchedAt 用于 guarded 策略的并发窗口检测。
	PreviousIP   string     `json:"previous_ip,omitempty"`
	IPSwitchedAt *time.Time `json:"ip_switched_at,omitempty"`
	// RevokedReason 记录撤销原因，用于区分普通失效与被策略强制退出。
	RevokedReason string `json:"revoked_reason,omitempty"`
	UserAgent     string `json:"user_agent"`
	StrongAuth    bool   `json:"-"`
	// ReauthUntil 是本次会话最近一次敏感操作再认证的有效期。
	// 为空或已过期时，敏感操作需要重新验证密码/TOTP。
	ReauthUntil *time.Time `json:"-"`
	CreatedAt   time.Time  `json:"created_at"`
	LastSeenAt  time.Time  `json:"last_seen_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"-"`
	Current     bool       `json:"current"`
}

// DNSAccount 保存 DNS 服务商凭据，Config 在落库前会加密。
type DNSAccount struct {
	ID       int64             `json:"id"`
	Name     string            `json:"name"`
	Provider string            `json:"provider"`
	Config   map[string]string `json:"config"`
	Remark   string            `json:"remark"`
	// 以下字段记录最近一次可用性验证结果，仅用于展示与预检，不参与签发。
	VerifyStatus  string     `json:"verify_status"`
	VerifyMessage string     `json:"verify_message"`
	VerifyMode    string     `json:"verify_mode"`
	VerifiedAt    *time.Time `json:"verified_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// DNSZoneBinding 声明一个 DNS 账户负责管理的域名后缀或精确域名。
// 服务端据此把 Task 中的域名解析到唯一 DNS 账户，避免调用方猜 ID。
type DNSZoneBinding struct {
	ID           int64 `json:"id"`
	DNSAccountID int64 `json:"dns_account_id"`
	// Zone 是规范化后的域名：小写、无尾点、不含通配符。
	Zone string `json:"zone"`
	// MatchMode 为 suffix 时覆盖该 zone 及其子域；exact 时只匹配该域名。
	MatchMode string `json:"match_mode"`
	// Priority 在 zone 长度相同时决定优先级，数值越大越优先。
	Priority int `json:"priority"`
	// Source 记录绑定来源：manual、verify（探测回填）或 import。
	Source    string    `json:"source"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// PrivateCA 是本地生成或导入的私有证书颁发机构。
// KeyPEM 不会通过列表接口返回，仅用于下载。
type PrivateCA struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	CommonName   string `json:"common_name"`
	Organization string `json:"organization"`
	Country      string `json:"country"`
	KeyType      string `json:"key_type"`
	Source       string `json:"source"`
	Serial       string `json:"serial"`
	ParentID     int64  `json:"parent_id"`
	ParentName   string `json:"parent_name"`
	CAType       string `json:"ca_type"`
	PathLen      int    `json:"path_len"`
	// NotForIssuing 表示该 CA 仅作为信任锚，不用于签发 SSL 证书；
	// 它仍然可以作为上级 CA 签发中间 CA。
	NotForIssuing bool      `json:"not_for_issuing"`
	CertPEM       string    `json:"cert_pem,omitempty"`
	KeyPEM        string    `json:"-"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	CRLNumber     int64     `json:"-"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// TrustedCA 是导入到系统 TLS 信任链的 CA 公钥证书。
// 仅保存公钥证书，不包含私钥；用于校验证书监控、通知与目标凭据插件访问的内部 HTTPS 服务。
type TrustedCA struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint"`
	CertPEM     string    `json:"cert_pem"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	CreatedAt   time.Time `json:"created_at"`
}

// DeployAccount 保存证书目标凭据的认证与连接信息。
// 证书路径、站点、域名等部署参数保存在任务流程的部署节点中。
type DeployAccount struct {
	ID     int64             `json:"id"`
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Config map[string]string `json:"config"`
	Remark string            `json:"remark"`
	// 以下字段记录最近一次可用性验证结果，仅用于展示与预检，不参与部署。
	VerifyStatus  string     `json:"verify_status"`
	VerifyMessage string     `json:"verify_message"`
	VerifyMode    string     `json:"verify_mode"`
	VerifiedAt    *time.Time `json:"verified_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// Task 表示一个证书申请/续期任务。
type Task struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Domains      []string `json:"domains"`
	Challenge    string   `json:"challenge"`
	DNSAccountID int64    `json:"dns_account_id"`
	// DNSRoutes 是申请时按域名解析出的 DNS 账户快照。
	// 单账户任务可以只依赖 DNSAccountID；跨账户任务使用该字段。
	DNSRoutes []DNSRoute `json:"dns_routes,omitempty"`
	CA        string     `json:"ca"`
	CAPoolID  int64      `json:"ca_pool_id"`
	KeyType   string     `json:"key_type"`
	// NoKeyStorage 表示任务签发后不保存证书私钥；私钥仅在本次执行期间驻留内存。
	NoKeyStorage bool           `json:"no_key_storage"`
	AutoRenew    bool           `json:"auto_renew"`
	RenewDays    int            `json:"renew_days"`
	DeployIDs    []int64        `json:"deploy_ids"`
	Pipeline     []PipelineNode `json:"pipeline"`
	// FlowMode 为空时按普通流程处理，兼容旧任务与旧客户端。
	FlowMode   string           `json:"flow_mode,omitempty"`
	TargetFlow TargetFlowConfig `json:"target_flow,omitempty"`
	// TargetFlowSummary 是接口层按最近一次执行结果填充的展示字段，不落库。
	TargetFlowSummary *TargetFlowSummary `json:"target_flow_summary,omitempty"`
	Enabled           bool               `json:"enabled"`
	Status            string             `json:"status"`
	Message           string             `json:"message"`
	LastRunAt         *time.Time         `json:"last_run_at"`
	NextRunAt         *time.Time         `json:"next_run_at"`
	CertID            int64              `json:"cert_id"`
	CreatedAt         time.Time          `json:"created_at"`
	UpdatedAt         time.Time          `json:"updated_at"`
}

// Certificate 保存签发得到的证书内容。
type Certificate struct {
	ID            int64    `json:"id"`
	TaskID        int64    `json:"task_id"`
	Domains       []string `json:"domains"`
	PrimaryDomain string   `json:"primary_domain"`
	Issuer        string   `json:"issuer"`
	CA            string   `json:"ca"`
	Source        string   `json:"source"`
	PrivateCAID   int64    `json:"private_ca_id,omitempty"`
	// KeyAvailable 表示服务端是否保存了证书私钥。
	// ACME Server 等未保存私钥的证书据此隐藏私钥下载入口。
	KeyAvailable bool       `json:"key_available"`
	CertPEM      string     `json:"cert_pem"`
	KeyPEM       string     `json:"-"`
	FullchainPEM string     `json:"fullchain_pem"`
	Serial       string     `json:"serial"`
	NotBefore    time.Time  `json:"not_before"`
	NotAfter     time.Time  `json:"not_after"`
	Status       string     `json:"status"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason int        `json:"revoke_reason,omitempty"`
	// HasSM2 表示该证书存在 SM2 双证书包（签名/加密证书）。
	HasSM2    bool               `json:"has_sm2"`
	SM2Bundle *CertificateBundle `json:"sm2_bundle,omitempty"`
	CreatedAt time.Time          `json:"created_at"`
}

// CertificateBundle 保存一次 SM2 双证书申请产生的附加证书。
// 主 certificates 行保存 ECC 证书；本结构保存 SM2 签名与加密证书。
type CertificateBundle struct {
	CertID              int64     `json:"cert_id"`
	BundleType          string    `json:"bundle_type"`
	SM2SignCertPEM      string    `json:"sm2_sign_cert_pem"`
	SM2SignKeyPEM       string    `json:"-"`
	SM2SignFullchainPEM string    `json:"sm2_sign_fullchain_pem"`
	SM2SignKeyAvailable bool      `json:"sm2_sign_key_available"`
	SM2EncCertPEM       string    `json:"sm2_enc_cert_pem"`
	SM2EncKeyPEM        string    `json:"-"`
	SM2EncFullchainPEM  string    `json:"sm2_enc_fullchain_pem"`
	SM2EncKeyAvailable  bool      `json:"sm2_enc_key_available"`
	CreatedAt           time.Time `json:"created_at"`
}

// DeployRecord 记录一次部署结果。
type DeployRecord struct {
	ID              int64     `json:"id"`
	CertID          int64     `json:"cert_id"`
	DeployAccountID int64     `json:"deploy_account_id"`
	AccountName     string    `json:"account_name"`
	TaskID          int64     `json:"task_id"`
	Status          string    `json:"status"`
	Message         string    `json:"message"`
	CreatedAt       time.Time `json:"created_at"`
}

// Monitor 表示一个外部站点证书监控项。
type Monitor struct {
	ID           int64      `json:"id"`
	Name         string     `json:"name"`
	Target       string     `json:"target"`
	IntervalHour int        `json:"interval_hours"`
	Enabled      bool       `json:"enabled"`
	Status       string     `json:"status"`
	Message      string     `json:"message"`
	ExpiresAt    *time.Time `json:"expires_at"`
	Issuer       string     `json:"issuer"`
	// AllowInternal 表示该监控项由具备内网监控权限的调用方创建/更新，
	// 允许在拨号阶段连接到私网/回环地址。
	AllowInternal bool       `json:"allow_internal"`
	LastCheckAt   *time.Time `json:"last_check_at"`
	NextCheckAt   *time.Time `json:"next_check_at"`
	CreatedAt     time.Time  `json:"created_at"`

	// CertPEM / CertMeta 保存最近一次成功完成 TLS 握手的证书快照，
	// 仅在详情接口读取，列表接口不加载，避免大字段拖慢列表查询。
	CertPEM  string `json:"-"`
	CertMeta string `json:"-"`
}

// MonitorCertMeta 是监控快照中与证书内容无关的连接/信任元数据。
// 这些值以 JSON 文本存入 monitors.cert_meta，供「证书详情」展示。
type MonitorCertMeta struct {
	TLSVersion    string    `json:"tls_version"`
	CipherSuite   string    `json:"cipher_suite"`
	ALPN          string    `json:"alpn"`
	RemoteAddr    string    `json:"remote_addr"`
	ServerName    string    `json:"server_name"`
	ChainChecked  bool      `json:"chain_checked"`
	ChainOK       bool      `json:"chain_ok"`
	ChainError    string    `json:"chain_error"`
	HostnameOK    bool      `json:"hostname_ok"`
	HostnameError string    `json:"hostname_error"`
	SnapshotAt    time.Time `json:"snapshot_at"`
}

// 日志分类。operation 是用户操作日志，runtime 是运行日志。
// 两类日志共用 logs 表，通过 category 区分，保留策略与清空操作按分类隔离。
const (
	LogCategoryOperation = "operation"
	LogCategoryRuntime   = "runtime"
)

// 运行日志种类。runtime 下再按 kind 区分后台执行记录与进程日志。
const (
	LogKindExecution = "execution"
	LogKindProcess   = "process"
)

// LogEntry 是统一的日志记录。业务日志与运行日志都落入 logs 表：
//   - 用户操作：Category=operation，Source 为业务来源，Message 是 i18n 信封，
//     IP 记录触发操作的客户端地址；
//   - 后台执行：Category=runtime 且 Kind=execution，Source 为 task/deploy 等来源；
//   - 进程日志：Category=runtime 且 Kind=process，Source 为组件名，Fields 是结构化字段 JSON。
type LogEntry struct {
	ID       int64  `json:"id"`
	Category string `json:"category,omitempty"`
	// Kind 在 operation 下为空，在 runtime 下为 execution 或 process。
	Kind      string `json:"kind,omitempty"`
	Source    string `json:"source"`
	RefType   string `json:"ref_type,omitempty"`
	RefID     int64  `json:"ref_id"`
	Level     string `json:"level"`
	Message   string `json:"message"`
	Fields    string `json:"-"`
	RequestID string `json:"request_id,omitempty"`
	IP        string `json:"ip,omitempty"`
	ActorType string `json:"actor_type,omitempty"`
	ActorID   int64  `json:"actor_id"`
	// ActorLabel 是读取时按 actor_id 关联账户得到的邮箱，不落库。
	ActorLabel string    `json:"actor_label,omitempty"`
	Action     string    `json:"action,omitempty"`
	Result     string    `json:"result,omitempty"`
	TraceID    string    `json:"trace_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// SystemLogEntry 是系统日志，包含后台执行记录与进程日志。
// Fields 是附加字段的 JSON 文本，接口层解析后返回给前端。
type SystemLogEntry struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind,omitempty"`
	Level     string `json:"level"`
	Component string `json:"component"`
	Message   string `json:"message"`
	Fields    string `json:"-"`
	// RefType/RefID 从 Fields 中的 task_id、monitor_id、cert_id 提取，
	// 便于任务详情和运行日志按对象关联；不直接暴露给旧接口。
	RefType   string    `json:"-"`
	RefID     int64     `json:"-"`
	RequestID string    `json:"-"`
	Action    string    `json:"action,omitempty"`
	Result    string    `json:"result,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Dashboard 是首页统计数据。
type Dashboard struct {
	CertTotal     int64         `json:"cert_total"`
	CertExpiring  int64         `json:"cert_expiring"`
	CertExpired   int64         `json:"cert_expired"`
	TaskTotal     int64         `json:"task_total"`
	TaskEnabled   int64         `json:"task_enabled"`
	MonitorTotal  int64         `json:"monitor_total"`
	MonitorIssue  int64         `json:"monitor_issue"`
	DeployTotal   int64         `json:"deploy_total"`
	SuccessRate   float64       `json:"success_rate"`
	ExpiryBuckets []Bucket      `json:"expiry_buckets"`
	Trend         []TrendPoint  `json:"trend"`
	RecentTasks   []Task        `json:"recent_tasks"`
	RecentCerts   []Certificate `json:"recent_certs"`
	RecentLogs    []LogEntry    `json:"recent_logs"`
	// ServerTime 由接口在响应前填充，供仪表盘显示 LACTSSL-Lite 系统时间。
	ServerTime          time.Time `json:"server_time"`
	ServerTimezone      string    `json:"server_timezone"`
	ServerOffsetSeconds int       `json:"server_utc_offset"`
}

// Bucket 表示到期时间分布。
type Bucket struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// TrendPoint 表示每日签发数量。
type TrendPoint struct {
	Date  string `json:"date"`
	Count int64  `json:"count"`
}
