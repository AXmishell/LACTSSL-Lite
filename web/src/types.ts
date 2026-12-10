// 前后端共享的数据结构定义，字段与 Go 侧的 JSON 输出保持一致。

export interface User {
  id: number
  email: string
  totp_enabled: boolean
  strong_auth?: boolean
  created_at: string
  updated_at: string
}

export interface PasskeyInfo {
  id: number
  name: string
  credential_id: string
  created_at: string
  last_used_at: string | null
}

// PasskeyAvailability 表示系统中是否已注册可用的通行密钥。
export interface PasskeyAvailability {
  available: boolean
}

export interface Session {
  id: string
  ip: string
  user_agent: string
  created_at: string
  last_seen_at: string
  expires_at: string
  current: boolean
  login_ip?: string
  previous_ip?: string
  ip_switched_at?: string | null
}

export interface FieldOption {
  label: string
  value: string
}

export interface FieldCondition {
  key: string
  value?: string
  values?: string[]
}

export interface FieldDef {
  key: string
  label: string
  type: 'text' | 'password' | 'textarea' | 'number' | 'select' | 'switch'
  required?: boolean
  secret?: boolean
  placeholder?: string
  help?: string
  options?: FieldOption[]
  default?: string
  show_if?: FieldCondition
  // 动态选项来源；设置后前端会通过目标凭据接口读取可选项。
  options_source?: string
  // 允许选择多个值，值仍以逗号分隔保存。
  multiple?: boolean
}

// DeployObjectRule 声明部署对象字段语义，与后端 object_rules 保持一致。
export interface DeployObjectRule {
  field?: string
  multiple?: boolean
  fallback?: boolean
  singleton?: boolean
  kind?: 'site' | 'domain' | 'bucket' | 'panel' | string
  show_if?: FieldCondition
}

// PluginInterface 是插件清单声明的 v2 能力接口，与后端 interfaces 保持一致。
export interface PluginInterface {
  name: string
  version: string
  methods?: string[]
}

export interface ProviderDef {
  value: string
  label: string
  desc?: string
  fields: FieldDef[]
  deploy_fields?: FieldDef[]
  object_rules?: DeployObjectRule[]
  interfaces?: PluginInterface[]
  available?: boolean
  source?: 'builtin' | 'exec' | string
  deprecated?: boolean
  // credentialless 表示该类目标无需凭据，直接由部署节点保存参数（如本地文件）。
  credentialless?: boolean
}

export interface CADef {
  value: string
  label: string
  url?: string
  custom?: boolean
  eab?: boolean
  desc?: string
}

export interface ACMECA {
  id: number
  public_id: string
  name: string
  directory_url: string
  eab_required: boolean
  eab_kid: string
  eab_hmac_set: boolean
  registered?: boolean
  account_uri?: string
  created_at: string
  updated_at: string
}

export type RateLimitStatus = 'published' | 'partial' | 'unpublished'

// 公共 CA 上游公布的限速参考值，仅用于前端展示，不参与任何调度或校验。
export interface UpstreamRateLimitItem {
  scope: string
  metric: string
  limit: number
  window_seconds: number
  burst?: number
  endpoint?: string
  note_key?: string
  note?: string
}

export interface UpstreamRateLimitReference {
  status: RateLimitStatus
  source_url?: string
  source_updated?: string
  last_synced?: string
  note_key?: string
  note?: string
  items: UpstreamRateLimitItem[]
}

export interface CAConfig extends CADef {
  eab_kid: string
  eab_hmac_set: boolean
  registered?: boolean
  account_uri?: string
  is_default: boolean
  rate_limit_reference?: UpstreamRateLimitReference
}

// 管理员维护的实际限速值，仅用于界面参考，不参与限流或调度。
export type CARateLimitSource = 'manual' | 'official' | 'observed'

export interface CARateLimit {
  id: number
  ca_value: string
  scope: string
  metric: string
  endpoint: string
  limit: number
  window_seconds: number
  burst: number
  note: string
  source: CARateLimitSource | string
  created_at: string
  updated_at: string
}

export type CARateLimitInput = Omit<CARateLimit, 'id' | 'source' | 'created_at' | 'updated_at'>

export interface CARateLimitObservation {
  id: number
  ca_value: string
  scope: string
  metric: string
  endpoint: string
  limit: number
  window_seconds: number
  burst: number
  retry_after_seconds: number
  detail: string
  status: string
  observed_at: string
  created_at: string
  updated_at: string
}

export interface CARateLimitSuggestions {
  enabled: boolean
  observations: CARateLimitObservation[]
  official_missing: number
}

export type CAPoolStrategy = 'round_robin' | 'random' | 'priority'

export interface CAPoolItem {
  id?: number
  pool_id?: number
  ca_value: string
  priority: number
  weight: number
  enabled: boolean
}

export interface CAPool {
  id: number
  public_id: string
  name: string
  strategy: CAPoolStrategy
  enabled: boolean
  items: CAPoolItem[]
  created_at: string
  updated_at: string
}

export interface CAPoolSummary {
  id: number
  public_id: string
  name: string
  strategy: CAPoolStrategy
  enabled: boolean
  count: number
}

export interface PrivateCA {
  id: number
  name: string
  common_name: string
  organization: string
  country: string
  key_type: string
  source: 'generated' | 'imported' | string
  serial: string
  parent_id: number
  parent_name: string
  ca_type: 'root' | 'intermediate' | string
  path_len: number
  not_for_issuing: boolean
  cert_pem?: string
  not_before: string
  not_after: string
  created_at: string
  updated_at: string
}

export interface PrivateCAOption {
  value: string
  label: string
  ca_type?: string
  path_len?: number
  not_for_issuing?: boolean
  not_after?: string
}

export interface Meta {
  version?: string
  language?: string
  languages?: FieldOption[]
  cas?: CADef[]
  ca_pools?: CAPoolSummary[]
  private_cas?: PrivateCAOption[]
  key_types?: FieldOption[]
  dns_providers?: ProviderDef[]
  deploy_types?: ProviderDef[]
}

export interface ClientIPCandidate {
  source: 'x-forwarded-for' | 'x-real-ip' | 'remote'
  ip: string
  selected: boolean
}

export interface ClientIPChainHop {
  index: number
  ip: string
  source: 'remote' | 'x-forwarded-for' | 'x-real-ip' | string
  valid: boolean
  trusted: boolean
  selected: boolean
}

export interface Settings {
  entry?: string
  public_url?: string
  public_url_source?: 'config' | 'settings' | 'auto' | string
  public_url_editable?: boolean
  session_policy?: {
    mode: 'multi' | 'single'
    ip_policy: 'off' | 'strict' | 'guarded'
    ip_window_seconds: number
    ipv6_prefix: number
  }
  client_ip?: string
  client_ip_source?: string
  client_ip_preference?: 'auto' | 'x-forwarded-for' | 'x-real-ip' | 'remote'
  client_ip_candidates?: ClientIPCandidate[]
  client_ip_trusted_hops?: number
  client_ip_chain?: ClientIPChainHop[]
  client_ip_warnings?: string[]
  passkey_enabled?: boolean
  passkey_count?: number
  language?: string
  acme_email?: string
  acme_ca?: string
  acme_ca_pool_id?: number
  acme_key_type?: string
  acme_renew_days?: number
  smtp_host?: string
  smtp_port?: number
  smtp_username?: string
  smtp_from?: string
  smtp_ssl?: boolean
  smtp_password_set?: boolean
  notify_enabled?: boolean
  notify_to?: string
  notify_channels?: Record<string, Record<string, unknown>>
  security_notify?: SecurityNotifySettings
  notify_channel_defs?: Array<{
    id: string
    name?: string
    description?: string
    fields?: NotifyChannelField[]
  }>
}

export interface SecurityNotifySettings {
  enabled: boolean
  events: string[]
  to: string
  retention_days: number
  login: 'off' | 'new' | 'always'
  failed_login: boolean
  failed_threshold: number
  failed_window: number
  new_device_days: number
  channels: string[]
  max_per_hour: number
  last_error?: string
  last_delivered_at?: string | null
}

export interface SecurityEventView {
  id: number
  kind: string
  notify: boolean
  status?: string
  recipients: string[]
  channels: string[]
  deliveries: Record<string, string>
  attempts: number
  last_error: string
  ip: string
  user_agent: string
  detail: Record<string, string>
  created_at: string
  next_attempt_at?: string | null
  delivered_at: string | null
}

export interface TrustedCA {
  id: number
  name: string
  subject: string
  issuer: string
  serial: string
  fingerprint: string
  cert_pem: string
  not_before: string
  not_after: string
  created_at: string
}

export interface PanelTLSCertificateInfo {
  subject: string
  issuer: string
  dns_names: string[]
  not_before: string
  not_after: string
  serial: string
  signature_algorithm: string
  public_key_algorithm: string
}

export interface PanelTLSACMEConfig {
  domains: string[]
  ca: string
  key_type: string
  challenge: string
  dns_account_id: number
  auto_renew: boolean
  renew_days: number
}

export interface PanelTLSStatus {
  enabled: boolean
  active: boolean
  source: 'manual' | 'acme' | ''
  certificate?: PanelTLSCertificateInfo | null
  acme: PanelTLSACMEConfig
  updated_at?: string | null
  config_file_tls: boolean
  restarting?: boolean
}

export interface DNSAccount {
  id: number
  name: string
  provider: string
  config: Record<string, string>
  remark: string
  verify_status: VerifyStatus | ''
  verify_message: string
  verify_mode: string
  verified_at: string | null
  created_at: string
  updated_at: string
}

export interface DNSZoneBinding {
  id: number
  dns_account_id: number
  zone: string
  match_mode: 'suffix' | 'exact'
  priority: number
  source: 'manual' | 'verify' | 'import'
  enabled: boolean
  created_at: string
  updated_at: string
}

export interface DNSRoute {
  domain: string
  zone?: string
  dns_account_id: number
  match_mode?: string
  priority?: number
  resolved_by?: string
}

export interface DNSResolveResult {
  account_id: number
  account_name: string
  account_ids?: number[]
  zone: string
  resolved_by: string
  routes?: DNSRoute[]
  matches: Array<{
    domain: string
    zone: string
    account_id: number
    match_mode: string
    priority: number
  }>
}

export interface DeployAccount {
  id: number
  name: string
  type: string
  config: Record<string, string>
  remark: string
  verify_status: VerifyStatus | ''
  verify_message: string
  verify_mode: string
  verified_at: string | null
  created_at: string
  updated_at: string
}

export type VerifyStatus = 'ok' | 'failed' | 'unsupported'

export interface VerifyCheck {
  key: string
  status: 'ok' | 'failed' | 'unsupported' | 'skipped' | 'error'
  message?: string
}

export interface VerifyResult {
  ok: boolean
  mode: string
  checks: VerifyCheck[]
  message?: string
  verified_at: string
}

export type Account = DNSAccount | DeployAccount

export interface PluginFile {
  kind: 'dns' | 'deploy' | 'notify'
  file: string
  name?: string
  size: number
  modified?: string
  source: 'repo' | 'manual'
  id?: string
  version?: string
  enabled: boolean
  items: string[]
  index_revision?: number
  index_digest?: string
  entry_digest?: string
}

// PluginItem 是插件提供的可启用条目（服务商、部署目标或通知渠道）的公共视图。
export interface PluginItem {
  id: string
  name?: string
  script?: string
  source?: string
  version?: string
  enabled: boolean
  // file_enabled=false 表示所属 Lua 插件脚本文件已停用，条目不可单独启用。
  file_enabled?: boolean
}

// PluginGroup 把同一个 Lua 插件脚本文件提供的条目聚合成一行。
// file 缺失表示条目找不到对应的插件文件（例如文件被删除或目录不可读）。
export interface PluginGroup {
  key: string
  file?: PluginFile
  items: PluginItem[]
}

export interface DeployPluginStatus {
  enabled: boolean
  dir: string
  scripts: number
  deployers: Array<{ id: string; name?: string; description?: string; version?: string; script?: string; source?: string; enabled: boolean; file_enabled?: boolean }>
  files?: PluginFile[]
  errors?: string[]
  skipped?: string[]
  disabled?: string[]
  disabled_files?: string[]
  limits: { memory_limit_mb: number; timeout_seconds: number; max_output_kb: number }
}

export interface NotifyChannelField {
  key: string
  label?: string
  label_key?: string
  type?: 'text' | 'password' | 'textarea' | 'number' | 'select' | 'switch'
  required?: boolean
  secret?: boolean
  placeholder?: string
  help?: string
  default?: string
  options?: Array<{ value: string; label?: string; label_key?: string }>
}

export interface NotifyPluginChannel {
  source?: string
  id: string
  name?: string
  description?: string
  fields?: NotifyChannelField[]
  version?: string
  script?: string
  enabled: boolean
  file_enabled?: boolean
}

export interface NotifyPluginStatus {
  enabled: boolean
  dir: string
  scripts: number
  channels: NotifyPluginChannel[]
  files?: PluginFile[]
  errors?: string[]
  skipped?: string[]
  disabled?: string[]
  disabled_files?: string[]
  limits: { memory_limit_mb: number; timeout_seconds: number; max_output_kb: number }
}

export interface PluginProvider {
  id: string
  name?: string
  description?: string
  script?: string
  source?: string
  version?: string
  enabled: boolean
  file_enabled?: boolean
}

export interface PluginStatus {
  enabled: boolean
  dir: string
  scripts: number
  providers: PluginProvider[]
  files?: PluginFile[]
  errors?: string[]
  skipped?: string[]
  disabled_files?: string[]
  limits: { memory_limit_mb: number; timeout_seconds: number; max_output_kb: number }
  deploy?: DeployPluginStatus
  notify?: NotifyPluginStatus
}

export interface PluginUploadItem {
  kind: 'dns' | 'deploy' | 'notify'
  plugin_id: string
  dir?: string
  file: string
  name?: string
  version?: string
  sha256?: string
  items: string[]
}

export interface PluginUploadResult {
  // ZIP 上传返回 plugins 列表；单插件包同时返回顶层 kind/items 兼容字段。
  kind?: 'dns' | 'deploy' | 'notify'
  file: string
  name?: string
  version?: string
  sha256?: string
  items?: string[]
  plugins?: PluginUploadItem[]
  installed?: number
  errors?: string[]
  message?: string
}

// PluginRepoEntry 是插件仓库索引中的单个插件条目。
// 索引只包含 Lua 哈希；配套文件不参与哈希校验。
export interface PluginRepoEntry {
  kind: 'dns' | 'deploy' | 'notify'
  id: string
  version: string
  name?: string
  path: string
  lua: string
  sha256: string
  installed: boolean
  installed_version?: string
  update_available: boolean
}

// PluginRepositoryStatus 是插件仓库设置与索引内容的快照。
export interface PluginRepositoryStatus {
  index_url: string
  index_sha256: string
  default_index_sha256: string
  download_urls: string[]
  schema: number
  plugins: PluginRepoEntry[]
}

// PluginRepoInstallResult 是从仓库安装插件后的结果。
export interface PluginRepoInstallResult {
  kind: string
  id: string
  file: string
  version?: string
  sha256?: string
  items?: string[]
  errors?: string[]
  message?: string
  hash_verified?: boolean
  verified_files?: string[]
}

export type PipelineNodeType = 'apply' | 'deploy' | 'notify'
export type NotifyOn = 'always' | 'success' | 'failure'

// 申请节点保存签发参数；部署与通知节点各自只使用下面的一组字段。
export interface ApplyNodeConfig {
  domains?: string[]
  dns_account_id?: number
  ca?: string
  ca_pool_id?: number
  key_type?: string
  no_key_storage?: boolean
  auto_renew?: boolean
  renew_days?: number
}

export interface DeployNodeConfig {
  // local 直连节点使用 deploy_type='local' + deploy_account_id=0；
  // 凭据型节点使用 deploy_account_id>0，deploy_type 为空。
  deploy_type?: string
  deploy_account_id?: number
  deploy_config?: Record<string, string>
}

export interface NotifyNodeConfig {
  notify_channel?: string
  notify_channels?: string[]
  notify_on?: NotifyOn
  subject?: string
}

// 三类节点共用同一个可选字段集合，具体节点按 type 使用其中一部分。
export interface PipelineConfig extends ApplyNodeConfig, DeployNodeConfig, NotifyNodeConfig {}

export interface PipelineNode {
  id: string
  type: PipelineNodeType
  name: string
  enabled: boolean
  config: PipelineConfig
}

export type FlowMode = 'standard' | 'target_beta' | 'target_http01'
export type ChallengeType = 'dns01' | 'http01'
export type CertStrategy = 'smart' | 'per_site' | 'per_base_domain' | 'single' | 'per_source' | 'wildcard' | 'custom'
export type SiteSelectionMode = 'all' | 'selected' | 'smart'
export type TargetSiteStatus = 'ready' | 'covered' | 'duplicate' | 'invalid' | 'skipped'

export interface TargetSource {
  deploy_account_id: number
  deploy_config: Record<string, string>
}

export interface SiteSelection {
  mode: SiteSelectionMode
  keys?: string[]
  include_domains?: string[]
  exclude_domains?: string[]
}

export interface CertPolicy {
  strategy: CertStrategy
  max_domains_per_cert?: number
  extra_domains?: Record<string, string[]>
}

export interface CertGroupOverride {
  key: string
  label?: string
  domains?: string[]
  sites?: string[]
}

export interface TargetFlowResult {
  discovered_at: string
  site_count: number
  group_count: number
  cert_count: number
  deployed_count: number
  failed_count: number
  warnings?: string[]
}

export interface Http01Config {
  keep_challenge?: boolean
  retention_days?: number
  probe_before_submit?: boolean
}

export interface TargetFlowConfig {
  sources: TargetSource[]
  selection: SiteSelection
  policy: CertPolicy
  // 按目标站点 key（accountID|identifier）手动补充的域名，合并到站点读取结果。
  site_domains?: Record<string, string[]>
  group_overrides?: CertGroupOverride[]
  last_result?: TargetFlowResult | null
  challenge?: ChallengeType
  http01?: Http01Config
}

export interface TargetFlowSummary {
  site_count: number
  group_count: number
  cert_count: number
}

export interface TargetSite {
  key: string
  account_id: number
  account_name?: string
  account_type?: string
  value: string
  name?: string
  domains: string[]
  // 公共 CA 不接受、仅用于界面展示的域名（如 IP），不会进入证书组。
  excluded_domains?: string[]
  selected: boolean
  status: TargetSiteStatus
  warnings?: string[]
  site_field?: string
  multiple_values?: boolean
  // 部署对象类型（site/domain/bucket/panel），用于文案与判断。
  kind?: string
}

export interface CertGroup {
  key: string
  label: string
  domains: string[]
  sites: TargetSite[]
  warnings?: string[]
  reuse_cert_id?: number
}

export interface StrategyRecommendation {
  strategy: CertStrategy
  reasons?: string[]
  warnings?: string[]
}

export interface TargetFlowPreview {
  discovered_at: string
  sites: TargetSite[]
  groups: CertGroup[]
  recommendation: StrategyRecommendation
  warnings?: string[]
  summary: TargetFlowSummary
}

export type TargetFlowNodeKind = 'source' | 'site' | 'group' | 'plan'

export interface TargetFlowNodeSelection {
  kind: TargetFlowNodeKind
  id: string
}

export interface TargetFlowGraphSummary {
  siteCount: number
  selectedCount: number
  groupCount: number
  orderCount: number
  reuseCount: number
  riskCount: number
}

export interface Task {
  id: number
  name: string
  domains: string[]
  challenge: string
  dns_account_id: number
  dns_routes?: DNSRoute[]
  ca: string
  ca_pool_id: number
  key_type: string
  no_key_storage: boolean
  auto_renew: boolean
  renew_days: number
  deploy_ids: number[]
  pipeline: PipelineNode[]
  flow_mode?: FlowMode
  target_flow?: TargetFlowConfig
  target_flow_summary?: TargetFlowSummary
  enabled: boolean
  status: string
  message: string
  last_run_at: string | null
  next_run_at: string | null
  cert_id: number
  created_at: string
  updated_at: string
}

export type CaMode = 'single' | 'pool'

// 任务表单在创建/编辑弹窗内部使用；dns_routes 是自动匹配结果的快照。
export interface TaskFormState {
  name: string
  domainsText: string
  dns_account_id: number | null
  dns_routes: DNSRoute[]
  ca_mode: CaMode
  ca: string
  ca_pool_id: number | null
  key_type: string
  no_key_storage: boolean
  auto_renew: boolean
  renew_days: number
  enabled: boolean
  pipeline: PipelineNode[]
  flow_mode: FlowMode
  target_flow: TargetFlowConfig
}

// 创建/更新任务的请求体；与 Go 侧 taskPayload 的 JSON 字段保持一致。
export interface TaskPayload {
  name: string
  domains: string[]
  challenge: string
  dns_account_id: number
  dns_routes?: DNSRoute[]
  ca: string
  ca_pool_id: number
  key_type: string
  no_key_storage: boolean
  auto_renew: boolean
  renew_days: number
  deploy_ids: number[]
  pipeline: PipelineNode[]
  flow_mode: FlowMode
  target_flow?: TargetFlowConfig
  enabled: boolean
}

export interface ZotrusChallenge {
  domain: string
  authorization_url: string
  challenge_url: string
  token: string
  token_path: string
  token_type: string
  record_name: string
  record_type: string
  record_value: string
  status: string
  error?: string
}

export interface ZotrusOrder {
  id: number
  task_id: number
  domains: string[]
  key_type: string
  order_url: string
  account_uri?: string
  finalize_url: string
  certificate_url: string
  challenges: ZotrusChallenge[]
  status: string
  error: string
  created_at: string
  updated_at: string
}

// CertificateBundle 是零信 SM2 双证书随附的签名与加密证书包。
export interface CertificateBundle {
  cert_id: number
  bundle_type: string
  sm2_sign_cert_pem: string
  sm2_sign_fullchain_pem: string
  sm2_sign_key_available: boolean
  sm2_enc_cert_pem: string
  sm2_enc_fullchain_pem: string
  sm2_enc_key_available: boolean
  created_at: string
}

export interface Certificate {
  id: number
  task_id: number
  domains: string[]
  primary_domain: string
  issuer: string
  ca: string
  source?: string
  key_available?: boolean
  cert_pem: string
  fullchain_pem: string
  serial: string
  not_before: string
  not_after: string
  status: string
  revoked_at?: string
  created_at: string
  // has_sm2 表示该证书同时带有零信 SM2 签名/加密证书包。
  has_sm2?: boolean
  sm2_bundle?: CertificateBundle
}

export interface ChainItem {
  subject: string
  issuer: string
  is_ca: boolean
  not_before: string
  not_after: string
  signature_algorithm: string
  public_key: string
  serial_number: string
}

export interface CertificateAnalysis {
  subject: string
  issuer: string
  serial: string
  signature_algorithm: string
  public_key_algorithm: string
  key_bits: number
  not_before: string
  not_after: string
  days_left: number
  dns_names: string[]
  is_wildcard: boolean
  chain: ChainItem[]
  issues: string[]
  level: string
  score: number
  validity_days: number
  // 兼容后端在 SM2 分析结果中附加的算法标识。
  key_type?: string
  algorithm?: string
}

export interface DeployRecord {
  id: number
  cert_id: number
  deploy_account_id: number
  account_name: string
  task_id: number
  status: string
  message: string
  created_at: string
}

export interface Monitor {
  id: number
  name: string
  target: string
  interval_hours: number
  enabled: boolean
  status: string
  message: string
  expires_at: string | null
  issuer: string
  allow_internal: boolean
  last_check_at: string | null
  next_check_at: string | null
  created_at: string
}

// 监控详情返回的 TLS 连接快照；字段来自最近一次成功检测。
export interface MonitorConnectionInfo {
  tls_version: string
  cipher_suite: string
  alpn: string
  remote_addr: string
  server_name: string
  snapshot_at: string
}

// 监控详情中的信任校验结果，分别记录证书链与主机名是否通过。
export interface MonitorTrustInfo {
  chain_checked: boolean
  chain_ok: boolean
  chain_error: string
  hostname_ok: boolean
  hostname_error: string
}

// MonitorDetail 是监控项详情接口的完整响应；certificate 可能为空表示尚未成功采集。
export interface MonitorDetail {
  monitor: Monitor
  certificate: CertificateAnalysis | null
  connection: MonitorConnectionInfo
  trust: MonitorTrustInfo
  stale: boolean
  fullchain_pem: string
}

export interface LogEntry {
  id: number
  source: string
  ref_id: number
  level: string
  message: string
  created_at: string
}

export interface ExpiryBucket {
  label: string
  count: number
}

export interface TrendPoint {
  date: string
  count: number
}

export interface Dashboard {
  cert_total: number
  cert_expiring: number
  cert_expired: number
  task_total: number
  task_enabled: number
  monitor_total: number
  monitor_issue: number
  deploy_total: number
  success_rate: number
  expiry_buckets: ExpiryBucket[]
  trend: TrendPoint[]
  recent_tasks: Task[]
  recent_certs: Certificate[]
  recent_logs: LogEntry[]
  server_time: string
  server_timezone: string
  server_utc_offset: number
}

// 会话令牌通过 HttpOnly Cookie 下发，响应体只返回用户信息。
export interface AuthResult {
  user: User
  // 初始化或恢复加密后一次性返回的恢复密钥，只在当前页面内存中展示。
  recovery_key?: string
  // 兼容后端在登录响应中直接携带锁定状态的场景。
  locked?: boolean
  // 登录成功但数据库仍锁定，前端需要先进入解锁页。
  unlock_required?: boolean
}

// CryptoStatus 是数据库加密服务的公共状态，未登录也可读取。
export interface CryptoStatus {
  initialized: boolean
  unlocked: boolean
  locked: boolean
  recovery_key_set: boolean
  key_id?: string
}

export interface MessageResult {
  message?: string
  entry?: string
  restarting?: boolean
}

export interface TaskBatchResult {
  started?: number
  stopped?: number
  skipped?: number
  updated?: number
  skipped_ids?: number[]
  message?: string
}

export interface BackupInfo {
  database_size: number
  config_size: number
  config_included: boolean
  pending_restore: boolean
  last_backup_at: string | null
}

export interface DatabaseStats {
  file_size: number
  wal_size: number
  shm_size: number
  page_size: number
  page_count: number
  freelist_count: number
  live_bytes: number
  free_bytes: number
  auto_vacuum: number
  journal_mode: string
  backup_limit_bytes: number
}

export interface DatabaseVacuumResult {
  before_bytes: number
  after_bytes: number
  freed_bytes: number
  wal_size: number
  shm_size: number
  duration_ms: number
  stats?: DatabaseStats
}

export interface TOTPSetup {
  secret: string
  url: string
}

export interface LogPage {
  items: LogEntry[]
  total: number
}

export interface SystemLogEntry {
  id: number
  level: string
  component: string
  message: string
  fields?: Record<string, unknown> | null
  created_at: string
}

export interface SystemLogPage {
  items: SystemLogEntry[]
  total: number
  page: number
  size: number
  components: string[]
  retention_days: number
  enabled: boolean
}

export interface DeployResult {
  success: boolean
  name: string
  message: string
  certificate_id?: number
  domain?: string
  site?: string
  status?: 'deployed' | 'skipped' | 'conflict' | 'failed'
}

export interface DeployResponse {
  results: DeployResult[]
  summary?: {
    deployed: number
    skipped: number
    conflict: number
    failed: number
  }
}

export interface SetupStatus {
  initialized: boolean
  encryption_initialized?: boolean
  encryption_locked?: boolean
  recovery_key_set?: boolean
}

export interface ApiError extends Error {
  data?: unknown
  status?: number
  totpRequired?: boolean
  passkeyRequired?: boolean
  reauthRequired?: boolean
  // 数据库处于锁定状态（HTTP 423），应引导到 /unlock 而不是 /login。
  locked?: boolean
  unlockRequired?: boolean
}


