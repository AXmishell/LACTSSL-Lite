package dnsplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	dnsprovider "lactssl/internal/acme/client"
	hostcommon "lactssl/internal/plugin/internal/host/common"
	pluginproto "lactssl/internal/plugin/internal/proto"
	"lactssl/internal/plugin/internal/runtime/discovery"
	pluginexec "lactssl/internal/plugin/internal/runtime/exec"
	contract "lactssl/internal/plugin/sdk/contract"
)

const (
	protocolVersion = "v1"
	manifestLimit   = 1 << 20 // 1 MB
)

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	keyPattern    = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	localePattern = regexp.MustCompile(`^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$`)
	fieldTypes    = map[string]bool{"": true, "text": true, "password": true, "textarea": true, "number": true, "select": true, "switch": true}
	maxProviders  = 512
	maxFields     = 64
	maxLocales    = 32
	maxAliases    = 64
)

// ExternalProvider 是由 Lua 插件脚本提供的服务商元数据。
type ExternalProvider struct {
	ID              string            `json:"id"`
	Name            string            `json:"name,omitempty"`
	NameI18n        map[string]string `json:"name_i18n,omitempty"`
	Description     string            `json:"description,omitempty"`
	DescriptionI18n map[string]string `json:"description_i18n,omitempty"`
	Aliases         []string          `json:"aliases,omitempty"`
	Fields          []ManifestField   `json:"fields,omitempty"`
	Script          string            `json:"script"`
	Version         string            `json:"version,omitempty"`
	// Interfaces 是该插件清单声明的 v2 能力接口。
	Interfaces []contract.InterfaceRef `json:"interfaces,omitempty"`
	// Enabled 表示该服务商已在管理界面启用并注册到运行时。
	Enabled bool `json:"enabled"`
	// FileEnabled 表示该服务商所属的插件脚本未被管理员停用。
	// 脚本停用时条目仍会以元数据形式展示，但不能启用。
	FileEnabled bool `json:"file_enabled"`
	// Source 是服务商来源：builtin 或 lua。
	Source string `json:"source,omitempty"`
}

var externalState = struct {
	sync.RWMutex
	providers map[string]ExternalProvider
	scripts   int
	dir       string
}{
	providers: make(map[string]ExternalProvider),
}

// discoverMu 串行化重扫，避免两次扫描交错替换注册表。
var discoverMu sync.Mutex

// manifestCache 按文件摘要缓存 manifest 探测结果，避免每次重扫都启动一次
// 主程序的 __lua_run 子进程（DNS 目录常有数百个 Lua 脚本）。
var manifestCache = hostcommon.NewManifestCache[Manifest](hostcommon.DefaultManifestCacheSize)

// Discover 扫描插件目录并重建外部插件注册表。
// 目录不存在时视为未安装插件，不返回错误。
func Discover(cfg DiscoverConfig) DiscoverResult {
	discoverMu.Lock()
	defer discoverMu.Unlock()

	cfg = cfg.normalized()
	result := DiscoverResult{Dir: cfg.Dir}
	externalState.Lock()
	externalState.providers = make(map[string]ExternalProvider)
	externalState.scripts = 0
	externalState.dir = cfg.Dir
	externalState.Unlock()

	if strings.TrimSpace(cfg.Dir) == "" {
		UnregisterSource(SourceLua)
		return result
	}

	candidates, errs, disabledFiles := hostcommon.Scan(hostcommon.ScanOptions[Manifest]{
		Dir:             cfg.Dir,
		DirLabel:        "插件目录",
		DisabledFiles:   cfg.DisabledFiles,
		ExpectedDigests: cfg.ExpectedDigests,
		DeclaredSHA256:  func(manifest Manifest) string { return manifest.SHA256 },
		Validate:        validateManifest,
		Inspect: func(path string) (Manifest, error) {
			return inspectScript(path, cfg)
		},
		ManifestCache: manifestCache,
	})
	result.Errors = append(result.Errors, errs...)
	result.DisabledFiles = append(result.DisabledFiles, disabledFiles...)

	UnregisterSource(SourceLua)
	for _, item := range candidates {
		accepted := 0
		builtinIDs := BuiltinProviderIDs()
		// 官方插件的 i18n.json 与其 manifest 引用同一批 key，整个脚本只需
		// 读取一次，供其中全部服务商共用。
		catalog := hostcommon.ProviderCatalog(item.Path)
		for providerIndex := range item.Manifest.Providers {
			provider := &item.Manifest.Providers[providerIndex]
			if builtinIDs[normalize(provider.ID)] {
				result.Skipped = append(result.Skipped, provider.ID)
				continue
			}
			if existing, found := Lookup(provider.ID); found && existing.Source() != SourceLua {
				result.Skipped = append(result.Skipped, provider.ID)
				continue
			}
			// 官方插件的名称/说明随插件目录分发，直接读取 plugin.json 与
			// i18n.json；插件 manifest 已提供多语言覆盖时不覆盖。
			if provider.NameI18n == nil || provider.DescriptionI18n == nil {
				nameI18n, descI18n := hostcommon.ProviderI18n(item.Path, provider.ID)
				if provider.NameI18n == nil {
					provider.NameI18n = nameI18n
				}
				if provider.DescriptionI18n == nil {
					provider.DescriptionI18n = descI18n
				}
			}
			applyCatalogI18n(catalog, provider.Fields)
			// 文件级开关是唯一的启停入口：脚本被扫描到即表示管理员已启用该文件，
			// 其提供的全部条目都会注册到运行时，不再保留按条目单独停用的状态。
			plugin := &luaPlugin{
				script:     item.Path,
				digest:     item.Digest,
				provider:   *provider,
				version:    item.Manifest.Version,
				interfaces: item.Manifest.Interfaces,
				settings: scriptSettings{
					memoryLimitMB:  cfg.MemoryLimitMB,
					timeout:        cfg.Timeout,
					maxOutputKB:    cfg.MaxOutputKB,
					sandboxProfile: cfg.SandboxProfile,
					permissions:    hostcommon.PermissionStrings(item.Manifest.Permissions),
					contractV2:     contract.IsV2(item.Manifest.Schema),
				},
			}
			if err := RegisterExternal(plugin); err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", item.Name, err))
				continue
			}
			result.Providers++
			externalState.Lock()
			externalState.providers[provider.ID] = ExternalProvider{
				ID:              provider.ID,
				Name:            provider.Name,
				NameI18n:        provider.NameI18n,
				Description:     provider.Description,
				DescriptionI18n: provider.DescriptionI18n,
				Aliases:         provider.Aliases,
				Fields:          provider.Fields,
				Interfaces:      item.Manifest.Interfaces,
				Script:          item.Path,
				Version:         item.Manifest.Version,
				Enabled:         true,
				FileEnabled:     true,
				Source:          string(SourceLua),
			}
			externalState.Unlock()
			accepted++
		}
		// 只统计真正提供了服务商的插件脚本；被内置实现完全覆盖的不计。
		if accepted > 0 {
			result.Scripts++
		}
	}
	externalState.Lock()
	externalState.scripts = result.Scripts
	externalState.Unlock()
	sort.Strings(result.DisabledFiles)
	return result
}

// ExternalProviders 返回已加载的外部服务商，按 ID 排序。
func ExternalProviders() []ExternalProvider {
	externalState.RLock()
	defer externalState.RUnlock()
	out := make([]ExternalProvider, 0, len(externalState.providers))
	for _, provider := range externalState.providers {
		out = append(out, provider)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ExternalEnabledProviders 返回已启用并注册到运行时的外部服务商。
func ExternalEnabledProviders() []ExternalProvider {
	all := ExternalProviders()
	out := make([]ExternalProvider, 0, len(all))
	for _, provider := range all {
		if provider.Enabled {
			out = append(out, provider)
		}
	}
	return out
}

// ExternalProviderInfo 查找外部服务商元数据，支持别名。
func ExternalProviderInfo(id string) (ExternalProvider, bool) {
	key := normalize(id)
	externalState.RLock()
	if provider, ok := externalState.providers[key]; ok {
		externalState.RUnlock()
		return provider, true
	}
	for _, provider := range externalState.providers {
		for _, alias := range provider.Aliases {
			if normalize(alias) == key {
				externalState.RUnlock()
				return provider, true
			}
		}
	}
	externalState.RUnlock()
	return BuiltinProviderInfo(key)
}

// ExternalScripts 返回已加载的插件脚本数量。
func ExternalScripts() int {
	externalState.RLock()
	defer externalState.RUnlock()
	return externalState.scripts
}

// inspectScript 在沙箱中读取 Lua 脚本清单。
func inspectScript(path string, cfg DiscoverConfig) (Manifest, error) {
	manifestCfg := cfg
	manifestCfg.MaxOutputKB = manifestLimit >> 10
	stdout, stderr, err := runScript(path, "manifest", nil, cfg.ManifestTimeout, manifestCfg)
	if err != nil {
		return Manifest{}, fmt.Errorf("Lua manifest 探测失败: %v%s", err, discovery.StderrSuffix(stderr))
	}
	if len(stdout) > manifestLimit {
		return Manifest{}, fmt.Errorf("Lua manifest 输出超过 %d 字节", manifestLimit)
	}
	var manifest Manifest
	if err := json.Unmarshal([]byte(stdout), &manifest); err != nil {
		return Manifest{}, fmt.Errorf("解析 Lua manifest 失败: %v", err)
	}
	if contract.IsV2(manifest.Schema) {
		if err := manifest.NormalizeV2(); err != nil {
			return Manifest{}, fmt.Errorf("校验 Lua manifest 失败: %w", err)
		}
	}
	return manifest, nil
}

// InspectScript 探测并校验单个 Lua 插件脚本，供插件上传接口在落盘前验证。
// 返回值中的 digest 是文件的实际 sha256，便于调用方记录与展示。
func InspectScript(path string, cfg DiscoverConfig) (Manifest, string, error) {
	cfg = cfg.normalized()
	return hostcommon.Inspect(path, func(path string) (Manifest, error) {
		return inspectScript(path, cfg)
	}, func(manifest Manifest) string {
		return manifest.SHA256
	}, validateManifest)
}

func validateManifest(manifest Manifest) error {
	// v2 是唯一受支持的清单格式：类别、能力接口、权限和元数据由 contract 校验。
	if !contract.IsV2(manifest.Schema) {
		return fmt.Errorf("不支持的插件契约 %q，需要 %q", manifest.Schema, contract.Schema)
	}
	if err := manifest.ToContract().ValidateForKind(contract.KindDNS); err != nil {
		return err
	}
	if len(manifest.Providers) == 0 {
		return fmt.Errorf("manifest 未声明任何服务商")
	}
	if len(manifest.Providers) > maxProviders {
		return fmt.Errorf("manifest 服务商数量超过 %d", maxProviders)
	}
	seen := map[string]bool{}
	for _, provider := range manifest.Providers {
		if !idPattern.MatchString(provider.ID) {
			return fmt.Errorf("服务商 ID 非法: %q", provider.ID)
		}
		if seen[provider.ID] {
			return fmt.Errorf("服务商 ID 重复: %q", provider.ID)
		}
		seen[provider.ID] = true
		if len(provider.Aliases) > maxAliases {
			return fmt.Errorf("服务商 %s 的别名数量超过 %d", provider.ID, maxAliases)
		}
		for _, alias := range provider.Aliases {
			if !idPattern.MatchString(alias) {
				return fmt.Errorf("服务商 %s 的别名非法: %q", provider.ID, alias)
			}
			if alias == provider.ID {
				return fmt.Errorf("服务商 %s 的别名不能与 ID 相同", provider.ID)
			}
			// 同一插件脚本内的别名也占用运行时注册表，必须与 ID/其他别名
			// 一起去重，否则发现阶段只会部分注册，文件却已经落盘。
			if seen[alias] {
				return fmt.Errorf("服务商 %s 的别名重复: %q", provider.ID, alias)
			}
			seen[alias] = true
		}
		if len(provider.Fields) > maxFields {
			return fmt.Errorf("服务商 %s 的字段数量超过 %d", provider.ID, maxFields)
		}
		if err := validateI18nMap(provider.ID, "名称", provider.NameI18n, 128); err != nil {
			return err
		}
		if err := validateI18nMap(provider.ID, "描述", provider.DescriptionI18n, 1024); err != nil {
			return err
		}
		for _, field := range provider.Fields {
			if !keyPattern.MatchString(field.Key) {
				return fmt.Errorf("服务商 %s 的字段 key 非法: %q", provider.ID, field.Key)
			}
			if !fieldTypes[field.Type] {
				return fmt.Errorf("服务商 %s 的字段 %s 类型非法: %q", provider.ID, field.Key, field.Type)
			}
			if len(field.Label) > 128 || len(field.Help) > 1024 || len(field.Placeholder) > 256 {
				return fmt.Errorf("服务商 %s 的字段 %s 文本过长", provider.ID, field.Key)
			}
			if err := validateI18nMap(provider.ID, "字段 "+field.Key+" 标签", field.LabelI18n, 128); err != nil {
				return err
			}
			if err := validateI18nMap(provider.ID, "字段 "+field.Key+" 占位符", field.PlaceholderI18n, 256); err != nil {
				return err
			}
			if err := validateI18nMap(provider.ID, "字段 "+field.Key+" 帮助", field.HelpI18n, 1024); err != nil {
				return err
			}
			if len(field.Options) > 64 {
				return fmt.Errorf("服务商 %s 的字段 %s 选项过多", provider.ID, field.Key)
			}
			for _, option := range field.Options {
				if len(option.Label) > 128 || len(option.Value) > 128 {
					return fmt.Errorf("服务商 %s 的字段 %s 选项文本过长", provider.ID, field.Key)
				}
				if err := validateI18nMap(provider.ID, "字段 "+field.Key+" 选项", option.LabelI18n, 128); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// validateI18nMap 限制 manifest 中多语言表的语言数量、语言标识与文本长度。
// 新字段是可选的，但恶意插件脚本仍可能通过超大映射消耗宿主内存或数据库空间。
func validateI18nMap(providerID, what string, values map[string]string, maxLen int) error {
	if len(values) > maxLocales {
		return fmt.Errorf("服务商 %s 的%s语言数量超过 %d", providerID, what, maxLocales)
	}
	for locale, text := range values {
		if len(locale) > 32 || !localePattern.MatchString(locale) {
			return fmt.Errorf("服务商 %s 的%s语言标识非法: %q", providerID, what, locale)
		}
		if len(text) > maxLen {
			return fmt.Errorf("服务商 %s 的%s文本过长: %s", providerID, what, locale)
		}
	}
	return nil
}

type scriptSettings struct {
	memoryLimitMB  int
	timeout        time.Duration
	maxOutputKB    int
	sandboxProfile string
	// permissions 是 v2 清单声明的权限，运行时按此注册宿主能力。
	permissions []string
	// contractV2 表示脚本使用 v2 能力契约，需要向运行时传递契约与权限。
	contractV2 bool
}

type luaPlugin struct {
	script     string
	digest     string
	provider   ManifestProvider
	version    string
	interfaces []contract.InterfaceRef
	settings   scriptSettings
}

func (p *luaPlugin) ID() string        { return p.provider.ID }
func (p *luaPlugin) Aliases() []string { return p.provider.Aliases }
func (p *luaPlugin) Source() Source    { return SourceLua }
func (p *luaPlugin) New(cfg map[string]string) (dnsprovider.Provider, error) {
	provider := &luaProvider{
		script:     p.script,
		digest:     p.digest,
		provider:   p.provider,
		interfaces: p.interfaces,
		cfg:        cloneConfig(cfg),
		settings:   p.settings,
	}
	if declaresInterface(p.interfaces, contract.InterfaceDNSRecords) {
		return &luaRecordProvider{luaProvider: provider}, nil
	}
	return provider, nil
}

type scriptRequest struct {
	Action             string            `json:"action"`
	Provider           string            `json:"provider"`
	Config             map[string]string `json:"config,omitempty"`
	Domain             string            `json:"domain,omitempty"`
	Token              string            `json:"token,omitempty"`
	KeyAuth            string            `json:"key_auth,omitempty"`
	RecordName         string            `json:"record_name,omitempty"`
	RecordType         string            `json:"record_type,omitempty"`
	RecordValue        string            `json:"record_value,omitempty"`
	RecordZone         string            `json:"record_zone,omitempty"`
	RecordRelativeName string            `json:"record_relative_name,omitempty"`
	RecordTTL          int               `json:"record_ttl,omitempty"`
	Mode               string            `json:"mode,omitempty"`
	Locale             string            `json:"locale,omitempty"`
}

// ErrVerifyUnsupported 表示插件清单未声明对应的 verify 能力接口。
var ErrVerifyUnsupported = errors.New("dns provider does not support verify")

// Verifier 是 DNS 插件可选的只读探测接口。
// mode 目前固定为 read；locale 用于让插件脚本返回对应语言的检查消息。
type Verifier interface {
	Verify(ctx context.Context, cfg map[string]string, domain, mode, locale string) (pluginproto.VerifyResponse, error)
}

// declaresInterface 判断清单是否声明了指定能力接口。
func declaresInterface(interfaces []contract.InterfaceRef, name string) bool {
	for _, ref := range interfaces {
		if ref.Name == name {
			return true
		}
	}
	return false
}

// Verify 调用外部插件脚本的 verify 子命令。
// mode=read 执行只读的认证与 zone 检查；mode=write 请求插件脚本在单个进程内
// 完成临时 TXT 的写入与清理，避免 present/cleanup 两次进程启动与重复鉴权。
func (p *luaPlugin) Verify(ctx context.Context, cfg map[string]string, domain, mode, locale string) (pluginproto.VerifyResponse, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	required := contract.InterfaceVerifyRead
	if mode == "write" {
		required = contract.InterfaceVerifyWrite
	}
	if !declaresInterface(p.interfaces, required) {
		return pluginproto.VerifyResponse{}, ErrVerifyUnsupported
	}
	if p.digest != "" {
		current, err := discovery.FileSHA256(p.script)
		if err != nil {
			return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 无法读取插件脚本: %v", p.provider.ID, err)
		}
		if current != p.digest {
			return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 的插件脚本已变化，请重扫插件目录后再试", p.provider.ID)
		}
	}
	body, err := json.Marshal(scriptRequest{
		Action:   "verify",
		Provider: p.provider.ID,
		Config:   cloneConfig(cfg),
		Domain:   domain,
		Mode:     mode,
		Locale:   locale,
	})
	if err != nil {
		return pluginproto.VerifyResponse{}, fmt.Errorf("编码插件验证请求失败: %w", err)
	}
	timeout := p.settings.timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx := ctx
	if mode == "write" {
		// 写测试必须保证 Present 成功后一定执行 CleanUp，不能因为浏览器关闭
		// 或请求取消而在 DNS 上留下临时记录。与旧 present/cleanup 路径一致，
		// 这里脱离请求上下文，只受单次执行超时约束；启动前仍检查一次取消状态，
		// 避免已经放弃的请求再触发写入。
		if err := ctx.Err(); err != nil {
			return pluginproto.VerifyResponse{}, err
		}
		runCtx = context.Background()
		// 一个进程内完成写入和清理，超时预算按两次旧调用计算。
		timeout *= 2
		if timeout > 120*time.Second {
			timeout = 120 * time.Second
		}
	} else if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	options := pluginexec.Options{
		Timeout:       timeout,
		MemoryLimitMB: p.settings.memoryLimitMB,
		MaxOutputKB:   p.settings.maxOutputKB,
		Sandbox:       pluginexec.SandboxOptions{Profile: p.settings.sandboxProfile},
		Env: []string{
			"LACTSSL_LITE_PLUGIN_PROTOCOL=" + protocolVersion,
			"LACTSSL_LITE_LUA_TIMEOUT_MS=" + strconv.FormatInt(timeout.Milliseconds(), 10),
		},
	}
	if p.settings.contractV2 {
		options.Env = append(options.Env,
			"LACTSSL_LITE_PLUGIN_CONTRACT="+contract.Schema,
			"LACTSSL_LITE_PLUGIN_PERMISSIONS="+strings.Join(p.settings.permissions, ","),
		)
	}
	var stdout, stderr string
	stdout, stderr, err = hostcommon.RunLua(runCtx, p.script, "verify", body, options)
	if errors.Is(err, pluginexec.ErrTimeout) {
		return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 验证超时（%s）", p.provider.ID, timeout)
	}
	var memoryErr *pluginexec.MemoryLimitError
	if errors.As(err, &memoryErr) {
		return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 内存占用超过上限 %d MB，已强制结束", p.provider.ID, p.settings.memoryLimitMB)
	}
	if err != nil {
		message := pluginexec.Redact(stderr, cfg)
		return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 执行验证失败: %v%s", p.provider.ID, err, discovery.Suffix(message))
	}
	output := strings.TrimSpace(stdout)
	if output == "" {
		return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 未返回验证结果", p.provider.ID)
	}
	var result pluginproto.VerifyResponse
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 返回了非法验证结果: %s", p.provider.ID, pluginexec.Redact(pluginexec.Limit(output, 512), cfg))
	}
	if result.Checks == nil {
		result.Checks = []pluginproto.VerifyCheck{}
	}
	return result, nil
}

type luaProvider struct {
	script     string
	digest     string
	provider   ManifestProvider
	interfaces []contract.InterfaceRef
	cfg        map[string]string
	settings   scriptSettings
}

func (p *luaProvider) Present(domain, token, keyAuth string) error {
	return p.call("present", domain, token, keyAuth)
}

func (p *luaProvider) CleanUp(domain, token, keyAuth string) error {
	return p.call("cleanup", domain, token, keyAuth)
}

// luaRecordProvider 只包装已声明 dns.records 能力接口的服务商。
// 未声明能力的插件继续只暴露 Provider，让标准 ACME 走 Present/CleanUp，
// 避免固定记录型服务商被误用于任意记录。
type luaRecordProvider struct {
	*luaProvider
}

var _ dnsprovider.RecordWriter = (*luaRecordProvider)(nil)

// PresentRecord 写入任意名称/类型/值的 DNS 记录。
// 仍复用 present 动作，通过 record_* 字段把记录内容传给插件脚本。
func (p *luaRecordProvider) PresentRecord(record dnsprovider.Record) error {
	normalized, err := p.normalizeRecord(record)
	if err != nil {
		return err
	}
	return p.callRecord("present", normalized)
}

// CleanUpRecord 清理此前由 PresentRecord 写入的记录。
func (p *luaRecordProvider) CleanUpRecord(record dnsprovider.Record) error {
	normalized, err := p.normalizeRecord(record)
	if err != nil {
		return err
	}
	return p.callRecord("cleanup", normalized)
}

// normalizeRecord 校验记录内容并补齐默认类型。
// 只允许 TXT/CNAME；两者都只要求服务商 manifest 声明 dns.records 能力接口，
// 具体能否写入 CNAME 由插件脚本自行判断并返回明确错误。
func (p *luaProvider) normalizeRecord(record dnsprovider.Record) (dnsprovider.Record, error) {
	record.Type = strings.ToUpper(strings.TrimSpace(record.Type))
	if record.Type == "" {
		record.Type = "TXT"
	}
	switch record.Type {
	case "TXT", "CNAME":
	default:
		return dnsprovider.Record{}, fmt.Errorf("插件 %s 不支持记录类型 %q", p.provider.ID, record.Type)
	}
	if strings.TrimSpace(record.Name) == "" {
		return dnsprovider.Record{}, fmt.Errorf("插件 %s 的记录名为空", p.provider.ID)
	}
	if len(record.Name) > 255 {
		return dnsprovider.Record{}, fmt.Errorf("插件 %s 的记录名超过 255 字节", p.provider.ID)
	}
	if strings.TrimSpace(record.Value) == "" {
		return dnsprovider.Record{}, fmt.Errorf("插件 %s 的记录值为空", p.provider.ID)
	}
	if len(record.Value) > 4096 {
		return dnsprovider.Record{}, fmt.Errorf("插件 %s 的记录值超过 4096 字节", p.provider.ID)
	}
	if containsControl(record.Name) || containsControl(record.Value) {
		return dnsprovider.Record{}, fmt.Errorf("插件 %s 的记录包含控制字符", p.provider.ID)
	}

	// 能力由脚本 manifest 的能力接口显式声明：未声明 dns.records 的插件不会
	// 写错记录，而是让调用方回退到手动 DNS 流程。TXT 与 CNAME 共用该接口，
	// 脚本在不支持 CNAME 时自行返回错误。
	if !declaresInterface(p.interfaces, contract.InterfaceDNSRecords) {
		return dnsprovider.Record{}, dnsprovider.ErrRecordUnsupported
	}
	return record, nil
}

func containsControl(value string) bool {
	return strings.IndexFunc(value, unicode.IsControl) >= 0
}

// Timeout 返回 DNS 传播等待时间与轮询间隔，保持与历史客户端一致的默认值。
func (p *luaProvider) Timeout() (time.Duration, time.Duration) {
	return 180 * time.Second, 2 * time.Second
}

func (p *luaProvider) call(action, domain, token, keyAuth string) error {
	return p.run(action, scriptRequest{
		Action:   action,
		Provider: p.provider.ID,
		Config:   p.cfg,
		Domain:   domain,
		Token:    token,
		KeyAuth:  keyAuth,
	})
}

// callRecord 与 call 行为一致，只是额外携带任意记录的 name/type/value。
func (p *luaProvider) callRecord(action string, record dnsprovider.Record) error {
	return p.run(action, scriptRequest{
		Action:             action,
		Provider:           p.provider.ID,
		Config:             p.cfg,
		Domain:             record.Domain,
		Token:              record.Token,
		KeyAuth:            record.KeyAuth,
		RecordName:         record.Name,
		RecordType:         record.Type,
		RecordValue:        record.Value,
		RecordZone:         record.Zone,
		RecordRelativeName: record.RelativeName,
		RecordTTL:          record.TTL,
	})
}

func (p *luaProvider) run(action string, request scriptRequest) error {
	// 扫描与执行之间文件可能被替换；DNS 插件与部署/通知插件一致，
	// 每次 present/cleanup 前重新校验摘要。
	if p.digest != "" {
		current, err := discovery.FileSHA256(p.script)
		if err != nil {
			return fmt.Errorf("插件 %s 无法读取插件脚本: %v", p.provider.ID, err)
		}
		if current != p.digest {
			return fmt.Errorf("插件 %s 的插件脚本已变化，请重扫插件目录后再试", p.provider.ID)
		}
	}
	body, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("编码插件请求失败: %w", err)
	}
	stdout, stderr, err := runScript(p.script, action, body, p.settings.timeout, DiscoverConfig{
		MemoryLimitMB:  p.settings.memoryLimitMB,
		MaxOutputKB:    p.settings.maxOutputKB,
		SandboxProfile: p.settings.sandboxProfile,
		ContractV2:     p.settings.contractV2,
		Permissions:    p.settings.permissions,
	})
	if err != nil {
		message := pluginexec.Redact(stderr, p.cfg)
		return fmt.Errorf("插件 %s 执行 %s 失败: %v%s", p.provider.ID, action, err, discovery.Suffix(message))
	}
	if len(bytes.TrimSpace(stdout)) > 0 {
		// 插件脚本的 stdout 只用于协议输出；present/cleanup 出现内容时记录到错误信息，
		// 避免把可能含密钥的输出直接吞掉。
		return fmt.Errorf("插件 %s 返回了非空输出: %s", p.provider.ID, pluginexec.Redact(pluginexec.Limit(string(stdout), 512), p.cfg))
	}
	return nil
}

// runScript 使用主程序的 Lua runner 执行脚本 action，并施加超时、输出上限与 RSS 内存上限。
func runScript(path, action string, stdin []byte, timeout time.Duration, cfg DiscoverConfig) ([]byte, string, error) {
	cfg = cfg.normalized()
	env := []string{
		"LACTSSL_LITE_PLUGIN_PROTOCOL=" + protocolVersion,
		"LACTSSL_LITE_LUA_TIMEOUT_MS=" + strconv.FormatInt(timeout.Milliseconds(), 10),
	}
	if cfg.ContractV2 {
		env = append(env,
			"LACTSSL_LITE_PLUGIN_CONTRACT="+contract.Schema,
			"LACTSSL_LITE_PLUGIN_PERMISSIONS="+strings.Join(cfg.Permissions, ","),
		)
	}
	stdout, stderr, err := hostcommon.RunLua(context.Background(), path, action, stdin, pluginexec.Options{
		Timeout:       timeout,
		MemoryLimitMB: cfg.MemoryLimitMB,
		MaxOutputKB:   cfg.MaxOutputKB,
		Sandbox:       pluginexec.SandboxOptions{Profile: cfg.SandboxProfile},
		Env:           env,
	})
	if errors.Is(err, pluginexec.ErrTimeout) {
		err = fmt.Errorf("Lua 插件执行超时（%s）", timeout)
	}
	var memoryErr *pluginexec.MemoryLimitError
	if errors.As(err, &memoryErr) {
		err = fmt.Errorf("Lua 插件内存占用超过上限 %d MB，已强制结束", cfg.MemoryLimitMB)
	}
	return []byte(stdout), stderr, err
}

func cloneConfig(cfg map[string]string) map[string]string {
	return discovery.CloneMap(cfg)
}

// applyCatalogI18n 用插件目录 i18n.json 的文案填充字段与选项的多语言覆盖表。
// 官方插件只在 manifest 中声明 label_key/placeholder_key/help_key，实际文案
// 随插件包分发；manifest 已显式提供的 *I18n 表优先，不被覆盖。
func applyCatalogI18n(catalog map[string]map[string]string, fields []ManifestField) {
	if len(catalog) == 0 {
		return
	}
	for index := range fields {
		field := &fields[index]
		label, placeholder, help := hostcommon.FieldTexts(catalog, field.LabelKey, field.PlaceholderKey, field.HelpKey)
		if field.LabelI18n == nil {
			field.LabelI18n = label
		}
		if field.PlaceholderI18n == nil {
			field.PlaceholderI18n = placeholder
		}
		if field.HelpI18n == nil {
			field.HelpI18n = help
		}
		for optionIndex := range field.Options {
			option := &field.Options[optionIndex]
			if option.LabelI18n == nil {
				option.LabelI18n = hostcommon.OptionLabel(catalog, option.LabelKey)
			}
		}
	}
}
