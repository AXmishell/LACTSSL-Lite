package deployplugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	hostcommon "lactssl/internal/plugin/internal/host/common"
	pluginproto "lactssl/internal/plugin/internal/proto"
	"lactssl/internal/plugin/internal/runtime/discovery"
	pluginexec "lactssl/internal/plugin/internal/runtime/exec"
	contract "lactssl/internal/plugin/sdk/contract"
)

const (
	protocolVersion = "v1"
	manifestLimit   = 1 << 20 // 1 MB
	// manifestOutputKB 让 manifest 输出上限与 manifestLimit 对齐；
	// 普通 deploy 调用仍使用配置的 max_output_kb。
	manifestOutputKB = manifestLimit >> 10
)

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	keyPattern    = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	localePattern = regexp.MustCompile(`^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$`)
	tokenPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	fieldTypes    = map[string]bool{"": true, "text": true, "password": true, "textarea": true, "number": true, "select": true, "switch": true}
	// objectRuleKinds 是部署对象规则允许的对象类型。
	objectRuleKinds = map[string]bool{"": true, "site": true, "domain": true, "bucket": true, "panel": true}
	maxDeployers    = 512
	maxFields       = 64
	maxObjectRules  = 16
	maxLocales      = 32
	// maxOptions 是单次动态选项读取的上限，避免异常插件脚本返回超大列表。
	maxOptions = 1000
	// maxChallengePath 是插件返回的验证文件路径上限。
	maxChallengePath = 512
	// maxChallengeTokenContent 是带 tokenPath 的验证文件内容上限。这类 token
	// 由 CA 原样写入文件（例如零信的文件验证），可能包含换行或标点，不能按
	// ACME 的文件名规则校验。
	maxChallengeTokenContent = 4096
	// maxPlanWebroot 是站点根目录的返回长度上限。
	maxPlanWebroot = 512
	// maxChallengeSite 是站点标识的长度上限。
	maxChallengeSite = 256
)

// ExternalDeployer 是由 Lua 插件脚本提供的部署目标元数据。
type ExternalDeployer struct {
	ID              string                  `json:"id"`
	Name            string                  `json:"name,omitempty"`
	NameI18n        map[string]string       `json:"name_i18n,omitempty"`
	Description     string                  `json:"description,omitempty"`
	DescriptionI18n map[string]string       `json:"description_i18n,omitempty"`
	Aliases         []string                `json:"aliases,omitempty"`
	Fields          []ManifestField         `json:"fields,omitempty"`
	DeployFields    []ManifestField         `json:"deploy_fields,omitempty"`
	Interfaces      []contract.InterfaceRef `json:"interfaces,omitempty"`
	ObjectRules     []ManifestObjectRule    `json:"object_rules,omitempty"`
	Script          string                  `json:"script"`
	Version         string                  `json:"version,omitempty"`
	// Enabled 表示该部署目标已在管理界面启用并注册到运行时。
	Enabled bool `json:"enabled"`
	// FileEnabled 表示该目标所属的插件脚本未被管理员停用。
	FileEnabled bool `json:"file_enabled"`
	// Source 是部署目标来源：builtin 或 lua。
	Source string `json:"source,omitempty"`
}

var externalState = struct {
	sync.RWMutex
	deployers map[string]ExternalDeployer
	scripts   int
}{
	deployers: make(map[string]ExternalDeployer),
}

// discoverMu 串行化重扫，避免两次扫描交错替换注册表。
var discoverMu sync.Mutex

// manifestCache 按文件摘要缓存 manifest，避免重扫时重复启动脚本子进程。
var manifestCache = hostcommon.NewManifestCache[Manifest](hostcommon.DefaultManifestCacheSize)

// Discover 扫描插件目录并重建外部部署插件注册表。
// 目录不存在时视为未安装插件，不返回错误。
func Discover(cfg DiscoverConfig) DiscoverResult {
	discoverMu.Lock()
	defer discoverMu.Unlock()

	cfg = cfg.normalized()
	result := DiscoverResult{Dir: cfg.Dir}
	externalState.Lock()
	externalState.deployers = make(map[string]ExternalDeployer)
	externalState.scripts = 0
	externalState.Unlock()

	if strings.TrimSpace(cfg.Dir) == "" {
		replaceExternal(nil)
		return result
	}

	candidates, errs, disabledFiles := hostcommon.Scan(hostcommon.ScanOptions[Manifest]{
		Dir:             cfg.Dir,
		DirLabel:        "部署插件目录",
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

	var plugins []Deployer
	scripts := make(map[string]bool)
	for _, item := range candidates {
		accepted := 0
		// 官方插件的 i18n.json 与其 manifest 引用同一批 key，整个脚本只需
		// 读取一次，供其中全部部署目标共用。
		catalog := hostcommon.ProviderCatalog(item.Path)
		for deployerIndex := range item.Manifest.Deployers {
			deployer := &item.Manifest.Deployers[deployerIndex]
			if cfg.isReserved(*deployer) {
				result.Skipped = append(result.Skipped, deployer.ID)
				continue
			}
			// 官方插件的名称/说明随插件目录分发，直接读取 plugin.json 与
			// i18n.json；插件 manifest 已提供多语言覆盖时不覆盖。
			if deployer.NameI18n == nil || deployer.DescriptionI18n == nil {
				nameI18n, descI18n := hostcommon.ProviderI18n(item.Path, deployer.ID)
				if deployer.NameI18n == nil {
					deployer.NameI18n = nameI18n
				}
				if deployer.DescriptionI18n == nil {
					deployer.DescriptionI18n = descI18n
				}
			}
			applyCatalogI18n(catalog, deployer.Fields)
			applyCatalogI18n(catalog, deployer.DeployFields)
			// 文件级开关是唯一的启停入口：脚本被扫描到即表示管理员已启用该文件，
			// 其提供的全部条目都会注册到运行时，不再保留按条目单独停用的状态。
			plugins = append(plugins, &luaDeployer{
				script:     item.Path,
				digest:     item.Digest,
				deployer:   *deployer,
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
			})
			result.Deployers++
			externalState.Lock()
			externalState.deployers[normalize(deployer.ID)] = ExternalDeployer{
				ID:              deployer.ID,
				Name:            deployer.Name,
				NameI18n:        deployer.NameI18n,
				Description:     deployer.Description,
				DescriptionI18n: deployer.DescriptionI18n,
				Aliases:         deployer.Aliases,
				Fields:          deployer.Fields,
				DeployFields:    deployer.DeployFields,
				Interfaces:      item.Manifest.Interfaces,
				ObjectRules:     deployer.ObjectRules,
				Script:          item.Path,
				Version:         item.Manifest.Version,
				Enabled:         true,
				FileEnabled:     true,
				Source:          string(SourceLua),
			}
			externalState.Unlock()
			accepted++
		}
		// 只统计真正提供了部署目标的插件脚本；被内置实现完全覆盖的不计。
		if accepted > 0 {
			scripts[item.Path] = true
		}
	}

	_, replaceErrs := replaceExternal(plugins)
	for _, err := range replaceErrs {
		result.Errors = append(result.Errors, err.Error())
	}
	result.Scripts = len(scripts)
	externalState.Lock()
	externalState.scripts = result.Scripts
	externalState.Unlock()
	sort.Strings(result.Skipped)
	sort.Strings(result.Disabled)
	sort.Strings(result.DisabledFiles)
	return result
}

// ExternalDeployers 返回已探测到的全部外部部署目标，按 ID 排序。
// 包含被管理员停用的目标：它们保留元数据，但不注册到运行时。
// 通过 RegisterExternal 直接注册的实现也会出现（未经过 Discover 时没有停用状态）。
func ExternalDeployers() []ExternalDeployer {
	registered := make(map[string]ExternalDeployer)
	for _, plugin := range ListBySource(SourceLua) {
		if provider, ok := plugin.(interface{ Info() ExternalDeployer }); ok {
			info := provider.Info()
			info.Enabled = true
			registered[normalize(info.ID)] = info
		}
	}
	externalState.RLock()
	defer externalState.RUnlock()
	out := make([]ExternalDeployer, 0, len(externalState.deployers)+len(registered))
	seen := make(map[string]bool, len(externalState.deployers)+len(registered))
	for id, deployer := range externalState.deployers {
		seen[id] = true
		if info, ok := registered[id]; ok {
			deployer.Enabled = true
			deployer = info
		}
		out = append(out, deployer)
	}
	for id, deployer := range registered {
		if !seen[id] {
			out = append(out, deployer)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ExternalEnabledDeployers 返回已启用并注册到运行时的外部部署目标。
func ExternalEnabledDeployers() []ExternalDeployer {
	all := ExternalDeployers()
	out := all[:0]
	for _, deployer := range all {
		if deployer.Enabled {
			out = append(out, deployer)
		}
	}
	return out
}

// ExternalDeployerInfo 查找外部部署目标元数据，支持别名。
// 停用的目标同样可以查到，便于界面切换与历史凭据展示。
func ExternalDeployerInfo(id string) (ExternalDeployer, bool) {
	key := normalize(id)
	externalState.RLock()
	deployer, found := externalState.deployers[key]
	externalState.RUnlock()
	if found {
		return deployer, true
	}
	plugin, ok := Lookup(id)
	if !ok || (plugin.Source() != SourceLua && plugin.Source() != SourceBuiltin) {
		return BuiltinDeployerInfo(key)
	}
	if provider, ok := plugin.(interface{ Info() ExternalDeployer }); ok {
		info := provider.Info()
		// 通过 RegisterExternal 直接注册的实现不在扫描状态中，注册即视为启用。
		info.Enabled = true
		return info, true
	}
	return BuiltinDeployerInfo(key)
}

// ExternalDeployScripts 返回已加载的部署插件脚本数量。
func ExternalDeployScripts() int {
	externalState.RLock()
	defer externalState.RUnlock()
	return externalState.scripts
}

// inspectScript 在沙箱中读取 Lua 脚本清单。
func inspectScript(path string, cfg DiscoverConfig) (Manifest, error) {
	manifestCfg := cfg
	manifestCfg.MaxOutputKB = manifestOutputKB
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
	if err := manifest.ToContract().ValidateForKind(contract.KindDeploy); err != nil {
		return err
	}
	if len(manifest.Deployers) == 0 {
		return fmt.Errorf("manifest 未声明任何部署目标")
	}
	if len(manifest.Deployers) > maxDeployers {
		return fmt.Errorf("manifest 部署目标数量超过 %d", maxDeployers)
	}
	if len(manifest.Name) > 128 || len(manifest.Version) > 64 {
		return fmt.Errorf("manifest 名称或版本号过长")
	}
	seen := map[string]bool{}
	for _, deployer := range manifest.Deployers {
		if !idPattern.MatchString(deployer.ID) {
			return fmt.Errorf("部署目标 ID 非法: %q", deployer.ID)
		}
		if len(deployer.Name) > 128 || len(deployer.Description) > 1024 {
			return fmt.Errorf("部署目标 %s 名称或描述过长", deployer.ID)
		}
		if err := validateI18nMap(deployer.ID, "名称", deployer.NameI18n, 128); err != nil {
			return err
		}
		if err := validateI18nMap(deployer.ID, "描述", deployer.DescriptionI18n, 1024); err != nil {
			return err
		}
		if len(deployer.Aliases) > 64 {
			return fmt.Errorf("部署目标 %s 的别名数量超过 64", deployer.ID)
		}
		if seen[deployer.ID] {
			return fmt.Errorf("部署目标 ID 重复: %q", deployer.ID)
		}
		seen[deployer.ID] = true
		for _, alias := range deployer.Aliases {
			if !idPattern.MatchString(alias) {
				return fmt.Errorf("部署目标 %s 的别名非法: %q", deployer.ID, alias)
			}
			if alias == deployer.ID {
				return fmt.Errorf("部署目标 %s 的别名不能与 ID 相同", deployer.ID)
			}
			if seen[alias] {
				return fmt.Errorf("部署目标 %s 的别名重复: %q", deployer.ID, alias)
			}
			seen[alias] = true
		}
		keys := map[string]bool{}
		if err := validateFields(deployer.ID, "认证", deployer.Fields, keys); err != nil {
			return err
		}
		if err := validateFields(deployer.ID, "部署", deployer.DeployFields, keys); err != nil {
			return err
		}
		if err := validateObjectRules(deployer.ID, deployer.ObjectRules, deployer.DeployFields, keys); err != nil {
			return err
		}
	}
	return nil
}

// validateObjectRules 校验部署对象规则。规则决定 plan 对象值写入哪个字段，
// 因此字段必须真实存在；合并目标可以按模式声明多条规则，但同一模式下不能
// 出现重复声明，避免解析顺序产生歧义。
func validateObjectRules(deployerID string, rules []ManifestObjectRule, deployFields []ManifestField, keys map[string]bool) error {
	if len(rules) == 0 {
		return nil
	}
	if len(rules) > maxObjectRules {
		return fmt.Errorf("部署目标 %s 的部署对象规则数量超过 %d", deployerID, maxObjectRules)
	}
	deployKeys := make(map[string]bool, len(deployFields))
	for _, field := range deployFields {
		deployKeys[field.Key] = true
	}
	seen := make(map[string]bool, len(rules))
	for index, rule := range rules {
		field := strings.TrimSpace(rule.Field)
		kind := strings.ToLower(strings.TrimSpace(rule.Kind))
		if !objectRuleKinds[kind] {
			return fmt.Errorf("部署目标 %s 的第 %d 条部署对象规则 kind 非法: %q", deployerID, index+1, rule.Kind)
		}
		if rule.Singleton {
			if field != "" {
				return fmt.Errorf("部署目标 %s 的第 %d 条部署对象规则不能同时声明 field 与 singleton", deployerID, index+1)
			}
		} else {
			if field == "" {
				return fmt.Errorf("部署目标 %s 的第 %d 条部署对象规则缺少 field", deployerID, index+1)
			}
			if !deployKeys[field] {
				return fmt.Errorf("部署目标 %s 的部署对象规则引用了不存在的部署字段: %q", deployerID, field)
			}
		}
		if rule.ShowIf != nil {
			if !keys[rule.ShowIf.Key] {
				return fmt.Errorf("部署目标 %s 的部署对象规则显示条件引用了不存在的字段: %q", deployerID, rule.ShowIf.Key)
			}
			if len(rule.ShowIf.Values) > 64 {
				return fmt.Errorf("部署目标 %s 的部署对象规则显示条件选项过多", deployerID)
			}
			for _, value := range rule.ShowIf.Values {
				if strings.TrimSpace(value) == "" || len(value) > 128 {
					return fmt.Errorf("部署目标 %s 的部署对象规则显示条件值非法", deployerID)
				}
			}
		}
		identity := objectRuleIdentity(rule)
		if seen[identity] {
			return fmt.Errorf("部署目标 %s 的部署对象规则重复或冲突: %s", deployerID, identity)
		}
		seen[identity] = true
	}
	return nil
}

// objectRuleIdentity 生成规则组内的冲突标识：同一个部署字段或单例目标在同一
// 显示条件下只允许出现一次。
func objectRuleIdentity(rule ManifestObjectRule) string {
	target := strings.TrimSpace(rule.Field)
	if rule.Singleton {
		target = "@singleton"
	}
	condition := ""
	if rule.ShowIf != nil {
		condition = strings.TrimSpace(rule.ShowIf.Key) + "=" + strings.TrimSpace(rule.ShowIf.Value)
		if len(rule.ShowIf.Values) > 0 {
			values := append([]string(nil), rule.ShowIf.Values...)
			sort.Strings(values)
			condition += "[" + strings.Join(values, ",") + "]"
		}
	}
	return target + "|" + condition
}

func validateFields(deployerID, kind string, fields []ManifestField, keys map[string]bool) error {
	if len(fields) > maxFields {
		return fmt.Errorf("部署目标 %s 的%s字段数量超过 %d", deployerID, kind, maxFields)
	}
	for _, field := range fields {
		if !keyPattern.MatchString(field.Key) {
			return fmt.Errorf("部署目标 %s 的%s字段 key 非法: %q", deployerID, kind, field.Key)
		}
		if keys[field.Key] {
			return fmt.Errorf("部署目标 %s 的字段 key 重复: %q", deployerID, field.Key)
		}
		keys[field.Key] = true
		if !fieldTypes[field.Type] {
			return fmt.Errorf("部署目标 %s 的字段 %s 类型非法: %q", deployerID, field.Key, field.Type)
		}
		if len(field.Label) > 128 || len(field.Help) > 1024 || len(field.Placeholder) > 256 {
			return fmt.Errorf("部署目标 %s 的字段 %s 文本过长", deployerID, field.Key)
		}
		if err := validateI18nMap(deployerID, "字段 "+field.Key+" 标签", field.LabelI18n, 128); err != nil {
			return err
		}
		if err := validateI18nMap(deployerID, "字段 "+field.Key+" 占位符", field.PlaceholderI18n, 256); err != nil {
			return err
		}
		if err := validateI18nMap(deployerID, "字段 "+field.Key+" 帮助", field.HelpI18n, 1024); err != nil {
			return err
		}
		if len(field.Options) > 64 {
			return fmt.Errorf("部署目标 %s 的字段 %s 选项过多", deployerID, field.Key)
		}
		for _, option := range field.Options {
			if len(option.Label) > 128 || len(option.Value) > 128 {
				return fmt.Errorf("部署目标 %s 的字段 %s 选项文本过长", deployerID, field.Key)
			}
			if err := validateI18nMap(deployerID, "字段 "+field.Key+" 选项 "+option.Value, option.LabelI18n, 128); err != nil {
				return err
			}
		}
		if field.OptionsSource != "" && !idPattern.MatchString(field.OptionsSource) {
			return fmt.Errorf("部署目标 %s 的字段 %s 动态选项来源非法: %q", deployerID, field.Key, field.OptionsSource)
		}
		if field.ShowIf != nil && !keyPattern.MatchString(field.ShowIf.Key) {
			return fmt.Errorf("部署目标 %s 的字段 %s 显示条件非法", deployerID, field.Key)
		}
		if field.ShowIf != nil {
			if len(field.ShowIf.Values) > 64 {
				return fmt.Errorf("部署目标 %s 的字段 %s 显示条件选项过多", deployerID, field.Key)
			}
			for _, value := range field.ShowIf.Values {
				if strings.TrimSpace(value) == "" || len(value) > 128 {
					return fmt.Errorf("部署目标 %s 的字段 %s 显示条件值非法", deployerID, field.Key)
				}
			}
		}
	}
	return nil
}

// validateI18nMap 校验插件脚本提供的多语言文案表。
// 非法 locale 或过长文本直接拒绝整个 manifest，避免异常数据进入元数据缓存。
func validateI18nMap(deployerID, what string, values map[string]string, maxLen int) error {
	if len(values) > maxLocales {
		return fmt.Errorf("部署目标 %s 的%s语言数量超过 %d", deployerID, what, maxLocales)
	}
	for locale, text := range values {
		if len(locale) > 32 || !localePattern.MatchString(locale) {
			return fmt.Errorf("部署目标 %s 的%s语言标识非法: %q", deployerID, what, locale)
		}
		if len(text) > maxLen {
			return fmt.Errorf("部署目标 %s 的%s文本过长: %s", deployerID, what, locale)
		}
	}
	return nil
}

// OptionsRequest 是一次动态选项读取请求。
// Auth 与 Config 来自目标凭据和当前部署节点参数，宿主不会把证书私钥传给插件。
type OptionsRequest struct {
	Field  string
	Source string
	Query  string
	Auth   map[string]string
	Config map[string]string
}

// ErrOptionsUnsupported 表示目标未实现动态选项读取。
var ErrOptionsUnsupported = errors.New("deploy target does not support dynamic options")

// ListOptions 调用外部部署插件脚本的 options 子命令。
func ListOptions(ctx context.Context, id string, req OptionsRequest) ([]ManifestOption, error) {
	plugin, ok := Lookup(id)
	if !ok {
		return nil, fmt.Errorf("部署目标 %s 未启用", id)
	}
	lister, ok := plugin.(interface {
		ListOptions(context.Context, OptionsRequest) ([]ManifestOption, error)
	})
	if !ok {
		return nil, ErrOptionsUnsupported
	}
	return lister.ListOptions(ctx, req)
}

// PlanRequest 是批量部署前的对象清单读取请求。
// 只传认证与部署参数，不传证书私钥。
type PlanRequest struct {
	Auth   map[string]string
	Config map[string]string
	Locale string
}

// PlanObject 是一个可部署对象，Value 用于写入部署参数字段。
type PlanObject struct {
	Value       string
	Name        string
	Domains     []string
	Identifiers []string
	// Webroot 是站点根目录，供 HTTP-01 验证文件定位使用。
	Webroot string
}

// PlanResult 是目标系统当前可部署对象的清单。
type PlanResult struct {
	Field    string
	Multiple bool
	Objects  []PlanObject
}

// ErrPlanUnsupported 表示目标没有实现 plan 能力。
var ErrPlanUnsupported = errors.New("deploy target does not support plan")

// Plan 调用外部部署插件脚本的 plan 子命令读取可部署对象。
func Plan(ctx context.Context, id string, req PlanRequest) (PlanResult, error) {
	plugin, ok := Lookup(id)
	if !ok {
		return PlanResult{}, fmt.Errorf("部署目标 %s 未启用", id)
	}
	planner, ok := plugin.(interface {
		Plan(context.Context, PlanRequest) (PlanResult, error)
	})
	if !ok {
		return PlanResult{}, ErrPlanUnsupported
	}
	return planner.Plan(ctx, req)
}

// Challenge 调用外部部署插件脚本的 challenge 子命令写入或清理 HTTP-01
// 验证文件。未实现 Challenger 的目标返回 ErrChallengeUnsupported。
func Challenge(ctx context.Context, id string, req ChallengeRequest) (ChallengeResult, error) {
	plugin, ok := Lookup(id)
	if !ok {
		return ChallengeResult{}, fmt.Errorf("部署目标 %s 未启用", id)
	}
	challenger, ok := plugin.(Challenger)
	if !ok {
		return ChallengeResult{}, ErrChallengeUnsupported
	}
	return challenger.Challenge(ctx, req)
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

type luaDeployer struct {
	script     string
	digest     string
	deployer   ManifestDeployer
	version    string
	interfaces []contract.InterfaceRef
	settings   scriptSettings
}

// run 执行 Lua 插件脚本 action。
func (d *luaDeployer) run(ctx context.Context, action string, stdin []byte, timeout time.Duration, maxOutputKB int) (string, string, error) {
	options := pluginexec.Options{
		Timeout:       timeout,
		MemoryLimitMB: d.settings.memoryLimitMB,
		MaxOutputKB:   maxOutputKB,
		Sandbox:       pluginexec.SandboxOptions{Profile: d.settings.sandboxProfile},
		Env: []string{
			"LACTSSL_LITE_DEPLOY_PLUGIN_PROTOCOL=" + protocolVersion,
			"LACTSSL_LITE_LUA_TIMEOUT_MS=" + strconv.FormatInt(timeout.Milliseconds(), 10),
		},
	}
	if d.settings.contractV2 {
		options.Env = append(options.Env,
			"LACTSSL_LITE_PLUGIN_CONTRACT="+contract.Schema,
			"LACTSSL_LITE_PLUGIN_PERMISSIONS="+strings.Join(d.settings.permissions, ","),
		)
	}
	return hostcommon.RunLua(ctx, d.script, action, stdin, options)
}

func (d *luaDeployer) ID() string        { return d.deployer.ID }
func (d *luaDeployer) Aliases() []string { return d.deployer.Aliases }
func (d *luaDeployer) Source() Source    { return SourceLua }

// Info 返回插件元数据，供注册表在未经 Discover 时也能解析类型定义。
func (d *luaDeployer) Info() ExternalDeployer {
	return ExternalDeployer{
		ID:              d.deployer.ID,
		Name:            d.deployer.Name,
		NameI18n:        d.deployer.NameI18n,
		Description:     d.deployer.Description,
		DescriptionI18n: d.deployer.DescriptionI18n,
		Aliases:         d.deployer.Aliases,
		Fields:          d.deployer.Fields,
		DeployFields:    d.deployer.DeployFields,
		Interfaces:      d.interfaces,
		ObjectRules:     d.deployer.ObjectRules,
		Script:          d.script,
		Version:         d.version,
		Enabled:         true,
	}
}

type scriptRequest struct {
	Action      string            `json:"action"`
	Protocol    string            `json:"protocol"`
	Provider    string            `json:"provider"`
	Auth        map[string]string `json:"auth,omitempty"`
	Config      map[string]string `json:"config,omitempty"`
	Certificate Certificate       `json:"certificate"`
}

type scriptResult struct {
	OK      *bool  `json:"ok,omitempty"`
	Message string `json:"message,omitempty"`
}

// verifyDigest 在每次执行前重新校验插件脚本摘要。
// 扫描与执行之间文件可能被替换，避免管理员批准的是旧文件、实际执行的却是新文件。
func (d *luaDeployer) verifyDigest() error {
	if d.digest == "" {
		return nil
	}
	current, err := discovery.FileSHA256(d.script)
	if err != nil {
		return fmt.Errorf("插件 %s 无法读取插件脚本: %v", d.ID(), err)
	}
	if current != d.digest {
		return fmt.Errorf("插件 %s 的插件脚本已变化，请重扫插件目录后再试", d.ID())
	}
	return nil
}

func (d *luaDeployer) Deploy(ctx context.Context, req Request) error {
	if err := d.verifyDigest(); err != nil {
		return err
	}
	if req.Certificate.SM2 != nil && !declaresInterface(d.interfaces, contract.InterfaceSM2Deploy) {
		return fmt.Errorf("部署插件 %s 未声明 %s 能力接口，不能自动部署 SM2 双证书", d.ID(), contract.InterfaceSM2Deploy)
	}

	body, err := json.Marshal(scriptRequest{
		Action:      "deploy",
		Protocol:    protocolVersion,
		Provider:    d.ID(),
		Auth:        cloneConfig(req.Auth),
		Config:      cloneConfig(req.Config),
		Certificate: req.Certificate,
	})
	if err != nil {
		return fmt.Errorf("编码插件请求失败: %w", err)
	}

	stdout, stderr, err := d.run(ctx, "deploy", body, d.settings.timeout, d.settings.maxOutputKB)
	secrets := redactionSecrets(req)
	if errors.Is(err, pluginexec.ErrTimeout) {
		return fmt.Errorf("插件 %s 部署超时（%s）", d.ID(), d.settings.timeout)
	}
	var memoryErr *pluginexec.MemoryLimitError
	if errors.As(err, &memoryErr) {
		return fmt.Errorf("插件 %s 内存占用超过上限 %d MB，已强制结束", d.ID(), d.settings.memoryLimitMB)
	}
	if err != nil {
		message := pluginexec.Redact(stderr, secrets)
		return fmt.Errorf("插件 %s 执行部署失败: %v%s", d.ID(), err, discovery.Suffix(message))
	}

	output := strings.TrimSpace(stdout)
	if output == "" {
		return nil
	}
	var result scriptResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return fmt.Errorf("插件 %s 返回了非法结果: %s", d.ID(), pluginexec.Redact(pluginexec.Limit(output, 512), secrets))
	}
	if result.OK != nil && !*result.OK {
		message := strings.TrimSpace(result.Message)
		if message == "" {
			message = "插件未提供错误信息"
		}
		return fmt.Errorf("插件 %s 部署失败: %s", d.ID(), pluginexec.Redact(pluginexec.Limit(message, 512), secrets))
	}
	return nil
}

type scriptVerifyRequest struct {
	Action   string            `json:"action"`
	Protocol string            `json:"protocol"`
	Provider string            `json:"provider"`
	Auth     map[string]string `json:"auth,omitempty"`
	Config   map[string]string `json:"config,omitempty"`
	Mode     string            `json:"mode,omitempty"`
	Locale   string            `json:"locale,omitempty"`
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

// Verify 调用外部插件脚本的 verify 子命令执行只读探测。
// 未声明 verify.read 能力接口的插件直接返回 ErrVerifyUnsupported，不执行子进程。
func (d *luaDeployer) Verify(ctx context.Context, req Request) (pluginproto.VerifyResponse, error) {
	if !declaresInterface(d.interfaces, contract.InterfaceVerifyRead) {
		return pluginproto.VerifyResponse{}, ErrVerifyUnsupported
	}
	if err := d.verifyDigest(); err != nil {
		return pluginproto.VerifyResponse{}, err
	}
	body, err := json.Marshal(scriptVerifyRequest{
		Action:   "verify",
		Protocol: protocolVersion,
		Provider: d.ID(),
		Auth:     cloneConfig(req.Auth),
		Config:   cloneConfig(req.Config),
		Mode:     "read",
		Locale:   req.Locale,
	})
	if err != nil {
		return pluginproto.VerifyResponse{}, fmt.Errorf("编码插件验证请求失败: %w", err)
	}
	timeout := d.settings.timeout
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	stdout, stderr, err := d.run(ctx, "verify", body, timeout, d.settings.maxOutputKB)
	secrets := redactionSecrets(req)
	if errors.Is(err, pluginexec.ErrTimeout) {
		return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 验证超时（%s）", d.ID(), timeout)
	}
	var memoryErr *pluginexec.MemoryLimitError
	if errors.As(err, &memoryErr) {
		return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 内存占用超过上限 %d MB，已强制结束", d.ID(), d.settings.memoryLimitMB)
	}
	if err != nil {
		message := pluginexec.Redact(stderr, secrets)
		return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 执行验证失败: %v%s", d.ID(), err, discovery.Suffix(message))
	}
	output := strings.TrimSpace(stdout)
	if output == "" {
		return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 未返回验证结果", d.ID())
	}
	var result pluginproto.VerifyResponse
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return pluginproto.VerifyResponse{}, fmt.Errorf("插件 %s 返回了非法验证结果: %s", d.ID(), pluginexec.Redact(pluginexec.Limit(output, 512), secrets))
	}
	if result.Checks == nil {
		result.Checks = []pluginproto.VerifyCheck{}
	}
	return result, nil
}

type scriptPlanRequest struct {
	Action   string            `json:"action"`
	Protocol string            `json:"protocol"`
	Provider string            `json:"provider"`
	Auth     map[string]string `json:"auth,omitempty"`
	Config   map[string]string `json:"config,omitempty"`
	Locale   string            `json:"locale,omitempty"`
}

// Plan 通过 plan 子命令读取目标系统中可部署的对象清单。
// 未声明 planner 能力接口的插件直接返回 ErrPlanUnsupported，不执行子进程。
func (d *luaDeployer) Plan(ctx context.Context, req PlanRequest) (PlanResult, error) {
	if !declaresInterface(d.interfaces, contract.InterfacePlanner) {
		return PlanResult{}, ErrPlanUnsupported
	}
	if err := d.verifyDigest(); err != nil {
		return PlanResult{}, err
	}
	body, err := json.Marshal(scriptPlanRequest{
		Action:   "plan",
		Protocol: protocolVersion,
		Provider: d.ID(),
		Auth:     cloneConfig(req.Auth),
		Config:   cloneConfig(req.Config),
		Locale:   req.Locale,
	})
	if err != nil {
		return PlanResult{}, fmt.Errorf("编码插件计划请求失败: %w", err)
	}
	timeout := d.settings.timeout
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	stdout, stderr, err := d.run(ctx, "plan", body, timeout, d.settings.maxOutputKB)
	secrets := redactionSecrets(Request{Auth: req.Auth, Config: req.Config})
	if errors.Is(err, pluginexec.ErrTimeout) {
		return PlanResult{}, fmt.Errorf("插件 %s 读取部署对象超时（%s）", d.ID(), timeout)
	}
	var memoryErr *pluginexec.MemoryLimitError
	if errors.As(err, &memoryErr) {
		return PlanResult{}, fmt.Errorf("插件 %s 内存占用超过上限 %d MB，已强制结束", d.ID(), d.settings.memoryLimitMB)
	}
	if err != nil {
		message := pluginexec.Redact(stderr, secrets)
		return PlanResult{}, fmt.Errorf("插件 %s 读取部署对象失败: %v%s", d.ID(), err, discovery.Suffix(message))
	}
	output := strings.TrimSpace(stdout)
	if output == "" {
		return PlanResult{}, fmt.Errorf("插件 %s 未返回部署对象", d.ID())
	}
	var result pluginproto.DeployPlanResponse
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return PlanResult{}, fmt.Errorf("插件 %s 返回了非法部署对象: %s", d.ID(), pluginexec.Redact(pluginexec.Limit(output, 512), secrets))
	}
	if !result.OK {
		message := strings.TrimSpace(result.Message)
		if message == "" {
			message = "插件未提供错误信息"
		}
		return PlanResult{}, fmt.Errorf("插件 %s 读取部署对象失败: %s", d.ID(), pluginexec.Redact(pluginexec.Limit(message, 512), secrets))
	}
	return sanitizePlanResult(result), nil
}

func sanitizePlanResult(result pluginproto.DeployPlanResponse) PlanResult {
	out := PlanResult{
		Field:    strings.TrimSpace(result.Field),
		Multiple: result.Multiple,
		Objects:  make([]PlanObject, 0, len(result.Objects)),
	}
	if out.Field != "" && !keyPattern.MatchString(out.Field) {
		out.Field = ""
	}
	seen := make(map[string]bool, len(result.Objects))
	for _, object := range result.Objects {
		value := strings.TrimSpace(object.Value)
		name := strings.TrimSpace(object.Name)
		if value == "" || len(value) > 256 || len(name) > 256 || seen[value] {
			continue
		}
		seen[value] = true
		domains := make([]string, 0, len(object.Domains))
		for _, domain := range object.Domains {
			domain = strings.TrimSpace(domain)
			if domain == "" || len(domain) > 256 {
				continue
			}
			domains = append(domains, domain)
			if len(domains) >= 64 {
				break
			}
		}
		identifiers := make([]string, 0, len(object.Identifiers))
		for _, identifier := range object.Identifiers {
			identifier = strings.TrimSpace(identifier)
			if identifier == "" || len(identifier) > 256 {
				continue
			}
			identifiers = append(identifiers, identifier)
			if len(identifiers) >= 16 {
				break
			}
		}
		webroot := strings.TrimSpace(object.Webroot)
		if len(webroot) > maxPlanWebroot {
			webroot = truncateUTF8(webroot, maxPlanWebroot)
		}
		out.Objects = append(out.Objects, PlanObject{Value: value, Name: name, Domains: domains, Identifiers: identifiers, Webroot: webroot})
		if len(out.Objects) >= maxOptions {
			break
		}
	}
	return out
}

func truncateUTF8(value string, max int) string {
	if len(value) <= max {
		return value
	}
	value = value[:max]
	for len(value) > 0 && !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

type scriptChallengeRequest struct {
	Action    string            `json:"action"`
	Protocol  string            `json:"protocol,omitempty"`
	Provider  string            `json:"provider"`
	Domain    string            `json:"domain"`
	Site      string            `json:"site,omitempty"`
	Token     string            `json:"token"`
	TokenPath string            `json:"token_path,omitempty"`
	TokenType string            `json:"token_type,omitempty"`
	KeyAuth   string            `json:"key_auth"`
	Auth      map[string]string `json:"auth,omitempty"`
	Config    map[string]string `json:"config,omitempty"`
	Locale    string            `json:"locale,omitempty"`
}

// normalizeChallengeTokenPath 校验 CA 指定的验证文件路径，并归一化为
// 站点根目录下的相对路径。只允许 .well-known/ 下的文件，拒绝任何路径穿越。
func normalizeChallengeTokenPath(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) > maxChallengePath {
		return "", fmt.Errorf("验证文件路径过长")
	}
	if strings.ContainsAny(value, "\\\x00") || strings.Contains(value, "..") {
		return "", fmt.Errorf("验证文件路径非法")
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(value, "/")), "/")
	if strings.HasPrefix(cleaned, "well-known/") {
		cleaned = "." + cleaned
	}
	if !strings.HasPrefix(cleaned, ".well-known/") || cleaned == ".well-known/" {
		return "", fmt.Errorf("验证文件路径必须位于 .well-known 目录")
	}
	return cleaned, nil
}

// validateChallengeToken 校验验证材料。没有 tokenPath 时 token 会拼进
// 标准 ACME 路径，必须满足 base64url 文件名规则；有 tokenPath 时 token
// 是写入文件的原始内容（零信等 CA 的文件验证），只限制长度和 NUL。
func validateChallengeToken(token, tokenPath string) error {
	if token == "" {
		return fmt.Errorf("验证文件 token 不能为空")
	}
	if len(token) > maxChallengeTokenContent {
		return fmt.Errorf("验证文件 token 过长")
	}
	if strings.ContainsRune(token, 0) {
		return fmt.Errorf("验证文件 token 非法")
	}
	if tokenPath == "" && !tokenPattern.MatchString(token) {
		return fmt.Errorf("验证文件 token 非法")
	}
	return nil
}

// Challenge 通过 challenge 子命令写入或清理 HTTP-01 验证文件。
// 未声明 challenger 能力接口的插件直接返回 ErrChallengeUnsupported，
// 不执行子进程。
func (d *luaDeployer) Challenge(ctx context.Context, req ChallengeRequest) (ChallengeResult, error) {
	if !declaresInterface(d.interfaces, contract.InterfaceChallenger) {
		return ChallengeResult{}, ErrChallengeUnsupported
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	var verb string
	switch action {
	case "present":
		verb = "写入验证文件"
	case "cleanup":
		verb = "清理验证文件"
	default:
		return ChallengeResult{}, fmt.Errorf("无效的验证文件操作: %q", req.Action)
	}
	token := strings.TrimSpace(req.Token)
	tokenPath, err := normalizeChallengeTokenPath(req.TokenPath)
	if err != nil {
		return ChallengeResult{}, err
	}
	if err := validateChallengeToken(token, tokenPath); err != nil {
		return ChallengeResult{}, err
	}
	tokenType := strings.TrimSpace(req.TokenType)
	if tokenType != "" && !strings.EqualFold(tokenType, "HTTP") && !strings.EqualFold(tokenType, "HTTPS") {
		return ChallengeResult{}, fmt.Errorf("验证文件协议类型非法")
	}
	domain := strings.TrimSpace(req.Domain)
	if domain == "" {
		return ChallengeResult{}, fmt.Errorf("验证域名不能为空")
	}
	if len(domain) > 256 {
		return ChallengeResult{}, fmt.Errorf("验证域名过长")
	}
	if strings.TrimSpace(req.KeyAuth) == "" {
		return ChallengeResult{}, fmt.Errorf("验证文件内容不能为空")
	}
	site := strings.TrimSpace(req.Site)
	if len(site) > maxChallengeSite {
		return ChallengeResult{}, fmt.Errorf("站点标识过长")
	}
	if action == "present" && site == "" {
		return ChallengeResult{}, fmt.Errorf("站点标识不能为空")
	}
	if err := d.verifyDigest(); err != nil {
		return ChallengeResult{}, err
	}

	body, err := json.Marshal(scriptChallengeRequest{
		Action:    action,
		Protocol:  protocolVersion,
		Provider:  d.ID(),
		Domain:    domain,
		Site:      site,
		Token:     token,
		TokenPath: tokenPath,
		TokenType: tokenType,
		KeyAuth:   req.KeyAuth,
		Auth:      cloneConfig(req.Auth),
		Config:    cloneConfig(req.Config),
		Locale:    req.Locale,
	})
	if err != nil {
		return ChallengeResult{}, fmt.Errorf("编码插件验证文件请求失败: %w", err)
	}
	timeout := d.settings.timeout
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	stdout, stderr, err := d.run(ctx, "challenge", body, timeout, d.settings.maxOutputKB)
	secrets := redactionSecrets(Request{Auth: req.Auth, Config: req.Config})
	if errors.Is(err, pluginexec.ErrTimeout) {
		return ChallengeResult{}, fmt.Errorf("插件 %s %s超时（%s）", d.ID(), verb, timeout)
	}
	var memoryErr *pluginexec.MemoryLimitError
	if errors.As(err, &memoryErr) {
		return ChallengeResult{}, fmt.Errorf("插件 %s 内存占用超过上限 %d MB，已强制结束", d.ID(), d.settings.memoryLimitMB)
	}
	if err != nil {
		message := pluginexec.Redact(stderr, secrets)
		return ChallengeResult{}, fmt.Errorf("插件 %s %s失败: %v%s", d.ID(), verb, err, discovery.Suffix(message))
	}

	output := strings.TrimSpace(stdout)
	if output == "" {
		return ChallengeResult{}, fmt.Errorf("插件 %s 未返回%s结果", d.ID(), verb)
	}
	var result pluginproto.DeployChallengeResponse
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return ChallengeResult{}, fmt.Errorf("插件 %s 返回了非法验证文件结果: %s", d.ID(), pluginexec.Redact(pluginexec.Limit(output, 512), secrets))
	}
	if !result.OK {
		message := strings.TrimSpace(result.Message)
		if message == "" {
			message = "插件未提供错误信息"
		}
		return ChallengeResult{}, fmt.Errorf("插件 %s %s失败: %s", d.ID(), verb, pluginexec.Redact(pluginexec.Limit(message, 512), secrets))
	}
	path := strings.TrimSpace(result.Path)
	if len(path) > maxChallengePath {
		path = truncateUTF8(path, maxChallengePath)
	}
	return ChallengeResult{OK: true, Message: strings.TrimSpace(result.Message), Path: path}, nil
}

type scriptOptionsRequest struct {
	Action   string            `json:"action"`
	Protocol string            `json:"protocol"`
	Provider string            `json:"provider"`
	Field    string            `json:"field"`
	Source   string            `json:"source,omitempty"`
	Query    string            `json:"query,omitempty"`
	Auth     map[string]string `json:"auth,omitempty"`
	Config   map[string]string `json:"config,omitempty"`
}

type scriptOptionsResult struct {
	Options []ManifestOption `json:"options"`
	OK      *bool            `json:"ok,omitempty"`
	Message string           `json:"message,omitempty"`
}

// ListOptions 通过 options 子命令读取远端可选项。
// 交互式请求使用较短的超时，避免面板不可达时长时间阻塞界面。
func (d *luaDeployer) ListOptions(ctx context.Context, req OptionsRequest) ([]ManifestOption, error) {
	if err := d.verifyDigest(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(scriptOptionsRequest{
		Action:   "options",
		Protocol: protocolVersion,
		Provider: d.ID(),
		Field:    req.Field,
		Source:   req.Source,
		Query:    req.Query,
		Auth:     cloneConfig(req.Auth),
		Config:   cloneConfig(req.Config),
	})
	if err != nil {
		return nil, fmt.Errorf("编码插件选项请求失败: %w", err)
	}

	timeout := 30 * time.Second
	if d.settings.timeout > 0 && d.settings.timeout < timeout {
		timeout = d.settings.timeout
	}
	stdout, stderr, err := d.run(ctx, "options", body, timeout, 512)
	secrets := redactionSecrets(Request{Auth: req.Auth, Config: req.Config})
	if errors.Is(err, pluginexec.ErrTimeout) {
		return nil, fmt.Errorf("插件 %s 读取选项超时（%s）", d.ID(), timeout)
	}
	var memoryErr *pluginexec.MemoryLimitError
	if errors.As(err, &memoryErr) {
		return nil, fmt.Errorf("插件 %s 内存占用超过上限 %d MB，已强制结束", d.ID(), d.settings.memoryLimitMB)
	}
	if err != nil {
		message := pluginexec.Redact(stderr, secrets)
		return nil, fmt.Errorf("插件 %s 读取选项失败: %v%s", d.ID(), err, discovery.Suffix(message))
	}

	output := strings.TrimSpace(stdout)
	if output == "" {
		return nil, nil
	}
	var result scriptOptionsResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return nil, fmt.Errorf("插件 %s 返回了非法选项: %s", d.ID(), pluginexec.Redact(pluginexec.Limit(output, 512), secrets))
	}
	if result.OK != nil && !*result.OK {
		message := strings.TrimSpace(result.Message)
		if message == "" {
			message = "插件未提供错误信息"
		}
		return nil, fmt.Errorf("插件 %s 读取选项失败: %s", d.ID(), pluginexec.Redact(pluginexec.Limit(message, 512), secrets))
	}
	return sanitizeOptions(result.Options), nil
}

func sanitizeOptions(options []ManifestOption) []ManifestOption {
	if len(options) == 0 {
		return nil
	}
	out := make([]ManifestOption, 0, len(options))
	seen := make(map[string]bool, len(options))
	for _, option := range options {
		value := strings.TrimSpace(option.Value)
		label := strings.TrimSpace(option.Label)
		if value == "" || len(value) > 256 || len(label) > 256 {
			continue
		}
		if label == "" {
			label = value
		}
		if seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, ManifestOption{Label: label, Value: value})
		if len(out) >= maxOptions {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// redactionSecrets 收集可能出现在插件脚本输出中的敏感值。
// 私钥按整块和每一行分别登记，避免插件脚本只打印部分内容时泄露。
func redactionSecrets(req Request) map[string]string {
	out := make(map[string]string, len(req.Auth)+len(req.Config)+4)
	for key, value := range req.Auth {
		out["auth."+key] = value
	}
	for key, value := range req.Config {
		out["config."+key] = value
	}
	out["key_pem"] = req.Certificate.KeyPEM
	for index, line := range strings.Split(req.Certificate.KeyPEM, "\n") {
		line = strings.TrimSpace(line)
		if len(line) >= 20 {
			out[fmt.Sprintf("key_line_%d", index)] = line
		}
	}
	return out
}

// runScript 使用主程序的 Lua runner 执行脚本 action。
func runScript(path, action string, stdin []byte, timeout time.Duration, cfg DiscoverConfig) ([]byte, string, error) {
	cfg = cfg.normalized()
	stdout, stderr, err := hostcommon.RunLua(context.Background(), path, action, stdin, pluginexec.Options{
		Timeout:       timeout,
		MemoryLimitMB: cfg.MemoryLimitMB,
		MaxOutputKB:   cfg.MaxOutputKB,
		Sandbox:       pluginexec.SandboxOptions{Profile: cfg.SandboxProfile},
		Env: []string{
			"LACTSSL_LITE_DEPLOY_PLUGIN_PROTOCOL=" + protocolVersion,
			"LACTSSL_LITE_LUA_TIMEOUT_MS=" + strconv.FormatInt(timeout.Milliseconds(), 10),
		},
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
	if len(cfg) == 0 {
		return nil
	}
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
