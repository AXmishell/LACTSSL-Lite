package notifyplugin

import (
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

	hostcommon "lactssl/internal/plugin/internal/host/common"
	"lactssl/internal/plugin/internal/runtime/discovery"
	pluginexec "lactssl/internal/plugin/internal/runtime/exec"
	contract "lactssl/pluginsdk/contract"
)

const (
	protocolVersion = "v1"
	manifestLimit   = 1 << 20 // 1 MB
	// manifestOutputKB 让 manifest 输出上限与 manifestLimit 对齐；
	// 普通 send 调用仍使用配置的 max_output_kb。
	manifestOutputKB = manifestLimit >> 10
)

var (
	idPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	keyPattern  = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	fieldTypes  = map[string]bool{"": true, "text": true, "password": true, "textarea": true, "number": true, "select": true, "switch": true}
	maxChannels = 512
	maxFields   = 64
	maxOptions  = 64
)

// ExternalChannel 是由 Lua 插件脚本提供的通知渠道元数据。
type ExternalChannel struct {
	ID          string   `json:"id"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
	Fields      []Field  `json:"fields,omitempty"`
	Script      string   `json:"script"`
	Version     string   `json:"version,omitempty"`
	// Enabled 表示该渠道已在管理界面启用并注册到运行时。
	Enabled bool `json:"enabled"`
	// FileEnabled 表示该渠道所属的插件脚本未被管理员停用。
	FileEnabled bool `json:"file_enabled"`
	// Source 是通知渠道来源：builtin 或 lua。
	Source string `json:"source,omitempty"`
}

var externalState = struct {
	sync.RWMutex
	channels map[string]ExternalChannel
	scripts  int
}{
	channels: make(map[string]ExternalChannel),
}

// discoverMu 串行化重扫，避免两次扫描交错替换注册表。
var discoverMu sync.Mutex

// manifestCache 按文件摘要缓存 manifest，避免重扫时重复启动脚本子进程。
var manifestCache = hostcommon.NewManifestCache[Manifest](hostcommon.DefaultManifestCacheSize)

// Discover 扫描插件目录并重建外部通知渠道注册表。
// 目录不存在时视为未安装插件，不返回错误。
func Discover(cfg DiscoverConfig) DiscoverResult {
	discoverMu.Lock()
	defer discoverMu.Unlock()

	cfg = cfg.normalized()
	result := DiscoverResult{Dir: cfg.Dir}
	externalState.Lock()
	externalState.channels = make(map[string]ExternalChannel)
	externalState.scripts = 0
	externalState.Unlock()

	if strings.TrimSpace(cfg.Dir) == "" {
		replaceExternal(nil)
		return result
	}

	candidates, errs, disabledFiles := hostcommon.Scan(hostcommon.ScanOptions[Manifest]{
		Dir:             cfg.Dir,
		DirLabel:        "通知插件目录",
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

	var channels []Notifier
	scripts := make(map[string]bool)
	for _, item := range candidates {
		accepted := 0
		for _, channel := range item.Manifest.Channels {
			if cfg.isReserved(channel) {
				result.Skipped = append(result.Skipped, channel.ID)
				continue
			}
			// 文件级开关是唯一的启停入口：脚本被扫描到即表示管理员已启用该文件，
			// 其提供的全部条目都会注册到运行时，不再保留按条目单独停用的状态。
			channels = append(channels, &luaNotifier{
				script:  item.Path,
				digest:  item.Digest,
				channel: channel,
				version: item.Manifest.Version,
				settings: scriptSettings{
					memoryLimitMB:  cfg.MemoryLimitMB,
					timeout:        cfg.Timeout,
					maxOutputKB:    cfg.MaxOutputKB,
					sandboxProfile: cfg.SandboxProfile,
					permissions:    hostcommon.PermissionStrings(item.Manifest.Permissions),
					contractV2:     contract.IsV2(item.Manifest.Schema),
				},
			})
			result.Channels++
			externalState.Lock()
			externalState.channels[normalize(channel.ID)] = ExternalChannel{
				ID:          channel.ID,
				Name:        channel.Name,
				Description: channel.Description,
				Aliases:     channel.Aliases,
				Fields:      channel.Fields,
				Script:      item.Path,
				Version:     item.Manifest.Version,
				Enabled:     true,
				FileEnabled: true,
				Source:      string(SourceLua),
			}
			externalState.Unlock()
			accepted++
		}
		if accepted > 0 {
			scripts[item.Path] = true
		}
	}

	_, replaceErrs := replaceExternal(channels)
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

// ExternalChannels 返回已探测到的全部外部通知渠道，按 ID 排序。
// 包含被管理员停用的渠道：它们保留元数据，但不注册到运行时。
func ExternalChannels() []ExternalChannel {
	registered := make(map[string]ExternalChannel)
	for _, plugin := range ListBySource(SourceLua) {
		if provider, ok := plugin.(interface{ Info() ExternalChannel }); ok {
			info := provider.Info()
			info.Enabled = true
			registered[normalize(info.ID)] = info
		}
	}
	externalState.RLock()
	defer externalState.RUnlock()
	out := make([]ExternalChannel, 0, len(externalState.channels)+len(registered))
	seen := make(map[string]bool, len(externalState.channels)+len(registered))
	for id, channel := range externalState.channels {
		seen[id] = true
		if info, ok := registered[id]; ok {
			channel.Enabled = true
			channel = info
		}
		out = append(out, channel)
	}
	for id, channel := range registered {
		if !seen[id] {
			out = append(out, channel)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ExternalEnabledChannels 返回已启用并注册到运行时的外部通知渠道。
func ExternalEnabledChannels() []ExternalChannel {
	all := ExternalChannels()
	out := all[:0]
	for _, channel := range all {
		if channel.Enabled {
			out = append(out, channel)
		}
	}
	return out
}

// ExternalChannelInfo 查找外部通知渠道元数据，支持别名。
// 停用的渠道同样可以查到，便于界面切换与历史配置展示。
func ExternalChannelInfo(id string) (ExternalChannel, bool) {
	key := normalize(id)
	externalState.RLock()
	channel, found := externalState.channels[key]
	if !found {
		// 停用渠道未注册到运行时，别名也要从扫描元数据中解析。
		for _, item := range externalState.channels {
			for _, alias := range item.Aliases {
				if normalize(alias) == key {
					channel, found = item, true
					break
				}
			}
			if found {
				break
			}
		}
	}
	externalState.RUnlock()
	if found {
		return channel, true
	}
	plugin, ok := Lookup(id)
	if !ok || (plugin.Source() != SourceLua && plugin.Source() != SourceBuiltin) {
		return BuiltinChannelInfo(key)
	}
	if provider, ok := plugin.(interface{ Info() ExternalChannel }); ok {
		info := provider.Info()
		info.Enabled = true
		return info, true
	}
	return BuiltinChannelInfo(key)
}

// ExternalScripts 返回已加载的通知插件脚本数量。
func ExternalScripts() int {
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
	if contract.IsV2(manifest.Schema) {
		// v2 清单以契约为准：类别、能力接口、权限和元数据由 contract 校验。
		if err := manifest.ToContract().ValidateForKind(contract.KindNotify); err != nil {
			return err
		}
	} else if manifest.Protocol != protocolVersion {
		return fmt.Errorf("不支持的插件协议 %q，需要 %q", manifest.Protocol, protocolVersion)
	}
	if len(manifest.Channels) == 0 {
		return fmt.Errorf("manifest 未声明任何通知渠道")
	}
	if len(manifest.Channels) > maxChannels {
		return fmt.Errorf("manifest 通知渠道数量超过 %d", maxChannels)
	}
	if len(manifest.Name) > 128 || len(manifest.Version) > 64 {
		return fmt.Errorf("manifest 名称或版本号过长")
	}
	seen := map[string]bool{}
	for _, channel := range manifest.Channels {
		if !idPattern.MatchString(channel.ID) {
			return fmt.Errorf("通知渠道 ID 非法: %q", channel.ID)
		}
		if len(channel.Name) > 128 || len(channel.Description) > 1024 {
			return fmt.Errorf("通知渠道 %s 名称或描述过长", channel.ID)
		}
		if len(channel.Aliases) > 64 {
			return fmt.Errorf("通知渠道 %s 的别名数量超过 64", channel.ID)
		}
		if seen[channel.ID] {
			return fmt.Errorf("通知渠道 ID 重复: %q", channel.ID)
		}
		seen[channel.ID] = true
		for _, alias := range channel.Aliases {
			if !idPattern.MatchString(alias) {
				return fmt.Errorf("通知渠道 %s 的别名非法: %q", channel.ID, alias)
			}
			if alias == channel.ID {
				return fmt.Errorf("通知渠道 %s 的别名不能与 ID 相同", channel.ID)
			}
			if seen[alias] {
				return fmt.Errorf("通知渠道 %s 的别名重复: %q", channel.ID, alias)
			}
			seen[alias] = true
		}
		if err := validateFields(channel.ID, channel.Fields); err != nil {
			return err
		}
	}
	return nil
}

func validateFields(channelID string, fields []Field) error {
	if len(fields) > maxFields {
		return fmt.Errorf("通知渠道 %s 的字段数量超过 %d", channelID, maxFields)
	}
	keys := map[string]bool{}
	for _, field := range fields {
		if !keyPattern.MatchString(field.Key) {
			return fmt.Errorf("通知渠道 %s 的字段 key 非法: %q", channelID, field.Key)
		}
		if keys[field.Key] {
			return fmt.Errorf("通知渠道 %s 的字段 key 重复: %q", channelID, field.Key)
		}
		keys[field.Key] = true
		if !fieldTypes[field.Type] {
			return fmt.Errorf("通知渠道 %s 的字段 %s 类型非法: %q", channelID, field.Key, field.Type)
		}
		if len(field.Label) > 128 || len(field.LabelKey) > 128 || len(field.Help) > 1024 || len(field.Placeholder) > 256 {
			return fmt.Errorf("通知渠道 %s 的字段 %s 文本过长", channelID, field.Key)
		}
		if len(field.Options) > maxOptions {
			return fmt.Errorf("通知渠道 %s 的字段 %s 选项过多", channelID, field.Key)
		}
		for _, option := range field.Options {
			if len(option.Label) > 128 || len(option.LabelKey) > 128 || len(option.Value) > 128 {
				return fmt.Errorf("通知渠道 %s 的字段 %s 选项文本过长", channelID, field.Key)
			}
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

type luaNotifier struct {
	script   string
	digest   string
	channel  ManifestChannel
	version  string
	settings scriptSettings
}

func (n *luaNotifier) Definition() Definition {
	return Definition{
		ID:          n.channel.ID,
		Name:        n.channel.Name,
		Description: n.channel.Description,
		Aliases:     n.channel.Aliases,
		Fields:      n.channel.Fields,
	}
}

func (n *luaNotifier) Source() Source { return SourceLua }

// Info 返回插件元数据，供注册表在未经 Discover 时也能解析字段定义。
func (n *luaNotifier) Info() ExternalChannel {
	return ExternalChannel{
		ID:          n.channel.ID,
		Name:        n.channel.Name,
		Description: n.channel.Description,
		Aliases:     n.channel.Aliases,
		Fields:      n.channel.Fields,
		Script:      n.script,
		Version:     n.version,
		Enabled:     true,
	}
}

type scriptRequest struct {
	Action   string         `json:"action"`
	Protocol string         `json:"protocol"`
	Channel  string         `json:"channel"`
	Config   map[string]any `json:"config,omitempty"`
	Title    string         `json:"title"`
	Body     string         `json:"body"`
}

type scriptResult struct {
	OK      *bool  `json:"ok,omitempty"`
	Message string `json:"message,omitempty"`
}

func (n *luaNotifier) Notify(cfg map[string]any, msg Message) error {
	// 扫描与执行之间文件可能被替换。每次发送前重新校验摘要，
	// 避免管理员批准的是旧插件脚本、实际执行的却是新文件。
	if n.digest != "" {
		current, err := discovery.FileSHA256(n.script)
		if err != nil {
			return fmt.Errorf("插件 %s 无法读取插件脚本: %v", n.channel.ID, err)
		}
		if current != n.digest {
			return fmt.Errorf("插件 %s 的插件脚本已变化，请重扫插件目录后再试", n.channel.ID)
		}
	}

	body, err := json.Marshal(scriptRequest{
		Action:   "send",
		Protocol: protocolVersion,
		Channel:  n.channel.ID,
		Config:   cloneConfig(cfg),
		Title:    msg.Title,
		Body:     msg.Body,
	})
	if err != nil {
		return fmt.Errorf("编码插件请求失败: %w", err)
	}

	options := pluginexec.Options{
		Timeout:       n.settings.timeout,
		MemoryLimitMB: n.settings.memoryLimitMB,
		MaxOutputKB:   n.settings.maxOutputKB,
		Sandbox:       pluginexec.SandboxOptions{Profile: n.settings.sandboxProfile},
		Env: []string{
			"LACTSSL_LITE_NOTIFY_PLUGIN_PROTOCOL=" + protocolVersion,
			"LACTSSL_LITE_LUA_TIMEOUT_MS=" + strconv.FormatInt(n.settings.timeout.Milliseconds(), 10),
		},
	}
	if n.settings.contractV2 {
		options.Env = append(options.Env,
			"LACTSSL_LITE_PLUGIN_CONTRACT="+contract.Schema,
			"LACTSSL_LITE_PLUGIN_PERMISSIONS="+strings.Join(n.settings.permissions, ","),
		)
	}
	var stdout, stderr string
	stdout, stderr, err = hostcommon.RunLua(context.Background(), n.script, "send", body, options)
	secrets := redactionSecrets(cfg)
	if errors.Is(err, pluginexec.ErrTimeout) {
		return fmt.Errorf("插件 %s 发送超时（%s）", n.channel.ID, n.settings.timeout)
	}
	var memoryErr *pluginexec.MemoryLimitError
	if errors.As(err, &memoryErr) {
		return fmt.Errorf("插件 %s 内存占用超过上限 %d MB，已强制结束", n.channel.ID, n.settings.memoryLimitMB)
	}
	if err != nil {
		message := pluginexec.Redact(stderr, secrets)
		return fmt.Errorf("插件 %s 发送通知失败: %v%s", n.channel.ID, err, discovery.Suffix(message))
	}

	output := strings.TrimSpace(stdout)
	if output == "" {
		return nil
	}
	var result scriptResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return fmt.Errorf("插件 %s 返回了非法结果: %s", n.channel.ID, pluginexec.Redact(pluginexec.Limit(output, 512), secrets))
	}
	if result.OK != nil && !*result.OK {
		message := strings.TrimSpace(result.Message)
		if message == "" {
			message = "插件未提供错误信息"
		}
		return fmt.Errorf("插件 %s 发送通知失败: %s", n.channel.ID, pluginexec.Redact(pluginexec.Limit(message, 512), secrets))
	}
	return nil
}

// redactionSecrets 收集可能出现在插件脚本输出中的敏感值。
func redactionSecrets(cfg map[string]any) map[string]string {
	out := make(map[string]string, len(cfg)+1)
	for key, value := range cfg {
		if text, ok := value.(string); ok && len(text) >= 8 {
			out["config."+key] = text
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
			"LACTSSL_LITE_NOTIFY_PLUGIN_PROTOCOL=" + protocolVersion,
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

func cloneConfig(cfg map[string]any) map[string]any {
	if len(cfg) == 0 {
		return nil
	}
	return discovery.CloneMap(cfg)
}
