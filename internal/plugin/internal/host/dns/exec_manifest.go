package dnsplugin

import (
	"time"

	pluginproto "lactssl/internal/plugin/internal/proto"
)

// Manifest 是 Lua 插件脚本通过 `manifest` 子命令输出的协议描述。
// 结构由宿主本地协议包维护，避免编译期依赖插件仓库。
type Manifest = pluginproto.DNSManifest

// ManifestProvider 描述一个由 Lua 插件脚本提供的 DNS 服务商。
type ManifestProvider = pluginproto.DNSProvider

// ManifestField 描述外部服务商的配置字段，与内置 FieldDef 的 JSON 结构保持兼容。
type ManifestField = pluginproto.DNSField

// ManifestOption 是下拉选项。
type ManifestOption = pluginproto.DNSOption

// ManifestCondition 描述字段显示条件。
type ManifestCondition = pluginproto.DNSCondition

// DiscoverConfig 是外部 Lua 插件扫描配置。
type DiscoverConfig struct {
	// Dir 是插件目录。
	Dir string
	// MemoryLimitMB 是单个脚本进程的常驻内存上限，<=0 表示不限制。
	MemoryLimitMB int
	// Timeout 是单次 present/cleanup 调用的超时时间。
	Timeout time.Duration
	// ManifestTimeout 是 manifest 探测超时时间，默认 10 秒。
	ManifestTimeout time.Duration
	// MaxOutputKB 是插件输出日志上限，默认 64 KB。
	MaxOutputKB int
	// DisabledFiles 是管理员已停用的插件脚本文件名列表。
	// 列出的文件不会被探测或加载；其条目元数据由宿主缓存提供。
	DisabledFiles []string
	// SandboxProfile 是插件脚本的沙箱策略：strict/basic/off。
	SandboxProfile string
	// ExpectedDigests 是仓库安装记录中的文件名到脚本内容 SHA-256 的映射。
	// 命中记录时必须在执行 manifest 前校验，防止安装后的文件被替换。
	ExpectedDigests map[string]string
	// ContractV2 表示脚本使用 v2 能力契约，执行时需向运行时传递契约版本。
	ContractV2 bool
	// Permissions 是 v2 清单声明的权限，执行时传递给运行时用于能力门控。
	Permissions []string
}

func (c DiscoverConfig) normalized() DiscoverConfig {
	if c.Timeout <= 0 {
		c.Timeout = 60 * time.Second
	}
	if c.ManifestTimeout <= 0 {
		c.ManifestTimeout = 10 * time.Second
	}
	if c.MaxOutputKB <= 0 {
		c.MaxOutputKB = 64
	}
	return c
}

// DiscoverResult 是插件扫描结果。
type DiscoverResult struct {
	Dir       string   `json:"dir"`
	Providers int      `json:"providers"`
	Scripts   int      `json:"scripts"`
	Errors    []string `json:"errors,omitempty"`
	// Skipped 记录被内置实现覆盖而忽略的服务商。
	Skipped []string `json:"skipped,omitempty"`
	// Disabled 记录已探测但被管理员停用、未注册到运行时的服务商。
	Disabled []string `json:"disabled,omitempty"`
	// DisabledFiles 记录被管理员停用、未探测的插件脚本文件名。
	DisabledFiles []string `json:"disabled_files,omitempty"`
}
