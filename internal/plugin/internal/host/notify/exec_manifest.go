package notifyplugin

import (
	"time"

	pluginproto "lactssl/internal/plugin/internal/proto"
)

// Field 描述通知渠道的配置字段。
type Field = pluginproto.NotifyField

// Option 是下拉选项。
type Option = pluginproto.NotifyOption

// Manifest 是 Lua 插件脚本通过 `manifest` 子命令输出的协议描述。
// 结构由宿主本地协议包维护，避免编译期依赖插件仓库。
type Manifest = pluginproto.NotifyManifest

// ManifestChannel 描述一个由 Lua 插件脚本提供的通知渠道。
type ManifestChannel = pluginproto.NotifyChannel

// DiscoverConfig 是外部通知 Lua 插件扫描配置。
type DiscoverConfig struct {
	// Dir 是插件目录。
	Dir string
	// MemoryLimitMB 是单个脚本进程的常驻内存上限，<=0 表示不限制。
	MemoryLimitMB int
	// Timeout 是单次 send 调用的超时时间。
	Timeout time.Duration
	// ManifestTimeout 是 manifest 探测超时时间，默认 10 秒。
	ManifestTimeout time.Duration
	// MaxOutputKB 是插件输出日志上限，默认 64 KB。
	MaxOutputKB int
	// KnownIDs 是主程序内置的通知渠道 ID，用于避免插件覆盖内置实现。
	KnownIDs map[string]bool
	// DisabledFiles 是管理员已停用的插件脚本文件名列表。
	// 列出的文件不会被探测或加载；其条目元数据由宿主缓存提供。
	DisabledFiles []string
	// SandboxProfile 是插件脚本的沙箱策略：strict/basic/off。
	SandboxProfile string
	// ExpectedDigests 是仓库安装记录中的文件名到脚本内容 SHA-256 的映射。
	ExpectedDigests map[string]string
}

func (c DiscoverConfig) normalized() DiscoverConfig {
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	if c.ManifestTimeout <= 0 {
		c.ManifestTimeout = 10 * time.Second
	}
	if c.MaxOutputKB <= 0 {
		c.MaxOutputKB = 64
	}
	return c
}

func (c DiscoverConfig) isReserved(channel ManifestChannel) bool {
	if len(c.KnownIDs) == 0 {
		return false
	}
	if c.KnownIDs[normalize(channel.ID)] {
		return true
	}
	for _, alias := range channel.Aliases {
		if c.KnownIDs[normalize(alias)] {
			return true
		}
	}
	return false
}

// DiscoverResult 是通知插件扫描结果。
type DiscoverResult struct {
	Dir string `json:"dir"`
	// Channels 是成功加载的通知渠道数量。
	Channels int `json:"channels"`
	// Scripts 是成功加载的插件脚本数量。
	Scripts int      `json:"scripts"`
	Errors  []string `json:"errors,omitempty"`
	// Skipped 记录被内置实现覆盖而忽略的渠道。
	Skipped []string `json:"skipped,omitempty"`
	// Disabled 记录已探测但被管理员停用、未注册到运行时的渠道。
	Disabled []string `json:"disabled,omitempty"`
	// DisabledFiles 记录被管理员停用、未探测的插件脚本文件名。
	DisabledFiles []string `json:"disabled_files,omitempty"`
}
