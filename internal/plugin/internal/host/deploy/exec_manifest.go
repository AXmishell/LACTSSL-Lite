package deployplugin

import (
	"time"

	pluginproto "lactssl/internal/plugin/internal/proto"
)

// FeatureMergedDeployers 告知插件脚本只输出合并后的规范部署目标。
// 旧版主程序不会传入该特性，插件脚本会继续输出旧 ID，保证前后端版本错配时可用。
const FeatureMergedDeployers = pluginproto.FeatureMergedDeployers

// FeatureDynamicOptions 告知插件脚本宿主支持 options 子命令与动态选项元数据。
const FeatureDynamicOptions = pluginproto.FeatureDynamicOptions

// FeatureChallengeWrite 告知插件脚本宿主支持 HTTP-01 验证文件写入能力。
const FeatureChallengeWrite = pluginproto.FeatureChallengeWrite

// FeatureSM2Deploy 表示部署目标支持零信 SM2 双证书包的自动部署。
const FeatureSM2Deploy = pluginproto.FeatureSM2Deploy

// Manifest 是 Lua 插件脚本通过 `manifest` 子命令输出的协议描述。
type Manifest = pluginproto.DeployManifest

// ManifestDeployer 描述一个由 Lua 插件脚本提供的部署目标。
type ManifestDeployer = pluginproto.Deployer

// ManifestField 描述外部部署目标的配置字段，与内置 FieldDef 的 JSON 结构保持兼容。
type ManifestField = pluginproto.DeployField

// ManifestOption 是下拉选项。
type ManifestOption = pluginproto.DeployOption

// ManifestCondition 描述字段显示条件。
type ManifestCondition = pluginproto.DeployCondition

// ManifestObjectRule 声明部署对象字段语义。
type ManifestObjectRule = pluginproto.DeployObjectRule

// DiscoverConfig 是外部部署 Lua 插件扫描配置。
type DiscoverConfig struct {
	// Dir 是插件目录。
	Dir string
	// MemoryLimitMB 是单个脚本进程的常驻内存上限，<=0 表示不限制。
	MemoryLimitMB int
	// Timeout 是单次 deploy 调用的超时时间。
	Timeout time.Duration
	// ManifestTimeout 是 manifest 探测超时时间，默认 10 秒。
	ManifestTimeout time.Duration
	// MaxOutputKB 是插件输出日志上限，默认 64 KB。
	MaxOutputKB int
	// KnownIDs 是主程序内置的部署类型 ID，用于避免插件覆盖内置实现。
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
		c.Timeout = 300 * time.Second
	}
	if c.ManifestTimeout <= 0 {
		c.ManifestTimeout = 10 * time.Second
	}
	if c.MaxOutputKB <= 0 {
		c.MaxOutputKB = 64
	}
	return c
}

func (c DiscoverConfig) isReserved(deployer ManifestDeployer) bool {
	if len(c.KnownIDs) == 0 {
		return false
	}
	if c.KnownIDs[normalize(deployer.ID)] {
		return true
	}
	for _, alias := range deployer.Aliases {
		if c.KnownIDs[normalize(alias)] {
			return true
		}
	}
	return false
}

// DiscoverResult 是部署插件扫描结果。
type DiscoverResult struct {
	Dir string `json:"dir"`
	// Deployers 是成功加载的部署目标数量。
	Deployers int `json:"deployers"`
	// Scripts 是成功加载的插件脚本数量。
	Scripts int      `json:"scripts"`
	Errors  []string `json:"errors,omitempty"`
	// Skipped 记录被内置实现覆盖而忽略的部署目标。
	Skipped []string `json:"skipped,omitempty"`
	// Disabled 记录已探测但被管理员停用、未注册到运行时的部署目标。
	Disabled []string `json:"disabled,omitempty"`
	// DisabledFiles 记录被管理员停用、未探测的插件脚本文件名。
	DisabledFiles []string `json:"disabled_files,omitempty"`
}
