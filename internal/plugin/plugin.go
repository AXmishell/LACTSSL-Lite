// Package plugin 是 LACTSSL-Lite 插件体系的唯一对外 façade。
//
// 它把 DNS / 部署 / 通知三类插件的注册、发现、元数据、白名单、图标与
// 运行时入口收敛到单一包。真实实现位于 internal/plugin/internal，
// 外部包只能 import 本包，不得直接引用 internal 子包或历史路径。
package plugin

import (
	"context"
	"os/exec"
	"time"

	hostcommon "lactssl/internal/plugin/internal/host/common"
	deployimpl "lactssl/internal/plugin/internal/host/deploy"
	dnsimpl "lactssl/internal/plugin/internal/host/dns"
	notifyimpl "lactssl/internal/plugin/internal/host/notify"
	luapluginsimpl "lactssl/internal/plugin/internal/luaplugins"
	managerimpl "lactssl/internal/plugin/internal/manager"
	protoimpl "lactssl/internal/plugin/internal/proto"
	repoimpl "lactssl/internal/plugin/internal/repo"
	execimpl "lactssl/internal/plugin/internal/runtime/exec"
	iconimpl "lactssl/internal/plugin/internal/runtime/icon"
	installimpl "lactssl/internal/plugin/internal/runtime/install"
	luapluginimpl "lactssl/internal/plugin/internal/runtime/lua"
	metadataimpl "lactssl/internal/plugin/internal/runtime/metadata"
	sandboximpl "lactssl/internal/plugin/internal/runtime/sandbox"
	whitelistimpl "lactssl/internal/plugin/internal/whitelist"
	contract "lactssl/internal/plugin/sdk/contract"
)

// InterfaceRef 是插件清单中声明的 v2 能力接口。
type InterfaceRef = contract.InterfaceRef

// v2 能力接口名称。插件内容只使用这些接口表达能力，不再使用 v1 能力位。
const (
	InterfaceDNSProvider = contract.InterfaceDNSProvider
	InterfaceDNSRecords  = contract.InterfaceDNSRecords
	InterfaceDeployer    = contract.InterfaceDeployer
	InterfaceNotifier    = contract.InterfaceNotifier
	InterfaceVerifyRead  = contract.InterfaceVerifyRead
	InterfaceVerifyWrite = contract.InterfaceVerifyWrite
	InterfacePlanner     = contract.InterfacePlanner
	InterfaceChallenger  = contract.InterfaceChallenger
	InterfaceOptions     = contract.InterfaceOptions
	InterfaceSM2Deploy   = contract.InterfaceSM2Deploy
)

const (
	// KindDNS 是 DNS 插件类别。
	KindDNS = managerimpl.KindDNS
	// KindDeploy 是部署插件类别。
	KindDeploy = managerimpl.KindDeploy
	// KindNotify 是通知插件类别。
	KindNotify = managerimpl.KindNotify
)

const (
	// SettingDNSDisabledFiles 是 DNS 文件级停用插件脚本的设置键。
	SettingDNSDisabledFiles = managerimpl.SettingDNSDisabledFiles
	// SettingDeployDisabledFiles 是部署文件级停用插件脚本的设置键。
	SettingDeployDisabledFiles = managerimpl.SettingDeployDisabledFiles
	// SettingNotifyDisabledFiles 是通知文件级停用插件脚本的设置键。
	SettingNotifyDisabledFiles = managerimpl.SettingNotifyDisabledFiles
)

// Manager 持有三类插件的发现结果与发现锁。
type Manager = managerimpl.Manager

// ManagerOptions 是插件管理器配置。
type ManagerOptions = managerimpl.Options

// KindOptions 是单类插件的发现与执行配置。
type KindOptions = managerimpl.KindOptions

// ManagerStore 是插件发现需要的最小存储接口。
type ManagerStore = managerimpl.Store

// Source 标识插件来源。
type Source = deployimpl.Source

const (
	// SourceBuiltin 表示编译进主程序的内置插件。
	SourceBuiltin = deployimpl.SourceBuiltin
	// SourceLua 表示外部 Lua 插件脚本。
	SourceLua = deployimpl.SourceLua
)

// DNSPlugin 是 DNS 服务商插件的统一接口。
type DNSPlugin = dnsimpl.Plugin

// DNSExternalProvider 是由 Lua 插件脚本提供的 DNS 服务商元数据。
type DNSExternalProvider = dnsimpl.ExternalProvider

// DNSDiscoverConfig 是外部 DNS 插件扫描配置。
type DNSDiscoverConfig = dnsimpl.DiscoverConfig

// DNSDiscoverResult 是 DNS 插件扫描结果。
type DNSDiscoverResult = dnsimpl.DiscoverResult

// DNSManifest 是 Lua 插件脚本通过 manifest 子命令输出的协议描述。
type DNSManifest = dnsimpl.Manifest

// DNSManifestField 描述外部服务商的配置字段。
type DNSManifestField = dnsimpl.ManifestField

// DNSManifestOption 是下拉选项。
type DNSManifestOption = dnsimpl.ManifestOption

// DNSManifestCondition 描述字段显示条件。
type DNSManifestCondition = dnsimpl.ManifestCondition

// DNSVerifier 是 DNS 插件可选的只读探测接口。
type DNSVerifier = dnsimpl.Verifier

// ErrDNSVerifyUnsupported 表示插件脚本未声明 verify.read / verify.write 能力接口。
var ErrDNSVerifyUnsupported = dnsimpl.ErrVerifyUnsupported

// Deployer 是证书部署目标的统一接口。
type Deployer = deployimpl.Deployer

// DeployVerifier 是部署目标可选实现的凭据探测接口。
type DeployVerifier = deployimpl.Verifier

// DeployExternalDeployer 是由 Lua 插件脚本提供的部署目标元数据。
type DeployExternalDeployer = deployimpl.ExternalDeployer

// DeployRequest 是一次部署请求。
type DeployRequest = deployimpl.Request

// DeployCertificate 是交给部署插件的最小证书材料。
type DeployCertificate = deployimpl.Certificate

// SM2Certificate 是零信 SM2 双证书包中签名/加密两套证书与私钥。
type SM2Certificate = deployimpl.SM2Certificate

// DeployOptionsRequest 是一次动态选项读取请求。
type DeployOptionsRequest = deployimpl.OptionsRequest

// DeployPlanRequest 是批量部署前的对象清单读取请求。
type DeployPlanRequest = deployimpl.PlanRequest

// DeployPlanObject 是一个可部署对象。
type DeployPlanObject = deployimpl.PlanObject

// DeployPlanResult 是目标系统当前可部署对象的清单。
type DeployPlanResult = deployimpl.PlanResult

// DeployChallengeRequest 是一次 HTTP-01 验证文件写入/清理请求。
type DeployChallengeRequest = deployimpl.ChallengeRequest

// DeployChallengeResult 是验证文件写入/清理的结果。
type DeployChallengeResult = deployimpl.ChallengeResult

// DeployDiscoverConfig 是外部部署插件扫描配置。
type DeployDiscoverConfig = deployimpl.DiscoverConfig

// DeployDiscoverResult 是部署插件扫描结果。
type DeployDiscoverResult = deployimpl.DiscoverResult

// DeployManifest 是 Lua 插件脚本通过 manifest 子命令输出的协议描述。
type DeployManifest = deployimpl.Manifest

// DeployManifestField 描述外部部署目标的配置字段。
type DeployManifestField = deployimpl.ManifestField

// DeployManifestOption 是下拉选项。
type DeployManifestOption = deployimpl.ManifestOption

// DeployManifestCondition 描述字段显示条件。
type DeployManifestCondition = deployimpl.ManifestCondition

// DeployObjectRule 声明部署对象字段语义。
type DeployObjectRule = deployimpl.ManifestObjectRule

var (
	// ErrDeployOptionsUnsupported 表示目标未实现动态选项读取。
	ErrDeployOptionsUnsupported = deployimpl.ErrOptionsUnsupported
	// ErrDeployPlanUnsupported 表示目标没有实现 plan 能力。
	ErrDeployPlanUnsupported = deployimpl.ErrPlanUnsupported
	// ErrDeployVerifyUnsupported 表示部署目标未声明 verify.read 能力接口或未实现只读探测。
	ErrDeployVerifyUnsupported = deployimpl.ErrVerifyUnsupported
	// ErrDeployChallengeUnsupported 表示部署目标未声明 challenger 能力接口或未实现验证文件写入。
	ErrDeployChallengeUnsupported = deployimpl.ErrChallengeUnsupported
)

// Notifier 是通知渠道的统一接口。
type Notifier = notifyimpl.Notifier

// NotifyExternalChannel 是由 Lua 插件脚本提供的通知渠道元数据。
type NotifyExternalChannel = notifyimpl.ExternalChannel

// NotifyDiscoverConfig 是外部通知插件扫描配置。
type NotifyDiscoverConfig = notifyimpl.DiscoverConfig

// NotifyDiscoverResult 是通知插件扫描结果。
type NotifyDiscoverResult = notifyimpl.DiscoverResult

// NotifyDefinition 描述一个通知渠道及其配置字段。
type NotifyDefinition = notifyimpl.Definition

// NotifyMessage 是一次通知内容。
type NotifyMessage = notifyimpl.Message

// NotifyField 描述通知渠道的配置字段。
type NotifyField = notifyimpl.Field

// NotifyManifest 是 Lua 插件脚本通过 manifest 子命令输出的协议描述。
type NotifyManifest = notifyimpl.Manifest

// NotifyManifestChannel 描述一个由 Lua 插件脚本提供的通知渠道。
type NotifyManifestChannel = notifyimpl.ManifestChannel

// WhitelistService 是一类插件白名单的读写入口。
type WhitelistService = whitelistimpl.Service

// WhitelistSpec 描述一类插件白名单的差异。
type WhitelistSpec = whitelistimpl.Spec

// WhitelistSettings 是白名单需要的最小设置存储接口。
type WhitelistSettings = whitelistimpl.Settings

// DNSProviderManifest 是缓存中的 DNS 服务商 manifest。
type DNSProviderManifest = protoimpl.DNSProvider

// DeployerManifest 是缓存中的部署目标 manifest。
type DeployerManifest = protoimpl.Deployer

// NotifyChannelManifest 是缓存中的通知渠道 manifest。
type NotifyChannelManifest = protoimpl.NotifyChannel

// VerifyCheck 是一项可用性检查结果。
type VerifyCheck = protoimpl.VerifyCheck

// VerifyResponse 是插件返回的可用性验证结果。
type VerifyResponse = protoimpl.VerifyResponse

// MetadataEntry 是单个插件条目的 manifest 快照。
type MetadataEntry = metadataimpl.Entry

// IconMaxBytes 是单张图标的解码后大小上限。
const IconMaxBytes = iconimpl.MaxBytes

// NewManager 创建插件发现与运行时状态管理器。
func NewManager(opts ManagerOptions, store ManagerStore) *Manager {
	return managerimpl.New(opts, store)
}

// DisabledFilesSetting 返回某类插件的文件级停用设置键。
func DisabledFilesSetting(kind string) string {
	return managerimpl.DisabledFilesSetting(kind)
}

// RegisterDNS 注册内置 DNS 插件。重复的 ID 或别名会 panic。
func RegisterDNS(p DNSPlugin) { dnsimpl.Register(p) }

// RegisterDNSExternal 注册外部 DNS 插件，返回注册冲突等错误。
func RegisterDNSExternal(p DNSPlugin) error { return dnsimpl.RegisterExternal(p) }

// LookupDNS 按 ID 或别名查找 DNS 插件。
func LookupDNS(name string) (DNSPlugin, bool) { return dnsimpl.Lookup(name) }

// HasDNS 判断 DNS 插件是否已注册（含别名）。
func HasDNS(name string) bool { return dnsimpl.Has(name) }

// ListDNS 返回按 ID 排序的全部 DNS 插件。
func ListDNS() []DNSPlugin { return dnsimpl.List() }

// UnregisterDNSSource 移除指定来源的全部 DNS 插件。
func UnregisterDNSSource(source Source) { dnsimpl.UnregisterSource(source) }

// RegisterDeployer 注册内置部署目标。重复的 ID 或别名会 panic。
func RegisterDeployer(p Deployer) { deployimpl.Register(p) }

// RegisterDeployerExternal 注册外部部署目标，返回注册冲突等错误。
func RegisterDeployerExternal(p Deployer) error { return deployimpl.RegisterExternal(p) }

// LookupDeployer 按 ID 或别名查找部署目标。
func LookupDeployer(name string) (Deployer, bool) { return deployimpl.Lookup(name) }

// HasDeployer 判断部署目标是否已注册（含别名）。
func HasDeployer(name string) bool { return deployimpl.Has(name) }

// ListDeployers 返回按 ID 排序的全部部署目标。
func ListDeployers() []Deployer { return deployimpl.List() }

// UnregisterDeploySource 移除指定来源的全部部署目标。
func UnregisterDeploySource(source Source) { deployimpl.UnregisterSource(source) }

// RegisterNotifier 注册内置通知渠道。重复的 ID 或别名会 panic。
func RegisterNotifier(n Notifier) { notifyimpl.Register(n) }

// RegisterNotifierExternal 注册外部通知渠道，返回注册冲突等错误。
func RegisterNotifierExternal(n Notifier) error { return notifyimpl.RegisterExternal(n) }

// LookupNotifier 按 ID 或别名查找通知渠道。
func LookupNotifier(name string) (Notifier, bool) { return notifyimpl.Lookup(name) }

// HasNotifier 判断通知渠道是否已注册（含别名）。
func HasNotifier(name string) bool { return notifyimpl.Has(name) }

// ListNotifiers 返回按 ID 排序的全部通知渠道。
func ListNotifiers() []Notifier { return notifyimpl.List() }

// UnregisterNotifySource 移除指定来源的全部通知渠道。
func UnregisterNotifySource(source Source) { notifyimpl.UnregisterSource(source) }

// BuiltinDNSProviders 返回按 ID 排序的内置 DNS 服务商元数据。
func BuiltinDNSProviders() []DNSExternalProvider { return dnsimpl.BuiltinProviders() }

// BuiltinDNSProviderInfo 查找内置 DNS 服务商元数据，支持别名。
func BuiltinDNSProviderInfo(id string) (DNSExternalProvider, bool) {
	return dnsimpl.BuiltinProviderInfo(id)
}

// BuiltinDNSProviderIDs 返回全部内置 DNS 服务商 ID（不含别名）。
func BuiltinDNSProviderIDs() map[string]bool { return dnsimpl.BuiltinProviderIDs() }

// ExternalDNSProviders 返回已加载的外部 DNS 服务商，按 ID 排序。
func ExternalDNSProviders() []DNSExternalProvider { return dnsimpl.ExternalProviders() }

// ExternalEnabledDNSProviders 返回已启用并注册到运行时的外部 DNS 服务商。
func ExternalEnabledDNSProviders() []DNSExternalProvider {
	return dnsimpl.ExternalEnabledProviders()
}

// ExternalDNSProviderInfo 查找外部 DNS 服务商元数据，支持别名。
func ExternalDNSProviderInfo(id string) (DNSExternalProvider, bool) {
	return dnsimpl.ExternalProviderInfo(id)
}

// ExternalDNSScripts 返回已加载的 DNS 插件脚本数量。
func ExternalDNSScripts() int { return dnsimpl.ExternalScripts() }

// InspectDNSScript 探测并校验单个 DNS 插件脚本。
func InspectDNSScript(path string, cfg DNSDiscoverConfig) (DNSManifest, string, error) {
	return dnsimpl.InspectScript(path, cfg)
}

// DiscoverDNS 扫描插件目录并重建外部 DNS 插件注册表。
func DiscoverDNS(cfg DNSDiscoverConfig) DNSDiscoverResult { return dnsimpl.Discover(cfg) }

// BuiltinDeployers 返回按 ID 排序的内置部署目标元数据。
func BuiltinDeployers() []DeployExternalDeployer { return deployimpl.BuiltinDeployers() }

// BuiltinDeployerInfo 查找内置部署目标元数据，支持别名。
func BuiltinDeployerInfo(id string) (DeployExternalDeployer, bool) {
	return deployimpl.BuiltinDeployerInfo(id)
}

// BuiltinDeployerIDs 返回全部内置部署目标 ID（不含别名）。
func BuiltinDeployerIDs() map[string]bool { return deployimpl.BuiltinDeployerIDs() }

// ExternalDeployers 返回已探测到的全部外部部署目标，按 ID 排序。
func ExternalDeployers() []DeployExternalDeployer { return deployimpl.ExternalDeployers() }

// ExternalEnabledDeployers 返回已启用并注册到运行时的外部部署目标。
func ExternalEnabledDeployers() []DeployExternalDeployer {
	return deployimpl.ExternalEnabledDeployers()
}

// ExternalDeployerInfo 查找外部部署目标元数据，支持别名。
func ExternalDeployerInfo(id string) (DeployExternalDeployer, bool) {
	return deployimpl.ExternalDeployerInfo(id)
}

// ExternalDeployScripts 返回已加载的部署插件脚本数量。
func ExternalDeployScripts() int { return deployimpl.ExternalDeployScripts() }

// InspectDeployScript 探测并校验单个部署插件脚本。
func InspectDeployScript(path string, cfg DeployDiscoverConfig) (DeployManifest, string, error) {
	return deployimpl.InspectScript(path, cfg)
}

// DiscoverDeploy 扫描插件目录并重建外部部署插件注册表。
func DiscoverDeploy(cfg DeployDiscoverConfig) DeployDiscoverResult { return deployimpl.Discover(cfg) }

// ListDeployOptions 调用外部部署插件脚本的 options 子命令。
func ListDeployOptions(ctx context.Context, id string, req DeployOptionsRequest) ([]DeployManifestOption, error) {
	return deployimpl.ListOptions(ctx, id, req)
}

// PlanDeploy 调用外部部署插件脚本的 plan 子命令读取可部署对象。
func PlanDeploy(ctx context.Context, id string, req DeployPlanRequest) (DeployPlanResult, error) {
	return deployimpl.Plan(ctx, id, req)
}

// WriteDeployChallenge 调用外部部署插件脚本写入或清理 HTTP-01 验证文件。
func WriteDeployChallenge(ctx context.Context, id string, req DeployChallengeRequest) (DeployChallengeResult, error) {
	return deployimpl.Challenge(ctx, id, req)
}

// BuiltinNotifyChannels 返回按 ID 排序的内置通知渠道元数据。
func BuiltinNotifyChannels() []NotifyExternalChannel { return notifyimpl.BuiltinChannels() }

// BuiltinNotifyChannelInfo 查找内置通知渠道元数据，支持别名。
func BuiltinNotifyChannelInfo(id string) (NotifyExternalChannel, bool) {
	return notifyimpl.BuiltinChannelInfo(id)
}

// BuiltinNotifyChannelIDs 返回全部内置通知渠道 ID（不含别名）。
func BuiltinNotifyChannelIDs() map[string]bool { return notifyimpl.BuiltinChannelIDs() }

// ExternalNotifyChannels 返回已探测到的全部外部通知渠道，按 ID 排序。
func ExternalNotifyChannels() []NotifyExternalChannel { return notifyimpl.ExternalChannels() }

// ExternalNotifyChannelInfo 查找外部通知渠道元数据，支持别名。
func ExternalNotifyChannelInfo(id string) (NotifyExternalChannel, bool) {
	return notifyimpl.ExternalChannelInfo(id)
}

// ExternalNotifyScripts 返回已加载的通知插件脚本数量。
func ExternalNotifyScripts() int { return notifyimpl.ExternalScripts() }

// InspectNotifyScript 探测并校验单个通知插件脚本。
func InspectNotifyScript(path string, cfg NotifyDiscoverConfig) (NotifyManifest, string, error) {
	return notifyimpl.InspectScript(path, cfg)
}

// DiscoverNotify 扫描插件目录并重建外部通知渠道注册表。
func DiscoverNotify(cfg NotifyDiscoverConfig) NotifyDiscoverResult {
	return notifyimpl.Discover(cfg)
}

// EnabledNotifyChannels 返回已启用的内置与外部渠道，按 ID 排序并去重。
func EnabledNotifyChannels() []NotifyExternalChannel { return notifyimpl.EnabledChannels() }

// NotifyDefinitionByID 查找渠道元数据，支持别名，包括已停用的外部渠道。
func NotifyDefinitionByID(id string) (NotifyDefinition, bool) {
	return notifyimpl.DefinitionByID(id)
}

// NotifySecretFields 返回渠道需要加密保存、接口脱敏的字段列表。
func NotifySecretFields(id string) []string { return notifyimpl.SecretFields(id) }

// NotifyIsSecretField 判断渠道字段是否为敏感字段。
func NotifyIsSecretField(channel, field string) bool {
	return notifyimpl.IsSecretField(channel, field)
}

// SendNotify 按渠道 ID 发送一条通知。
func SendNotify(channel string, cfg map[string]any, msg NotifyMessage) error {
	return notifyimpl.Send(channel, cfg, msg)
}

// BuiltinNotifyChannelIDList 返回内置通知渠道 ID 列表的副本。
func BuiltinNotifyChannelIDList() []string { return notifyimpl.BuiltinChannelIDList() }

// NewWhitelist 创建一类插件白名单服务。
func NewWhitelist(spec WhitelistSpec, settings WhitelistSettings) *WhitelistService {
	return whitelistimpl.New(spec, settings)
}

// SafePluginPath 把文件名拼到目录下，拒绝路径穿越。
func SafePluginPath(dir, name string) (string, error) { return installimpl.SafePath(dir, name) }

// IconMIME 返回扩展名对应的白名单 MIME，空字符串表示不支持。
func IconMIME(ext string) string { return iconimpl.MIME(ext) }

// IconExt 返回 MIME 对应的文件扩展名，空字符串表示不支持。
func IconExt(mime string) string { return iconimpl.Ext(mime) }

// IconEncodeDataURI 把图标字节编码为 data URI。
func IconEncodeDataURI(mime string, raw []byte) string { return iconimpl.EncodeDataURI(mime, raw) }

// ParseIconPath 解析包内图标路径 icons/<id><ext>。
func ParseIconPath(name string) (id, ext string, ok bool) { return iconimpl.ParsePath(name) }

// MetadataProvider 返回 DNS 服务商缓存。
func MetadataProvider(id string) (DNSProviderManifest, bool) { return metadataimpl.Provider(id) }

// MetadataDeployer 返回部署目标缓存。
func MetadataDeployer(id string) (DeployerManifest, bool) { return metadataimpl.Deployer(id) }

// MetadataChannel 返回通知渠道缓存。
func MetadataChannel(id string) (NotifyChannelManifest, bool) { return metadataimpl.Channel(id) }

// MetadataReset 清空缓存，仅供测试或显式重载使用。
func MetadataReset() { metadataimpl.Reset() }

// MetadataReplaceKind 用一批条目替换某个 kind 的全部缓存。
func MetadataReplaceKind(kind string, entries []MetadataEntry) {
	metadataimpl.ReplaceKind(kind, entries)
}

// MetadataPut 把任意 manifest 条目编码后写入缓存。
func MetadataPut(kind, id, version, name string, value any) error {
	return metadataimpl.Put(kind, id, version, name, value)
}

// MetadataUpsert 写入或覆盖单个缓存条目。
func MetadataUpsert(entry MetadataEntry) { metadataimpl.Upsert(entry) }

// MetadataGet 返回指定条目的缓存。
func MetadataGet(kind, id string) (MetadataEntry, bool) { return metadataimpl.Get(kind, id) }

// MetadataDelete 删除单个缓存条目。
func MetadataDelete(kind, id string) { metadataimpl.Delete(kind, id) }

// ContractDescribe 是 v2 契约脚本的清单与已实现方法。
type ContractDescribe = hostcommon.Describe

// DescribeContractScript 在沙箱中读取 v2 契约脚本的清单与已实现方法。
// timeout <= 0 时使用 10 秒兜底。
func DescribeContractScript(ctx context.Context, path string, timeout time.Duration) (ContractDescribe, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return hostcommon.DescribeContract(ctx, path, execimpl.Options{
		Timeout:     timeout,
		MaxOutputKB: 1024,
	})
}

// SetProcessGroup 让子进程运行在独立进程组中。
func SetProcessGroup(cmd *exec.Cmd) { execimpl.SetProcessGroup(cmd) }

// KillProcessGroup 结束指定进程所在进程组。
func KillProcessGroup(pid int) { execimpl.KillProcessGroup(pid) }

// MigratedDNSIDs 返回已经由 Lua 脚本替代的内置 DNS provider ID。
func MigratedDNSIDs() map[string]bool { return luapluginsimpl.MigratedDNSIDs() }

// MigratedDeployIDs 返回已经由 Lua 脚本替代的内置部署目标 ID。
func MigratedDeployIDs() map[string]bool { return luapluginsimpl.MigratedDeployIDs() }

// SetSandboxLauncher 设置主程序路径，用于启动隐藏的 __plugin_sandbox 子命令。
func SetSandboxLauncher(path string) { execimpl.SandboxLauncher = path }

// RunSandboxCommand 解析宿主传入的沙箱参数并执行插件脚本进程。
func RunSandboxCommand(args []string) error { return sandboximpl.RunCommand(args) }

// RunLuaMain 是 `lactssl __lua_run <script> <action>` 的入口。
func RunLuaMain(args []string) int { return luapluginimpl.Main(args) }

// RepoIndex 是插件仓库索引。
type RepoIndex = repoimpl.Index

// RepoEntry 是索引中的单个插件条目。
type RepoEntry = repoimpl.Entry

// RepoDownloadOptions 控制一次仓库插件下载。
type RepoDownloadOptions = repoimpl.DownloadOptions

// RepoDownloadResult 是一次仓库插件下载的产物。
type RepoDownloadResult = repoimpl.DownloadResult

// DefaultRepoIndexURL 返回插件仓库索引地址。
func DefaultRepoIndexURL() string { return repoimpl.DefaultIndexURL }

// DefaultRepoIndexSHA256 返回构建时写入的索引哈希；未嵌入或非法时为空。
func DefaultRepoIndexSHA256() string { return repoimpl.DefaultIndexSHA256() }

// DefaultRepoDownloadURL 返回插件文件的首选下载基地址。
func DefaultRepoDownloadURL() string { return repoimpl.DefaultDownloadURL }

// DefaultRepoDownloadURLs 返回插件文件的默认下载基地址列表，按尝试顺序排列。
func DefaultRepoDownloadURLs() []string { return repoimpl.DefaultDownloadURLs() }

// ParseRepoIndex 解析并校验插件仓库索引。
func ParseRepoIndex(data []byte) (RepoIndex, error) { return repoimpl.Parse(data) }

// FetchRepoIndex 拉取并解析插件仓库索引。
func FetchRepoIndex(ctx context.Context, indexURL string) (RepoIndex, error) {
	return repoimpl.Fetch(ctx, indexURL)
}

// FetchRepoIndexVerified 拉取并解析插件仓库索引，并校验索引文件哈希。
// expectedSHA256 为空时等同于 FetchRepoIndex。
func FetchRepoIndexVerified(ctx context.Context, indexURL, expectedSHA256 string) (RepoIndex, error) {
	return repoimpl.FetchVerified(ctx, indexURL, expectedSHA256)
}

// FindRepoEntry 按 kind/id 查找索引条目。
func FindRepoEntry(index RepoIndex, kind, id string) (RepoEntry, bool) {
	return repoimpl.Find(index, kind, id)
}

// DownloadRepoPlugin 下载并校验仓库插件的 Lua，并尝试下载配套文件。
func DownloadRepoPlugin(ctx context.Context, entry RepoEntry, opts RepoDownloadOptions) (RepoDownloadResult, error) {
	return repoimpl.Download(ctx, entry, opts)
}

// CanonicalizeRepoFile 把插件文件换行统一为 LF，保证落盘摘要与索引一致。
func CanonicalizeRepoFile(data []byte) []byte { return repoimpl.Canonicalize(data) }
