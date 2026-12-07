// Package contract 定义 LACTSSL-Lite 插件能力契约 v2。
//
// 该包与执行运行时无关：既不依赖 Lua，也不依赖宿主内部实现。它只描述
// 「插件声明了哪些能力接口、每个接口的版本、需要哪些权限，以及宿主如何
// 校验和协商这些声明」。Lua、WASM 或未来其他运行时都只是契约的实现后端。
package contract

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	// Schema 是当前插件清单的契约版本。
	Schema = "lactssl.plugin/v2"
	// SchemaVersion 是 Schema 的整数形式，便于索引与日志使用。
	SchemaVersion = 2
)

// 运行时名称。契约允许的运行时是开放的，宿主通过 HostSupport 决定实际支持哪些。
const (
	RuntimeLua    = "lua"
	RuntimeWASM   = "wasm"
	RuntimeNative = "native"
)

// Kind 是插件类别。
type Kind string

const (
	KindDNS    Kind = "dns"
	KindDeploy Kind = "deploy"
	KindNotify Kind = "notify"
)

// Valid 判断插件类别是否合法。
func (k Kind) Valid() bool {
	switch k {
	case KindDNS, KindDeploy, KindNotify:
		return true
	default:
		return false
	}
}

// CoreInterface 返回某类插件必须实现的核心能力接口。
func (k Kind) CoreInterface() string {
	switch k {
	case KindDNS:
		return InterfaceDNSProvider
	case KindDeploy:
		return InterfaceDeployer
	case KindNotify:
		return InterfaceNotifier
	default:
		return ""
	}
}

// Permission 是插件声明的能力权限。宿主在安装/启用时确认，在运行时强制。
type Permission string

const (
	PermissionNetworkHTTP    Permission = "network:http"
	PermissionNetworkHTTPS   Permission = "network:https"
	PermissionNetworkPrivate Permission = "network:private"
	PermissionDNSRead        Permission = "dns:read"
	PermissionDNSWrite       Permission = "dns:write"
	PermissionSMTP           Permission = "smtp"
	PermissionFTP            Permission = "ftp"
	PermissionFSWrite        Permission = "fs:write"
	PermissionCryptoSM2      Permission = "crypto:sm2"
	PermissionNotifySend     Permission = "notify:send"
)

var knownPermissions = map[Permission]struct{}{
	PermissionNetworkHTTP:    {},
	PermissionNetworkHTTPS:   {},
	PermissionNetworkPrivate: {},
	PermissionDNSRead:        {},
	PermissionDNSWrite:       {},
	PermissionSMTP:           {},
	PermissionFTP:            {},
	PermissionFSWrite:        {},
	PermissionCryptoSM2:      {},
	PermissionNotifySend:     {},
}

// Valid 判断权限名是否属于契约定义。
func (p Permission) Valid() bool {
	_, ok := knownPermissions[p]
	return ok
}

// KnownPermissions 返回全部已知权限，按字典序排序。
func KnownPermissions() []Permission {
	out := make([]Permission, 0, len(knownPermissions))
	for permission := range knownPermissions {
		out = append(out, permission)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// 能力接口名称。接口版本与清单 schema 版本相互独立。
const (
	InterfaceDNSProvider = "dns.provider"
	InterfaceDNSRecords  = "dns.records"
	InterfaceDeployer    = "deployer"
	InterfaceNotifier    = "notifier"
	InterfaceVerifyRead  = "verify.read"
	InterfaceVerifyWrite = "verify.write"
	InterfacePlanner     = "planner"
	InterfaceChallenger  = "challenger"
	InterfaceOptions     = "options"
	InterfaceSM2Deploy   = "sm2.deploy"
)

// InterfaceRef 是插件在清单中声明的一个能力接口。
type InterfaceRef struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Methods []string `json:"methods,omitempty"`
}

// Capability 描述宿主已知的一个能力接口。
type Capability struct {
	Name            string       `json:"name"`
	Version         Version      `json:"-"`
	Kinds           []Kind       `json:"kinds,omitempty"`
	RequiredMethods []string     `json:"required_methods,omitempty"`
	OptionalMethods []string     `json:"optional_methods,omitempty"`
	Permissions     []Permission `json:"permissions,omitempty"`
	Description     string       `json:"description,omitempty"`
}

// VersionString 返回能力当前主版本号，便于 JSON 展示。
func (c Capability) VersionString() string {
	return c.Version.String()
}

// AppliesTo 判断能力是否适用于某个插件类别。
func (c Capability) AppliesTo(kind Kind) bool {
	if len(c.Kinds) == 0 {
		return true
	}
	for _, item := range c.Kinds {
		if item == kind {
			return true
		}
	}
	return false
}

var capabilityList = []Capability{
	{
		Name:            InterfaceDNSProvider,
		Version:         NewVersion(1, 0),
		Kinds:           []Kind{KindDNS},
		RequiredMethods: []string{"present", "cleanup"},
		Permissions:     []Permission{PermissionDNSWrite},
		Description:     "写入与清理 DNS-01 验证记录。",
	},
	{
		Name:            InterfaceDNSRecords,
		Version:         NewVersion(1, 0),
		Kinds:           []Kind{KindDNS},
		RequiredMethods: []string{"present", "cleanup"},
		Description:     "写入与清理任意名称/类型的 DNS 记录。",
	},
	{
		Name:            InterfaceDeployer,
		Version:         NewVersion(1, 0),
		Kinds:           []Kind{KindDeploy},
		RequiredMethods: []string{"deploy"},
		Description:     "把证书部署到目标系统。网络权限由具体实现按实际协议声明。",
	},
	{
		Name:            InterfaceNotifier,
		Version:         NewVersion(1, 0),
		Kinds:           []Kind{KindNotify},
		RequiredMethods: []string{"send"},
		Description:     "发送一条通知。网络或 SMTP 权限由具体实现声明。",
	},
	{
		Name:            InterfaceVerifyRead,
		Version:         NewVersion(1, 0),
		Kinds:           []Kind{KindDNS, KindDeploy},
		RequiredMethods: []string{"verify"},
		Description:     "只读凭据与连通性探测。",
	},
	{
		Name:            InterfaceVerifyWrite,
		Version:         NewVersion(1, 0),
		Kinds:           []Kind{KindDNS},
		RequiredMethods: []string{"verify"},
		Description:     "在一个进程内完成临时记录写入、校验与清理。",
	},
	{
		Name:            InterfacePlanner,
		Version:         NewVersion(1, 0),
		Kinds:           []Kind{KindDeploy},
		RequiredMethods: []string{"plan"},
		Description:     "读取目标系统当前可部署对象。",
	},
	{
		Name:            InterfaceChallenger,
		Version:         NewVersion(1, 0),
		Kinds:           []Kind{KindDeploy},
		RequiredMethods: []string{"challenge"},
		Description:     "写入或清理 HTTP-01 验证文件。",
	},
	{
		Name:            InterfaceOptions,
		Version:         NewVersion(1, 0),
		Kinds:           []Kind{KindDeploy},
		RequiredMethods: []string{"options"},
		Description:     "读取动态配置选项。",
	},
	{
		Name:        InterfaceSM2Deploy,
		Version:     NewVersion(1, 0),
		Kinds:       []Kind{KindDeploy},
		Permissions: []Permission{PermissionCryptoSM2},
		Description: "部署零信 SM2 双证书包。",
	},
}

// Capabilities 返回宿主已知的全部能力接口。
func Capabilities() []Capability {
	out := make([]Capability, len(capabilityList))
	copy(out, capabilityList)
	return out
}

// LookupCapability 按名称查找能力接口。
func LookupCapability(name string) (Capability, bool) {
	name = strings.TrimSpace(name)
	for _, capability := range capabilityList {
		if capability.Name == name {
			return capability, true
		}
	}
	return Capability{}, false
}

// Manifest 是插件声明的能力契约。
type Manifest struct {
	Schema      string          `json:"schema"`
	Kind        Kind            `json:"kind"`
	ID          string          `json:"id"`
	Name        string          `json:"name,omitempty"`
	Version     string          `json:"version"`
	Runtime     string          `json:"runtime"`
	Entry       string          `json:"entry,omitempty"`
	Interfaces  []InterfaceRef  `json:"interfaces"`
	Permissions []Permission    `json:"permissions,omitempty"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
}

// IsV2 判断清单是否使用 v2 契约。
func IsV2(schema string) bool {
	return strings.EqualFold(strings.TrimSpace(schema), Schema)
}

// HasInterface 判断清单是否声明了指定能力接口。
func (m Manifest) HasInterface(name string) bool {
	for _, ref := range m.Interfaces {
		if ref.Name == name {
			return true
		}
	}
	return false
}

// Interface 返回指定能力接口的声明。
func (m Manifest) Interface(name string) (InterfaceRef, bool) {
	for _, ref := range m.Interfaces {
		if ref.Name == name {
			return ref, true
		}
	}
	return InterfaceRef{}, false
}

// Methods 返回指定能力接口声明的方法；未显式声明时回退到契约要求的方法。
func (m Manifest) Methods(name string) []string {
	if ref, ok := m.Interface(name); ok {
		if len(ref.Methods) > 0 {
			out := make([]string, len(ref.Methods))
			copy(out, ref.Methods)
			return out
		}
	}
	if capability, ok := LookupCapability(name); ok {
		out := make([]string, len(capability.RequiredMethods))
		copy(out, capability.RequiredMethods)
		return out
	}
	return nil
}

// DecodeMetadata 把 kind 专属元数据解码到目标结构。
func (m Manifest) DecodeMetadata(target any) error {
	if len(m.Metadata) == 0 {
		return nil
	}
	if err := json.Unmarshal(m.Metadata, target); err != nil {
		return fmt.Errorf("解析插件元数据失败: %w", err)
	}
	return nil
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,127}$`)
var semverPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`)

// Validate 校验清单自身的结构和能力声明。
func (m Manifest) Validate() error {
	if !IsV2(m.Schema) {
		return Errorf(CodeInvalidManifest, "不支持的插件契约 %q，需要 %q", m.Schema, Schema)
	}
	if !m.Kind.Valid() {
		return Errorf(CodeInvalidManifest, "插件类别非法: %q", m.Kind)
	}
	if !idPattern.MatchString(strings.TrimSpace(m.ID)) {
		return Errorf(CodeInvalidManifest, "插件 ID 非法: %q", m.ID)
	}
	if !semverPattern.MatchString(strings.TrimSpace(m.Version)) {
		return Errorf(CodeInvalidManifest, "插件版本格式不合法: %q", m.Version)
	}
	if runtime := strings.TrimSpace(m.Runtime); runtime == "" {
		return Errorf(CodeInvalidManifest, "插件未声明运行时")
	}
	if len(m.Interfaces) == 0 {
		return Errorf(CodeInvalidManifest, "插件未声明任何能力接口")
	}
	if len(m.Interfaces) > 16 {
		return Errorf(CodeInvalidManifest, "能力接口数量超过 16")
	}

	seen := map[string]bool{}
	for _, ref := range m.Interfaces {
		name := strings.TrimSpace(ref.Name)
		if name == "" {
			return Errorf(CodeInvalidManifest, "能力接口名称为空")
		}
		if seen[name] {
			return Errorf(CodeInvalidManifest, "能力接口重复: %q", name)
		}
		seen[name] = true

		capability, ok := LookupCapability(name)
		if !ok {
			return Errorf(CodeInvalidManifest, "未知能力接口: %q", name)
		}
		if !capability.AppliesTo(m.Kind) {
			return Errorf(CodeInvalidManifest, "能力接口 %q 不适用于插件类别 %q", name, m.Kind)
		}
		if _, err := ParseVersion(ref.Version); err != nil {
			return Errorf(CodeInvalidManifest, "能力接口 %q 版本非法: %v", name, err)
		}
		if err := validateMethods(name, ref.Methods, capability); err != nil {
			return err
		}
	}

	if len(m.Permissions) > 32 {
		return Errorf(CodeInvalidManifest, "权限数量超过 32")
	}
	permissionSeen := map[Permission]bool{}
	for _, permission := range m.Permissions {
		if !permission.Valid() {
			return Errorf(CodeInvalidManifest, "未知权限: %q", permission)
		}
		if permissionSeen[permission] {
			return Errorf(CodeInvalidManifest, "权限重复: %q", permission)
		}
		permissionSeen[permission] = true
	}
	// 能力接口隐含的权限必须显式声明，确保宿主按清单授予最小权限，
	// 而不是在运行期猜测插件需要什么。
	for _, ref := range m.Interfaces {
		capability, ok := LookupCapability(ref.Name)
		if !ok {
			continue
		}
		for _, permission := range capability.Permissions {
			if !permissionSeen[permission] {
				return Errorf(CodeInvalidManifest, "能力接口 %q 需要显式声明权限 %q", ref.Name, permission)
			}
		}
	}
	return nil
}

func validateMethods(interfaceName string, declared []string, capability Capability) error {
	allowed := map[string]bool{}
	for _, method := range capability.RequiredMethods {
		allowed[method] = true
	}
	for _, method := range capability.OptionalMethods {
		allowed[method] = true
	}
	seen := map[string]bool{}
	for _, method := range declared {
		method = strings.TrimSpace(method)
		if method == "" {
			return Errorf(CodeInvalidManifest, "能力接口 %q 包含空方法名", interfaceName)
		}
		if seen[method] {
			return Errorf(CodeInvalidManifest, "能力接口 %q 方法重复: %q", interfaceName, method)
		}
		seen[method] = true
		if !allowed[method] {
			return Errorf(CodeInvalidManifest, "能力接口 %q 不支持方法 %q", interfaceName, method)
		}
	}
	if len(declared) == 0 {
		return nil
	}
	for _, method := range capability.RequiredMethods {
		if !seen[method] {
			return Errorf(CodeInvalidManifest, "能力接口 %q 缺少必需方法 %q", interfaceName, method)
		}
	}
	return nil
}

// ValidateForKind 在 Validate 基础上校验类别专属约束。
func (m Manifest) ValidateForKind(kind Kind) error {
	if err := m.Validate(); err != nil {
		return err
	}
	if m.Kind != kind {
		return Errorf(CodeInvalidManifest, "插件类别为 %q，但被放入 %q 目录", m.Kind, kind)
	}
	core := kind.CoreInterface()
	if core == "" {
		return Errorf(CodeInvalidManifest, "未知插件类别: %q", kind)
	}
	if !m.HasInterface(core) {
		return Errorf(CodeInvalidManifest, "插件缺少核心能力接口 %q", core)
	}
	if len(m.Metadata) == 0 {
		return Errorf(CodeInvalidManifest, "插件缺少 %s 专属元数据", kind)
	}
	var probe map[string]any
	if err := json.Unmarshal(m.Metadata, &probe); err != nil {
		return Errorf(CodeInvalidManifest, "插件元数据不是合法 JSON 对象: %v", err)
	}
	if probe == nil {
		return Errorf(CodeInvalidManifest, "插件元数据不能为空对象")
	}
	return nil
}

// HostSupport 描述宿主支持的契约、运行时和能力版本。
type HostSupport struct {
	Schema       string             `json:"schema"`
	Runtimes     []string           `json:"runtimes"`
	Capabilities map[string]Version `json:"capabilities"`
}

// DefaultHostSupport 返回当前项目支持的能力集合。
func DefaultHostSupport() HostSupport {
	capabilities := make(map[string]Version, len(capabilityList))
	for _, capability := range capabilityList {
		capabilities[capability.Name] = capability.Version
	}
	return HostSupport{
		Schema:       Schema,
		Runtimes:     []string{RuntimeLua},
		Capabilities: capabilities,
	}
}

// SupportsRuntime 判断宿主是否支持指定运行时。
func (h HostSupport) SupportsRuntime(runtime string) bool {
	runtime = strings.TrimSpace(runtime)
	for _, item := range h.Runtimes {
		if item == runtime {
			return true
		}
	}
	return false
}

// SupportsCapability 判断宿主是否支持指定能力及版本。
func (h HostSupport) SupportsCapability(name string, version Version) bool {
	host, ok := h.Capabilities[name]
	if !ok {
		return false
	}
	return version.CompatibleWith(host)
}

// Negotiate 校验插件清单能否在当前宿主上运行。
func (m Manifest) Negotiate(host HostSupport) error {
	if !strings.EqualFold(strings.TrimSpace(host.Schema), Schema) {
		return Errorf(CodeUnsupported, "宿主契约版本不兼容: %q", host.Schema)
	}
	if !host.SupportsRuntime(m.Runtime) {
		return Errorf(CodeUnsupported, "宿主不支持运行时 %q", m.Runtime)
	}
	for _, ref := range m.Interfaces {
		version, err := ParseVersion(ref.Version)
		if err != nil {
			return Errorf(CodeInvalidManifest, "能力接口 %q 版本非法: %v", ref.Name, err)
		}
		if !host.SupportsCapability(ref.Name, version) {
			supported := host.Capabilities[ref.Name]
			if supported.IsZero() {
				return Errorf(CodeUnsupported, "宿主不支持能力接口 %q", ref.Name)
			}
			return Errorf(CodeUnsupported, "能力接口 %q 需要 %s，宿主最高支持 %s", ref.Name, version.String(), supported.String())
		}
	}
	return nil
}

// RequiredPermissions 汇总清单声明的权限与能力隐含权限，返回去重后的集合。
func (m Manifest) RequiredPermissions() []Permission {
	seen := map[Permission]bool{}
	for _, permission := range m.Permissions {
		seen[permission] = true
	}
	for _, ref := range m.Interfaces {
		capability, ok := LookupCapability(ref.Name)
		if !ok {
			continue
		}
		for _, permission := range capability.Permissions {
			seen[permission] = true
		}
	}
	out := make([]Permission, 0, len(seen))
	for permission := range seen {
		out = append(out, permission)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
