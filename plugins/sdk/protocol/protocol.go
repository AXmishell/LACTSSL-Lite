// Package protocol 定义 LACTSSL-Lite 插件协议 v1 的线格式。
//
// 该包不依赖任何第三方库，主程序与插件仓库都直接引用它，
// 避免协议结构出现两份定义。
package protocol

// ProtocolVersion 是当前插件协议版本。
const ProtocolVersion = "v1"

// Lua 插件进程的环境变量约定。
const (
	// MemoryLimitEnv 是主程序传入的常驻内存预算（字节）。
	MemoryLimitEnv = "LACTSSL_LITE_PLUGIN_MEMORY_LIMIT"
	// ProtocolEnv 是主程序传入的协议版本。
	ProtocolEnv = "LACTSSL_LITE_PLUGIN_PROTOCOL"
	// DeployFeaturesEnv 是主程序声明的部署插件特性列表（逗号分隔）。
	DeployFeaturesEnv = "LACTSSL_LITE_DEPLOY_PLUGIN_FEATURES"
	// DNSFeaturesEnv 是主程序声明的 DNS 插件特性列表（逗号分隔）。
	DNSFeaturesEnv = "LACTSSL_LITE_DNS_PLUGIN_FEATURES"
)

// FeatureMergedDeployers 告知部署插件脚本只输出合并后的规范目标。
const FeatureMergedDeployers = "merged-deployers-v1"

// FeatureDynamicOptions 告知部署插件脚本宿主支持 options 子命令和
// fields[].options_source / multiple 元数据。旧版宿主不会声明该特性，
// 脚本因此继续输出与旧版完全一致的 manifest。
const FeatureDynamicOptions = "dynamic-options-v1"

// FeatureVerify 表示服务商/部署目标支持 verify 子命令的只读探测。
const FeatureVerify = "verify-v1"

// FeatureVerifyWrite 表示 verify 子命令支持 mode=write：在同一个插件脚本进程内
// 完成临时 TXT 记录的写入与清理，复用 provider 实例、鉴权结果与连接。
// 宿主未声明该特性时，脚本继续只提供只读探测能力。
const FeatureVerifyWrite = "verify-write-v1"

// FeaturePlan 表示宿主支持 plan 子命令，可在批量部署前读取可部署对象。
const FeaturePlan = "plan-v1"

// FeatureChallengeWrite 表示部署目标支持 HTTP-01 验证文件的写入与清理，
// 宿主通过 challenge 子命令把 keyAuth 写到目标站点的
// .well-known/acme-challenge/<token> 并在需要时删除。
const FeatureChallengeWrite = "challenge-write-v1"

// FeatureSM2Deploy 表示部署目标支持零信 SM2 双证书包的自动部署。
const FeatureSM2Deploy = "sm2-deploy-v1"

// FeatureRecordWrite 表示 present / cleanup 请求可以携带 record_name、
// record_value、record_type，从而写入任意名称与值的记录（例如 ZoTrus 风格的
// 自定义 TXT 记录）。宿主在环境变量中声明该特性；服务商在 manifest 的
// capabilities 中声明同名能力后，宿主才会把任意记录交给该服务商。
// 未声明能力的旧脚本继续使用标准的 _acme-challenge.<domain> 计算方式。
const FeatureRecordWrite = "record-write-v1"

// 验证检查项状态。
const (
	VerifyStatusOK          = "ok"
	VerifyStatusFailed      = "failed"
	VerifyStatusSkipped     = "skipped"
	VerifyStatusUnsupported = "unsupported"
	VerifyStatusError       = "error"
)

// VerifyCheck 是一项只读探测结果。
type VerifyCheck struct {
	Key     string `json:"key"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// VerifyResponse 是 verify 子命令的 stdout 响应。
type VerifyResponse struct {
	OK     bool          `json:"ok"`
	Checks []VerifyCheck `json:"checks"`
}
