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
)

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
