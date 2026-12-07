// Package pluginproto 定义 LACTSSL-Lite 插件协议 v1 的线格式。
//
// 协议结构以外部插件 SDK 的 internal/plugin/sdk/protocol 为唯一来源，本包只做
// type/const alias，避免宿主与 SDK 出现两份定义。
package pluginproto

import protocol "lactssl/internal/plugin/sdk/protocol"

// ProtocolVersion 是当前插件协议版本。
const ProtocolVersion = protocol.ProtocolVersion

// 插件脚本进程的环境变量约定。
const (
	// MemoryLimitEnv 是主程序传入的常驻内存预算（字节）。
	MemoryLimitEnv = protocol.MemoryLimitEnv
	// ProtocolEnv 是主程序传入的协议版本。
	ProtocolEnv = protocol.ProtocolEnv
)

const (
	VerifyStatusOK          = protocol.VerifyStatusOK
	VerifyStatusFailed      = protocol.VerifyStatusFailed
	VerifyStatusSkipped     = protocol.VerifyStatusSkipped
	VerifyStatusUnsupported = protocol.VerifyStatusUnsupported
	VerifyStatusError       = protocol.VerifyStatusError
)

type VerifyCheck = protocol.VerifyCheck
type VerifyResponse = protocol.VerifyResponse
