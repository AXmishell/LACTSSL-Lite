package acmeclient

import (
	"log/slog"

	"lactssl/internal/logging"
)

// acmeLogger 返回 ACME 组件日志器，统一写入系统底层日志。
func acmeLogger() *slog.Logger { return logging.Component("acme") }
