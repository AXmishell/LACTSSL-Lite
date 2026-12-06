package contract

import "fmt"

// Error 是插件跨运行时返回的结构化错误。
// Code 用于宿主做稳定分支与多语言映射，Message 只用于日志与兜底展示。
type Error struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	Retryable bool           `json:"retryable,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Code == "" {
		return e.Message
	}
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

// NewError 构造一个结构化错误。
func NewError(code, message string) *Error {
	return &Error{Code: code, Message: message}
}

// WithRetryable 设置是否可重试并返回自身，便于链式构造。
func (e *Error) WithRetryable(retryable bool) *Error {
	if e != nil {
		e.Retryable = retryable
	}
	return e
}

// WithDetails 设置附加信息并返回自身。
func (e *Error) WithDetails(details map[string]any) *Error {
	if e != nil {
		e.Details = details
	}
	return e
}

// 常用错误码。插件可以返回自定义 code，宿主对未知 code 按 internal_error 处理。
const (
	CodeInvalidManifest = "invalid_manifest"
	CodeUnsupported     = "unsupported"
	CodeInvalidRequest  = "invalid_request"
	CodeAuthFailed      = "auth_failed"
	CodePermission      = "permission_denied"
	CodeNetwork         = "network_error"
	CodeValidation      = "validation_error"
	CodeConflict        = "conflict"
	CodeRateLimited     = "rate_limited"
	CodeInternal        = "internal_error"
)

// Errorf 构造带格式化消息的结构化错误。
func Errorf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}
