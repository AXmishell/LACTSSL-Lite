// Package i18n 提供插件协议消息的编解码与占位符格式化。
//
// 翻译由渲染方（宿主）负责：插件只保存稳定的 key 与参数，宿主按当前请求语言
// 查表渲染。本包不再内置语言目录，也不提供翻译查询 API。
package i18n

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Locale 是 BCP 47 语言标签，例如 zh-CN、zh-TW、en-US、ja-JP。
// 仅用于调用方类型兼容；本包不维护语言目录。
type Locale string

// Default 是默认语言，也是翻译缺失时的回退语言。
const Default Locale = "zh-CN"

// 常见语言常量，便于调用方避免拼写错误。
const (
	ZhCN Locale = "zh-CN"
	ZhTW Locale = "zh-TW"
	EnUS Locale = "en-US"
	RuRU Locale = "ru-RU"
	JaJP Locale = "ja-JP"
)

// 消息前缀用于区分普通文本与结构化消息。
const messagePrefix = "@@i18n:"

type encodedMessage struct {
	Key    string         `json:"key"`
	Params map[string]any `json:"params,omitempty"`
}

// Encode 把消息编码为可持久化的结构化文本。
// 数据库字段仍然是一个 TEXT，但内容与语言无关，渲染时按当前语言翻译。
func Encode(key string, params map[string]any) string {
	raw, err := json.Marshal(encodedMessage{Key: key, Params: params})
	if err != nil {
		return key
	}
	return messagePrefix + string(raw)
}

// Decode 判断并解析结构化消息。
func Decode(text string) (key string, params map[string]any, ok bool) {
	if !strings.HasPrefix(text, messagePrefix) {
		return "", nil, false
	}
	var message encodedMessage
	if err := json.Unmarshal([]byte(strings.TrimPrefix(text, messagePrefix)), &message); err != nil || message.Key == "" {
		return "", nil, false
	}
	return message.Key, message.Params, true
}

var placeholderRE = regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)

// Format 使用 params 替换文本中的 {name} 占位符，不查字典。
func Format(text string, params map[string]any) string {
	return placeholderRE.ReplaceAllStringFunc(text, func(match string) string {
		name := match[1 : len(match)-1]
		value, ok := params[name]
		if !ok {
			return match
		}
		return fmt.Sprint(value)
	})
}

// Error 是带 key 的错误，便于在 API 层按请求语言翻译。
type Error struct {
	Key    string
	Params map[string]any
	Raw    string
}

// Error 返回原始文本或 key，满足 error 接口。
// 翻译由宿主根据 Key/Params 完成，本包不再内置默认语言目录。
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Raw != "" {
		return e.Raw
	}
	return e.Key
}

// LocalizedMessage 返回错误携带的 key 与参数，供宿主的持久化逻辑识别。
func (e *Error) LocalizedMessage() (string, map[string]any) {
	if e == nil {
		return "", nil
	}
	return e.Key, e.Params
}

// E 构造一个可翻译错误。
func E(key string, pairs ...any) error {
	params := map[string]any{}
	for i := 0; i+1 < len(pairs); i += 2 {
		name, ok := pairs[i].(string)
		if !ok {
			continue
		}
		params[name] = pairs[i+1]
	}
	return &Error{Key: key, Params: params}
}

// EF 使用 fmt.Errorf 的格式构造原始错误，保持底层错误链。
func EF(format string, args ...any) error {
	return &Error{Raw: fmt.Sprintf(format, args...)}
}

// EncodeError 把错误转换为可持久化的消息：可翻译错误保存 key，其他错误保存原文。
func EncodeError(err error) string {
	if err == nil {
		return ""
	}
	var localized *Error
	if errors.As(err, &localized) && localized.Key != "" {
		return Encode(localized.Key, localized.Params)
	}
	return err.Error()
}

// ErrorText 返回错误文本：优先原始文本，其次 key，普通错误保持原文。
// locale 参数仅为签名兼容保留；翻译由宿主完成。
func ErrorText(_ Locale, err error) string {
	if err == nil {
		return ""
	}
	var localized *Error
	if errors.As(err, &localized) && localized != nil {
		if localized.Raw != "" {
			return localized.Raw
		}
		if localized.Key != "" {
			return localized.Key
		}
	}
	return err.Error()
}
