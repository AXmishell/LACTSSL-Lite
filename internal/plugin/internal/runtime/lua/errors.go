package luaplugin

import (
	"errors"

	sdk "lactssl/internal/plugin/sdk/i18n"
)

// errorText 保留可翻译错误的 key，供宿主按请求语言渲染；普通错误保持原文。
func errorText(err error) string {
	if err == nil {
		return ""
	}
	type localized interface {
		LocalizedMessage() (string, map[string]any)
	}
	var l localized
	if errors.As(err, &l) {
		if key, params := l.LocalizedMessage(); key != "" {
			return sdk.Encode(key, params)
		}
	}
	// 兼容尚未实现 LocalizedMessage 的 SDK 版本，直接读取 Error 的 key。
	var localizedErr *sdk.Error
	if errors.As(err, &localizedErr) && localizedErr != nil && localizedErr.Key != "" {
		return sdk.Encode(localizedErr.Key, localizedErr.Params)
	}
	return err.Error()
}
