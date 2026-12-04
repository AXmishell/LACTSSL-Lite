// Package builtin 保留插件管理器的兼容入口。
//
// 官方 DNS / 部署 / 通知能力已全部迁移到 Lua 插件，主程序不再包含
// 任何 in-process Go provider 实现。Sync* 函数保留签名供 manager 调用，
// 实际注册由统一的外部插件扫描流程完成。
package builtin

import "strings"

// IDSet 把配置中的 ID 列表转换为小写集合。
func IDSet(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.ToLower(strings.TrimSpace(id))
		if id != "" {
			out[id] = true
		}
	}
	return out
}

// SyncDNS 保留兼容签名。官方 DNS 服务商由 Lua 插件提供，不存在 Go 内置实现。
func SyncDNS(available, enabled bool, ids map[string]bool) error {
	return nil
}

// SyncDeploy 保留兼容签名。官方部署目标由 Lua 插件提供，不存在 Go 内置实现。
func SyncDeploy(available, enabled bool, ids map[string]bool) error {
	return nil
}

// SyncNotify 保留兼容签名。官方通知渠道由 Lua 插件提供，不存在 Go 内置实现。
func SyncNotify(available, enabled bool, ids map[string]bool) error {
	return nil
}
