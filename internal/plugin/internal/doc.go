// Package plugininternal 汇集插件体系的内部实现。
//
// 目录布局：
//
//	builtin/            内置能力兼容入口
//	host/{common,dns,deploy,notify}/  三类插件的注册表、发现与执行
//	manager/            插件发现与运行时状态管理
//	proto/              插件协议线格式（plugins/sdk/protocol 的宿主侧 alias）
//	whitelist/          条目启用白名单
//	luaplugins/         官方 Lua 脚本安装
//	runtime/            exec、sandbox、lua、discovery、registry、metadata、install、icon
//
// 外部包只能 import 根 façade lactssl/internal/plugin，不要直接 import
// internal/plugin/internal 下的任何子包；历史路径 façade 已删除。
package plugininternal
