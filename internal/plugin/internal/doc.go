// Package plugininternal 汇集插件体系的内部实现。
//
// 目录布局：
//
//	builtin/            内置能力兼容入口
//	host/{common,dns,deploy,notify}/  三类插件的注册表、发现与执行
//	manager/            插件发现与运行时状态管理
//	proto/              插件协议线格式（internal/plugin/sdk/protocol 的宿主侧 alias）
//	repo/               插件仓库索引解析、Lua 下载与哈希校验
//	whitelist/          条目启用白名单
//	luaplugins/         官方插件迁移与退役 ID 清单
//	runtime/            exec、sandbox、lua、discovery、registry、metadata、install、icon
//	sdk/                插件协议、出站请求与消息 i18n（可被 internal 其他包直接引用）
//
// 外部包只能 import 根 façade lactssl/internal/plugin，不要直接 import
// internal/plugin/internal 下的任何子包；历史路径 façade 已删除。
// 插件元数据位于上级 internal/plugin/catalog，仅供构建与校验工具使用，
// 不参与运行时，因此也不由 façade 转发。
package plugininternal
