// Package plugins 提供内嵌的官方插件仓库索引。
//
// 索引文件 plugins/plugins.json 同时用于 GitHub 发布与程序内置：
// 仓库地址不可用时，插件页仍可展示官方目录；安装时先按索引校验 Lua 的
// SHA-256，再信任 Lua 首行注释中的配套文件哈希并逐项校验。
package plugins

import _ "embed"

// IndexJSON 是内嵌的 plugins/plugins.json 原始内容。
//
//go:embed plugins.json
var IndexJSON []byte
