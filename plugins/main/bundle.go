// Package plugins 内嵌官方插件脚本与元数据，是插件主体而不是宿主框架。
package plugins

import "embed"

//go:embed plugins
var Scripts embed.FS
