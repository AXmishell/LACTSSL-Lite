// Package plugins 内嵌官方插件脚本，是插件主体而不是宿主框架。
package plugins

import "embed"

//go:embed scripts/dns/*.lua scripts/deploy/*.lua scripts/notify/*.lua
var Scripts embed.FS
