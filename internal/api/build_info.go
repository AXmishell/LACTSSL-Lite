package api

import (
	"os"
	"runtime"
	"time"
)

// 构建信息，由构建命令通过 -ldflags 注入。
// 版本号取构建地本地时间，而不是由 git tag 推导；
// 未注入时回退到开发默认值或运行时信息。
var (
	// Version 是应用版本号，取构建时刻的本地墙上时间，格式为 2006.01.02-150405，
	// 例如 2026.12.03-101530（对应本地构建时间 2026-12-03T10:15:30+08:00）。
	Version = "dev"
	// BuildTime 是二进制构建时间，RFC3339 格式（含时区偏移）。
	BuildTime = ""
	// BuildArch 是二进制构建目标平台，形如 linux/amd64。
	BuildArch = ""
)

// buildInfo 返回用于展示的版本号、构建时间与构建架构。
func buildInfo() (string, string, string) {
	version := Version
	if version == "" {
		version = "dev"
	}
	arch := BuildArch
	if arch == "" {
		arch = runtime.GOOS + "/" + runtime.GOARCH
	}
	return version, resolveBuildTime(), arch
}

// resolveBuildTime 返回二进制构建时间。
// 优先使用 ldflags 注入的值；go run、go build 等未注入时回退到可执行文件的修改时间
// （按本机时区输出），避免「关于」页面显示为“—”。
func resolveBuildTime() string {
	if BuildTime != "" {
		return BuildTime
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	info, err := os.Stat(exe)
	if err != nil {
		return ""
	}
	return info.ModTime().Format(time.RFC3339)
}
