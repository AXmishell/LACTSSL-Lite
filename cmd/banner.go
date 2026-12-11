package main

import (
	"fmt"
	"net"

	"lactssl/internal/api"
	"lactssl/internal/config"
	"lactssl/internal/i18n"
	"lactssl/internal/webui"
)

// printStartup 在监听成功后打印访问入口与运行信息。
// count 由调用方复用已有的用户计数，避免重复查询数据库。
func printStartup(cfg *config.Config, entry string, count int64, setupToken string, tlsEnabled bool) {
	addr := displayAddr(cfg.Addr)
	fmt.Println("==============================================")
	fmt.Println("  " + cliText("cli.banner"))
	fmt.Println("  " + cliText("cli.version", "version", api.Version))
	fmt.Println("==============================================")
	if count == 0 {
		scheme := "http"
		if tlsEnabled {
			scheme = "https"
		}
		fmt.Println("  " + cliText("cli.secure_entry", "url", fmt.Sprintf("%s://%s/%s/", scheme, addr, entry)))
		if setupToken != "" {
			fmt.Println("  " + cliText("cli.setup_token", "token", setupToken))
		}
		fmt.Println("  " + cliText("cli.init_hint"))
	} else {
		// 初始化后不再把门禁入口写入日志，避免容器日志或日志采集系统长期保存入口。
		fmt.Println("  " + cliText("cli.secure_entry_hidden"))
	}
	fmt.Println("  " + cliText("cli.config_file", "path", cfg.File))
	fmt.Println("  " + cliText("cli.data_dir", "path", config.DataDir))
	fmt.Println("  " + webAssetsText())
	fmt.Println("  " + i18n.T(cliLocale(), "cli.hint", nil))
	fmt.Println("==============================================")
}

// webAssetsText 说明前端资源来源，便于确认页面由本服务直接托管而非代理到 Vite。
func webAssetsText() string {
	source := webui.Source()
	switch source.Kind {
	case webui.SourceEmbedded:
		return cliText("cli.web_assets_embedded")
	case webui.SourceLocal:
		return cliText("cli.web_assets_local", "path", source.Path)
	default:
		return cliText("cli.web_assets_missing")
	}
}

// displayAddr 将通配监听地址转换为可直接访问的本机地址。
func displayAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}
