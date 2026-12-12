package main

import (
	"errors"
	"log"
	"os"
	"strings"

	"lactssl/internal/api"
)

// externalRestartEnv 用于自定义 supervisor、Windows 服务包装器等未自动识别的管理器。
const externalRestartEnv = "LACTSSL_LITE_EXTERNAL_RESTART"

var errRestartRequested = errors.New("restart requested")

// restartManager 识别负责重新拉起当前进程的外部管理器。
func restartManager() string {
	if value := strings.TrimSpace(os.Getenv(externalRestartEnv)); value != "" {
		if value == "1" || strings.EqualFold(value, "true") {
			return "external"
		}
		return value
	}
	if strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")) != "" {
		return "kubernetes"
	}
	if value := strings.TrimSpace(os.Getenv("container")); value != "" {
		return value
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return "podman"
	}
	if strings.TrimSpace(os.Getenv("INVOCATION_ID")) != "" {
		return "systemd"
	}
	return ""
}

// logRestartRequest 按请求来源输出进程日志。
func logRestartRequest(reason api.RestartReason) {
	if reason == api.RestartRestore {
		log.Println(cliText("cli.restoring_backup"))
		log.Println("恢复内容已暂存，进程退出后需由进程管理器拉起")
		return
	}
	log.Println(cliText("cli.restarting"))
}
