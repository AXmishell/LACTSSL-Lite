//go:build unix

package pluginexec

import (
	"os"
	"os/exec"
	"syscall"
)

// runningAsRoot 判断宿主进程是否仍以 root 运行。
func runningAsRoot() bool {
	return os.Geteuid() == 0
}

// setProcessGroup 让插件脚本进程及其子进程处于独立进程组，便于超时或超内存时整组结束。
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killProcessGroup 结束插件脚本进程所在进程组，避免其子进程继续持有管道导致等待卡住。
func killProcessGroup(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}
