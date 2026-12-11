//go:build windows

package main

import (
	"errors"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const (
	// DETACHED_PROCESS 让子进程脱离当前控制台；CREATE_NEW_PROCESS_GROUP
	// 避免 CLI 退出时把服务进程一起结束。
	detachedProcess       = 0x00000008
	createNewProcessGroup = 0x00000200
	stillActive           = 259
)

// detachSysProcAttr 返回 Windows 下后台启动服务所需的进程属性。
func detachSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: detachedProcess | createNewProcessGroup}
}

// stopProcess 先尝试普通 taskkill，等待超时后强制结束进程树。
func stopProcess(pid int) error {
	_ = exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/T").Run()
	if waitProcessExit(pid, 5*time.Second) {
		return nil
	}
	if err := exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/T", "/F").Run(); err != nil {
		return err
	}
	if !waitProcessExit(pid, 5*time.Second) {
		return errors.New("进程未在规定时间内退出")
	}
	return nil
}

// processAlive 通过进程退出码判断 PID 是否仍然存活。
func processAlive(pid int) bool {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		// 权限不足时无法确认进程状态，按存活处理，避免误删 PID 文件。
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer windows.CloseHandle(handle)
	var code uint32
	if err := windows.GetExitCodeProcess(handle, &code); err != nil {
		return false
	}
	return code == stillActive
}

// processExe 返回 PID 对应的可执行文件路径。
func processExe(pid int) string {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)
	buf := make([]uint16, windows.MAX_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}
