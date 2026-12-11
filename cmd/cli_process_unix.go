//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// detachSysProcAttr 让服务进程进入独立会话，CLI 退出后不受影响。
func detachSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}

// stopProcess 先发送 SIGTERM，超时后发送 SIGKILL。
func stopProcess(pid int) error {
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	if waitProcessExit(pid, 10*time.Second) {
		return nil
	}
	if err := process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	if !waitProcessExit(pid, 5*time.Second) {
		return errors.New("进程未在规定时间内退出")
	}
	return nil
}

// processAlive 使用 kill(0) 判断进程是否仍存在。
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// processExe 通过 /proc 返回 PID 对应的可执行文件路径。
func processExe(pid int) string {
	path, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil {
		return ""
	}
	return path
}
