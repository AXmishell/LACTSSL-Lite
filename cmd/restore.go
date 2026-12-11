package main

import (
	"fmt"
	"os"
	"path/filepath"

	"lactssl/internal/backup"
	"lactssl/internal/config"
)

// applyPendingRestore 在启动时应用界面上传的待恢复备份。
// 配置文件先替换并重新加载，使恢复后的数据库路径与密钥立即生效。
//
// 返回的 config 始终是本次进程应使用的有效配置：
//   - 配置或数据库任一替换成功时 applied 为 true，即使后续清理失败也返回新配置；
//   - 完全回滚时 applied 为 false，并返回原配置。
//
// err 仅用于记录，调用方应在 applied 为 true 时无条件采用返回的配置。
func applyPendingRestore(cfg *config.Config) (*config.Config, bool, error) {
	pending, err := backup.LoadPending()
	if err != nil {
		return cfg, false, err
	}
	if pending == nil {
		return cfg, false, nil
	}
	current := cfg
	applied := false
	configReplaced := false
	// 原配置保留到数据库也成功替换后再删除；任一步失败都能回滚到旧配置。
	var originalConfig []byte
	backupFile := ""
	if pending.ConfigPath != "" {
		// 在替换现网配置前完整预检，避免坏配置写入后每次启动都失败。
		if err := config.ValidateFile(pending.ConfigPath); err != nil {
			_ = pending.Quarantine()
			return cfg, false, err
		}
		// 无法读取旧配置就无法保证回滚，必须在写入前终止而不是事后才发现。
		original, readErr := os.ReadFile(current.File)
		if readErr != nil {
			_ = pending.Quarantine()
			return cfg, false, fmt.Errorf("读取现有配置 %s 失败，无法安全回滚: %w", current.File, readErr)
		}
		originalConfig = original
		backupFile = current.File + ".before-restore"
		if writeErr := os.WriteFile(backupFile, original, 0o600); writeErr != nil {
			_ = pending.Quarantine()
			return cfg, false, fmt.Errorf("备份现有配置失败: %w", writeErr)
		}
		if err := backup.ApplyConfig(current.File, pending.ConfigPath); err != nil {
			rollbackErr := restoreConfigFile(current.File, original)
			_ = os.Remove(backupFile)
			_ = pending.Quarantine()
			return cfg, false, describeRollbackError(err, rollbackErr)
		}
		configReplaced = true
		reloaded, err := config.LoadFrom(current.File)
		if err != nil {
			rollbackErr := restoreConfigFile(current.File, original)
			_ = os.Remove(backupFile)
			_ = pending.Quarantine()
			return cfg, false, describeRollbackError(err, rollbackErr)
		}
		current = reloaded
		applied = true
	}
	if pending.DatabasePath != "" {
		if err := backup.ApplyDatabase(current.DBPath, pending.DatabasePath); err != nil {
			// 配置已替换但数据库失败：必须回滚配置，否则下次启动会用新 salt 打开旧库。
			var rollbackErr error
			if configReplaced {
				rollbackErr = restoreConfigFile(cfg.File, originalConfig)
			}
			if backupFile != "" {
				_ = os.Remove(backupFile)
			}
			_ = pending.Quarantine()
			if rollbackErr != nil {
				return cfg, false, fmt.Errorf("恢复数据库失败且回滚配置失败: %w（回滚错误: %v）", err, rollbackErr)
			}
			return cfg, false, fmt.Errorf("恢复数据库失败，已回滚配置: %w", err)
		}
		applied = true
	}
	if backupFile != "" {
		_ = os.Remove(backupFile)
	}
	if err := pending.Cleanup(); err != nil {
		// 配置/数据库已替换成功，清理失败只记录，仍继续使用新配置。
		return current, applied, err
	}
	return current, applied, nil
}

// restoreConfigFile 把原配置字节写回，并返回失败原因。
// 回滚失败必须让调用方看到，否则磁盘与内存中的配置状态会不一致。
func restoreConfigFile(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("写回配置 %s 失败: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

// describeRollbackError 在回滚失败时附带原始错误与回滚错误，便于人工排查。
func describeRollbackError(applyErr, rollbackErr error) error {
	if rollbackErr != nil {
		return fmt.Errorf("%w（回滚配置失败: %v）", applyErr, rollbackErr)
	}
	return applyErr
}

// protectedPaths 返回本地部署禁止写入的文件或目录。
// 默认配置文件位于当前目录时只保护文件本身，避免把整个工作目录
// （例如容器 WORKDIR /app）都判为受保护目录。
func protectedPaths(cfg *config.Config, exePath string) []string {
	if cfg == nil {
		return nil
	}
	paths := []string{config.DataDir}
	if dir := filepath.Dir(cfg.File); dir != "" && dir != "." {
		paths = append(paths, dir)
	} else if cfg.File != "" {
		// 相对当前目录的配置只保护文件本身；deploy.go 的目录前缀判断
		// 也能正确处理文件路径，不会扩散到整个工作目录。
		paths = append(paths, cfg.File)
	}
	if exePath != "" {
		paths = append(paths, filepath.Dir(exePath))
	}
	return paths
}
