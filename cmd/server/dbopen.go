package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"lactssl/internal/config"
	"lactssl/internal/db"
)

// openConfiguredDB 以 SQLCipher 全库加密方式打开 SQLite。
func openConfiguredDB(cfg *config.Config) (*db.Handle, error) {
	return db.OpenWithOptions(db.Options{
		Path:         cfg.DBPath,
		EnsureSchema: true,
		CipherKey:    cfg.DatabaseCipherKey,
	})
}

// resolveDatabaseCipherKey 解析 SQLCipher 原始密钥。
// 优先使用环境变量 LACTSSL_LITE_DB_KEY；未设置时依次读取
// 数据库文件同目录的 db.key 与 data/db.key。
//
// 恢复其他实例的备份时，ApplyDatabase 会把备份内的 db.key 安装到数据库
// 文件同目录，因此优先读取该位置；data/db.key 仅作为历史兼容位置。
// 文件名为不带目录的 lactssl.db 时，filepath.Dir 为 "."，同样视为数据库
// 同目录并优先读取 ./db.key。
// 候选文件存在但内容非法时按 fail-closed 处理，直接返回错误，绝不跳到
// 下一个候选或静默生成新密钥，避免已有数据库永久无法打开。
func resolveDatabaseCipherKey(cfg *config.Config) (string, error) {
	if value := strings.TrimSpace(os.Getenv("LACTSSL_LITE_DB_KEY")); value != "" {
		key, err := db.NormalizeCipherKey(value)
		if err != nil {
			return "", fmt.Errorf("LACTSSL_LITE_DB_KEY 无效: %w", err)
		}
		return key, nil
	}
	if dir := filepath.Dir(cfg.DBPath); dir != "" {
		candidate := filepath.Join(dir, "db.key")
		if _, err := os.Stat(candidate); err == nil {
			key, err := db.LoadOrCreateKey(candidate)
			if err != nil {
				return "", fmt.Errorf("加载数据库密钥失败: %w", err)
			}
			return key, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("检查数据库密钥文件失败: %w", err)
		}
	}
	// 历史位置：data/db.key。都不存在时仍在这里生成新密钥。
	key, err := db.LoadOrCreateKey(filepath.Join(config.DataDir, "db.key"))
	if err != nil {
		return "", fmt.Errorf("加载数据库密钥失败: %w", err)
	}
	return key, nil
}
