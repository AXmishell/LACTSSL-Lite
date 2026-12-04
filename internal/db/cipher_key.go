package db

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrSQLCipherWrongKey 表示 SQLCipher 密钥错误或数据库文件已损坏。
var ErrSQLCipherWrongKey = errors.New("SQLCipher 密钥不正确或数据库文件已损坏")

// NormalizeCipherKey 校验并规范化 SQLCipher 原始密钥。
// SQLCipher 原始密钥必须为 64 位十六进制（32 字节）。
func NormalizeCipherKey(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "", errors.New("SQLCipher 密钥不能为空")
	}
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 32 {
		return "", errors.New("SQLCipher 密钥必须是 64 位十六进制字符串")
	}
	return value, nil
}

// IsSQLCipherKey 判断字符串是否为合法的 SQLCipher 原始密钥格式。
func IsSQLCipherKey(value string) bool {
	_, err := NormalizeCipherKey(value)
	return err == nil
}

// LoadOrCreateKey 读取数据库密钥文件；文件不存在时生成 32 字节随机密钥并
// 原子写入。已存在但内容非法时返回错误，绝不静默覆盖，避免丢失旧密钥后
// 让原数据库永久无法打开。
func LoadOrCreateKey(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("数据库密钥文件路径不能为空")
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		key, validErr := NormalizeCipherKey(string(raw))
		if validErr != nil {
			return "", fmt.Errorf("数据库密钥文件 %s 无效: %w", path, validErr)
		}
		// 密钥文件必须是 0600；权限更宽松时收紧，避免其他系统用户读取。
		if info, statErr := os.Stat(path); statErr == nil && info.Mode().Perm()&0o077 != 0 {
			if chmodErr := os.Chmod(path, 0o600); chmodErr != nil {
				return "", fmt.Errorf("收紧数据库密钥文件权限失败: %w", chmodErr)
			}
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("读取数据库密钥文件失败: %w", err)
	}
	return createKeyFile(path)
}

// createKeyFile 生成随机密钥并原子写入，返回规范化后的密钥。
func createKeyFile(path string) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成数据库密钥失败: %w", err)
	}
	key := hex.EncodeToString(buf)

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", fmt.Errorf("创建数据库密钥目录失败: %w", err)
		}
	}
	temp, err := os.CreateTemp(dir, ".db.key-*")
	if err != nil {
		return "", fmt.Errorf("创建数据库密钥临时文件失败: %w", err)
	}
	tempPath := temp.Name()
	cleanup := func() { _ = os.Remove(tempPath) }
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		cleanup()
		return "", fmt.Errorf("设置数据库密钥文件权限失败: %w", err)
	}
	if _, err := temp.WriteString(key + "\n"); err != nil {
		_ = temp.Close()
		cleanup()
		return "", fmt.Errorf("写入数据库密钥失败: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		cleanup()
		return "", fmt.Errorf("同步数据库密钥失败: %w", err)
	}
	if err := temp.Close(); err != nil {
		cleanup()
		return "", fmt.Errorf("关闭数据库密钥文件失败: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		cleanup()
		// 并发启动时另一个进程可能已经创建了密钥文件，读取它而不是报错。
		if raw, readErr := os.ReadFile(path); readErr == nil {
			if key, validErr := NormalizeCipherKey(string(raw)); validErr == nil {
				return key, nil
			}
		}
		return "", fmt.Errorf("写入数据库密钥文件失败: %w", err)
	}
	return key, nil
}
