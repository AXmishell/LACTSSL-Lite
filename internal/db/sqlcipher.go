package db

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "github.com/mutecomm/go-sqlcipher/v4"
	sqlite3 "github.com/mutecomm/go-sqlcipher/v4"
)

// errPlaintextDatabase 表示已有数据库文件不是 SQLCipher 加密格式。
// 本版本只支持全库加密，不再提供明文库迁移或兼容读取。
var errPlaintextDatabase = errors.New("数据库文件不是 SQLCipher 加密格式；本版本不再支持明文数据库，请使用全新的 data 目录")

// SQLCipherSupported 报告当前构建是否包含 SQLCipher 驱动。
// 驱动始终编译进二进制，保留该函数供调用方做能力探测。
func SQLCipherSupported() bool { return true }

// IsSQLCipherFile 判断文件是否为 SQLCipher 加密数据库。
func IsSQLCipherFile(path string) (bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.IsDir() {
		return false, fmt.Errorf("数据库路径不是文件: %s", path)
	}
	if info.Size() == 0 {
		return false, nil
	}
	return sqlite3.IsEncrypted(path)
}

func openSQLCipher(opts Options) (*Handle, error) {
	key, err := NormalizeCipherKey(opts.CipherKey)
	if err != nil {
		return nil, err
	}
	if err := ensureEncryptedFile(opts.Path); err != nil {
		return nil, err
	}
	conn, err := sql.Open("sqlite3", sqlCipherDSN(opts.Path, key, opts.ReadOnly))
	if err != nil {
		return nil, fmt.Errorf("打开 SQLCipher 数据库失败: %w", err)
	}
	h, err := finalizeHandle(conn, opts)
	if err != nil {
		if isWrongKeyError(err) {
			return nil, ErrSQLCipherWrongKey
		}
		return nil, err
	}
	return h, nil
}

// ensureEncryptedFile 拒绝已存在的明文数据库文件；不存在的路径或空文件
// 视为待创建的新库，由 SQLCipher 初始化。
func ensureEncryptedFile(path string) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("检查数据库文件失败: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("数据库路径不是文件: %s", path)
	}
	if info.Size() == 0 {
		return nil
	}
	encrypted, err := sqlite3.IsEncrypted(path)
	if err != nil {
		return fmt.Errorf("检测 SQLCipher 文件失败: %w", err)
	}
	if !encrypted {
		return fmt.Errorf("%w: %s", errPlaintextDatabase, path)
	}
	return nil
}

func sqlCipherDSN(path, key string, readOnly bool) string {
	base := "file:" + filepath.ToSlash(path)
	if readOnly {
		return fmt.Sprintf("%s?mode=ro&_pragma_key=x'%s'&_busy_timeout=8000", base, key)
	}
	return fmt.Sprintf("%s?_pragma_key=x'%s'&_journal_mode=WAL&_busy_timeout=8000&_foreign_keys=1", base, key)
}

func isWrongKeyError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "not a database") ||
		strings.Contains(text, "file is encrypted") ||
		strings.Contains(text, "sqlcipher")
}
