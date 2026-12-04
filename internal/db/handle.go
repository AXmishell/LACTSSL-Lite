package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// ErrCipherKeyRequired 表示未提供 SQLCipher 全库加密密钥。
// 本版本只支持全库加密数据库，不存在明文回退路径。
var ErrCipherKeyRequired = errors.New("数据库密钥不能为空；请设置 LACTSSL_LITE_DB_KEY 或确保 data/db.key 存在")

// Handle 包装 *sql.DB，统一占位符与时间参数处理。
type Handle struct {
	*sql.DB
	dialect Dialect
}

// Close 关闭数据库连接池。
func (h *Handle) Close() error {
	if h == nil {
		return nil
	}
	if h.DB == nil {
		return nil
	}
	return h.DB.Close()
}

// Options 描述数据库连接参数。
type Options struct {
	Path string
	// EnsureSchema 为 true 时创建缺失的基础表与索引。
	EnsureSchema bool
	// CipherKey 是 SQLCipher 原始密钥，必须为 64 位十六进制。
	// 所有数据库都以全库加密方式打开，因此该字段不能为空。
	CipherKey string
	// ReadOnly 以只读方式打开，主要用于备份校验。
	ReadOnly bool
}

// Open 以全库加密方式打开数据库并创建缺失的基础表。
func Open(path, key string) (*Handle, error) {
	return OpenWithOptions(Options{Path: path, EnsureSchema: true, CipherKey: key})
}

// OpenWithOptions 以 SQLCipher 全库加密方式打开数据库。
func OpenWithOptions(opts Options) (*Handle, error) {
	opts.Path = strings.TrimSpace(opts.Path)
	if opts.Path == "" {
		return nil, errors.New("SQLite 数据库路径不能为空")
	}
	if strings.TrimSpace(opts.CipherKey) == "" {
		return nil, ErrCipherKeyRequired
	}
	return openSQLCipher(opts)
}

// finalizeHandle 完成连接池、权限与建表等共同初始化。
func finalizeHandle(conn *sql.DB, opts Options) (*Handle, error) {
	// SQLite 写操作串行化，限制连接数可避免锁竞争。
	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)
	if err := conn.Ping(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("连接数据库失败: %w", err)
	}
	// 限制数据库及其 WAL/SHM 权限，避免其他系统用户读取。
	if !opts.ReadOnly {
		for _, candidate := range []string{opts.Path, opts.Path + "-wal", opts.Path + "-shm", opts.Path + "-journal"} {
			_ = os.Chmod(candidate, 0o600)
		}
	}
	h := &Handle{DB: conn, dialect: SQLite}
	if opts.EnsureSchema && !opts.ReadOnly {
		if err := ensureSchema(h); err != nil {
			_ = h.Close()
			return nil, err
		}
	}
	return h, nil
}

// Dialect 返回数据库方言。
func (h *Handle) Dialect() Dialect {
	if h == nil || h.dialect == "" {
		return SQLite
	}
	return h.dialect
}

// Raw 返回底层 *sql.DB。
func (h *Handle) Raw() *sql.DB {
	if h == nil {
		return nil
	}
	return h.DB
}

// normalizeTimeArgs 把时间参数统一为 UTC。SQLite 以文本保存时间，
// 混合时区会让字符串比较和排序出错。
func normalizeTimeArgs(args []any) []any {
	var out []any
	for index, arg := range args {
		var value time.Time
		switch typed := arg.(type) {
		case time.Time:
			value = typed
		case *time.Time:
			if typed == nil {
				continue
			}
			value = *typed
		default:
			continue
		}
		if out == nil {
			out = append([]any(nil), args...)
		}
		out[index] = value.UTC()
	}
	if out == nil {
		return args
	}
	return out
}

// Exec 执行语句。
func (h *Handle) Exec(query string, args ...any) (sql.Result, error) {
	return h.DB.Exec(h.Dialect().Rebind(query), normalizeTimeArgs(args)...)
}

// ExecContext 执行语句。
func (h *Handle) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return h.DB.ExecContext(ctx, h.Dialect().Rebind(query), normalizeTimeArgs(args)...)
}

// Query 执行查询。
func (h *Handle) Query(query string, args ...any) (*sql.Rows, error) {
	return h.DB.Query(h.Dialect().Rebind(query), normalizeTimeArgs(args)...)
}

// QueryContext 执行查询。
func (h *Handle) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return h.DB.QueryContext(ctx, h.Dialect().Rebind(query), normalizeTimeArgs(args)...)
}

// QueryRow 执行单行查询。
func (h *Handle) QueryRow(query string, args ...any) *sql.Row {
	return h.DB.QueryRow(h.Dialect().Rebind(query), normalizeTimeArgs(args)...)
}

// QueryRowContext 执行单行查询。
func (h *Handle) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return h.DB.QueryRowContext(ctx, h.Dialect().Rebind(query), normalizeTimeArgs(args)...)
}

// Begin 开启事务。
func (h *Handle) Begin() (*Tx, error) {
	tx, err := h.DB.Begin()
	if err != nil {
		return nil, err
	}
	return &Tx{Tx: tx, dialect: h.Dialect()}, nil
}

// BeginTx 开启事务。
func (h *Handle) BeginTx(ctx context.Context, opts *sql.TxOptions) (*Tx, error) {
	tx, err := h.DB.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &Tx{Tx: tx, dialect: h.Dialect()}, nil
}

// InsertID 执行 INSERT 并返回自增 id。
func (h *Handle) InsertID(query string, args ...any) (int64, error) {
	res, err := h.DB.Exec(h.Dialect().Rebind(query), normalizeTimeArgs(args)...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Tx 是带方言适配的事务。
type Tx struct {
	*sql.Tx
	dialect Dialect
}

// Prepare 预编译语句，并把 ? 占位符转换为当前方言。
func (tx *Tx) Prepare(query string) (*sql.Stmt, error) {
	return tx.Tx.Prepare(tx.dialect.Rebind(query))
}

// PrepareContext 预编译语句，并把 ? 占位符转换为当前方言。
func (tx *Tx) PrepareContext(ctx context.Context, query string) (*sql.Stmt, error) {
	return tx.Tx.PrepareContext(ctx, tx.dialect.Rebind(query))
}

// Exec 执行语句。
func (tx *Tx) Exec(query string, args ...any) (sql.Result, error) {
	return tx.Tx.Exec(tx.dialect.Rebind(query), normalizeTimeArgs(args)...)
}

// ExecContext 执行语句。
func (tx *Tx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return tx.Tx.ExecContext(ctx, tx.dialect.Rebind(query), normalizeTimeArgs(args)...)
}

// Query 执行查询。
func (tx *Tx) Query(query string, args ...any) (*sql.Rows, error) {
	return tx.Tx.Query(tx.dialect.Rebind(query), normalizeTimeArgs(args)...)
}

// QueryContext 执行查询。
func (tx *Tx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return tx.Tx.QueryContext(ctx, tx.dialect.Rebind(query), normalizeTimeArgs(args)...)
}

// QueryRow 执行单行查询。
func (tx *Tx) QueryRow(query string, args ...any) *sql.Row {
	return tx.Tx.QueryRow(tx.dialect.Rebind(query), normalizeTimeArgs(args)...)
}

// QueryRowContext 执行单行查询。
func (tx *Tx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return tx.Tx.QueryRowContext(ctx, tx.dialect.Rebind(query), normalizeTimeArgs(args)...)
}

// InsertID 执行 INSERT 并返回自增 id。
func (tx *Tx) InsertID(query string, args ...any) (int64, error) {
	res, err := tx.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Commit 提交事务。
func (tx *Tx) Commit() error {
	return tx.Tx.Commit()
}

// Rollback 回滚事务。
func (tx *Tx) Rollback() error {
	return tx.Tx.Rollback()
}
