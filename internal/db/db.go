// Package db 负责数据库连接与基础表结构初始化。
//
// Lite 版不提供历史数据迁移：打开数据库时只执行幂等的 CREATE TABLE/INDEX
// IF NOT EXISTS，保证全新库可以直接使用；旧库结构与当前程序不一致时不会
// 自动改写，需要由部署方自行处理。
//
// 少量例外是后续版本新增的列（logs、private_cas、monitors、sessions）：
// 若旧库中的表缺少这些列，这里会以幂等方式补齐默认值，避免直接查询时报错。
// 这不属于历史数据迁移，旧表中的历史数据不会被搬迁。
package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// ensureSchema 创建缺失的表与索引。所有语句都是 IF NOT EXISTS，可重复执行。
func ensureSchema(conn *Handle) error {
	if err := ensureLogsColumns(conn); err != nil {
		return err
	}
	if err := ensurePrivateCAIssuingColumn(conn); err != nil {
		return err
	}
	if err := ensureMonitorDetailColumns(conn); err != nil {
		return err
	}
	if err := ensureSessionPolicyColumns(conn); err != nil {
		return err
	}
	for _, stmt := range schemaStatements() {
		if _, err := conn.Exec(stmt); err != nil {
			return fmt.Errorf("初始化数据库表失败: %w", err)
		}
	}
	return nil
}

// ensureLogsColumns 为旧库中已存在但缺少分类与执行链路列（category/ip/kind/
// actor_type/actor_id/action/result/trace_id）的 logs 表补列。
// 全新库不会命中这里，交给后续的 CREATE TABLE 建表。
func ensureLogsColumns(conn *Handle) error {
	var table string
	err := conn.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='logs'`).Scan(&table)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("检查 logs 表失败: %w", err)
	}
	rows, err := conn.Query(`PRAGMA table_info(logs)`)
	if err != nil {
		return fmt.Errorf("读取 logs 表结构失败: %w", err)
	}
	columns := map[string]bool{}
	for rows.Next() {
		var (
			cid       int
			name      string
			columnTyp string
			notNull   int
			defaultV  sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &columnTyp, &notNull, &defaultV, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("读取 logs 表结构失败: %w", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("读取 logs 表结构失败: %w", err)
	}
	// 显式关闭结果集再执行 ALTER。连接池限制为 1，虽然后续 Next 返回 false
	// 时 database/sql 会自动关闭，但这里不依赖该隐式行为。
	if err := rows.Close(); err != nil {
		return fmt.Errorf("读取 logs 表结构失败: %w", err)
	}
	alterColumn := func(column, definition string) error {
		if columns[column] {
			return nil
		}
		if _, err := conn.Exec(`ALTER TABLE logs ADD COLUMN ` + definition); err != nil {
			return fmt.Errorf("为 logs 表补充 %s 列失败: %w", column, err)
		}
		return nil
	}
	for _, column := range []struct {
		name       string
		definition string
	}{
		{"category", `category TEXT NOT NULL DEFAULT 'operation'`},
		{"ip", `ip TEXT NOT NULL DEFAULT ''`},
		{"kind", `kind TEXT NOT NULL DEFAULT ''`},
		{"actor_type", `actor_type TEXT NOT NULL DEFAULT ''`},
		{"actor_id", `actor_id INTEGER NOT NULL DEFAULT 0`},
		{"action", `action TEXT NOT NULL DEFAULT ''`},
		{"result", `result TEXT NOT NULL DEFAULT ''`},
		{"trace_id", `trace_id TEXT NOT NULL DEFAULT ''`},
	} {
		if err := alterColumn(column.name, column.definition); err != nil {
			return err
		}
	}
	return nil
}

// ensurePrivateCAIssuingColumn 为旧库 private_cas 表补充 not_for_issuing 列。
// 该列用于标记仅作为信任锚、不签发 SSL 证书的根 CA。
func ensurePrivateCAIssuingColumn(conn *Handle) error {
	var table string
	err := conn.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='private_cas'`).Scan(&table)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("检查 private_cas 表失败: %w", err)
	}
	rows, err := conn.Query(`PRAGMA table_info(private_cas)`)
	if err != nil {
		return fmt.Errorf("读取 private_cas 表结构失败: %w", err)
	}
	hasNotForIssuing := false
	for rows.Next() {
		var (
			cid       int
			name      string
			columnTyp string
			notNull   int
			defaultV  sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &columnTyp, &notNull, &defaultV, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("读取 private_cas 表结构失败: %w", err)
		}
		if name == "not_for_issuing" {
			hasNotForIssuing = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("读取 private_cas 表结构失败: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("读取 private_cas 表结构失败: %w", err)
	}
	if hasNotForIssuing {
		return nil
	}
	if _, err := conn.Exec(`ALTER TABLE private_cas ADD COLUMN not_for_issuing INTEGER NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("为 private_cas 表补充 not_for_issuing 列失败: %w", err)
	}
	return nil
}

// ensureMonitorDetailColumns 为旧库中已存在的 monitors 表补充证书快照列。
// 全新库由后续 CREATE TABLE 直接建好，不会命中这里。
func ensureMonitorDetailColumns(conn *Handle) error {
	var table string
	err := conn.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='monitors'`).Scan(&table)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("检查 monitors 表失败: %w", err)
	}
	rows, err := conn.Query(`PRAGMA table_info(monitors)`)
	if err != nil {
		return fmt.Errorf("读取 monitors 表结构失败: %w", err)
	}
	hasCertPEM := false
	hasCertMeta := false
	for rows.Next() {
		var (
			cid       int
			name      string
			columnTyp string
			notNull   int
			defaultV  sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &columnTyp, &notNull, &defaultV, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("读取 monitors 表结构失败: %w", err)
		}
		switch name {
		case "cert_pem":
			hasCertPEM = true
		case "cert_meta":
			hasCertMeta = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("读取 monitors 表结构失败: %w", err)
	}
	// 连接池限制为 1，执行 ALTER 前显式关闭结果集，避免占用唯一连接。
	if err := rows.Close(); err != nil {
		return fmt.Errorf("读取 monitors 表结构失败: %w", err)
	}
	if !hasCertPEM {
		if _, err := conn.Exec(`ALTER TABLE monitors ADD COLUMN cert_pem TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("为 monitors 表补充 cert_pem 列失败: %w", err)
		}
	}
	if !hasCertMeta {
		if _, err := conn.Exec(`ALTER TABLE monitors ADD COLUMN cert_meta TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("为 monitors 表补充 cert_meta 列失败: %w", err)
		}
	}
	return nil
}

// ensureSessionPolicyColumns 为旧库 sessions 表补充会话安全策略所需的列。
// 全新库由后续 CREATE TABLE 建好，不会命中这里。
func ensureSessionPolicyColumns(conn *Handle) error {
	var table string
	err := conn.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='sessions'`).Scan(&table)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("检查 sessions 表失败: %w", err)
	}
	rows, err := conn.Query(`PRAGMA table_info(sessions)`)
	if err != nil {
		return fmt.Errorf("读取 sessions 表结构失败: %w", err)
	}
	columns := map[string]bool{}
	for rows.Next() {
		var (
			cid       int
			name      string
			columnTyp string
			notNull   int
			defaultV  sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &columnTyp, &notNull, &defaultV, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("读取 sessions 表结构失败: %w", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("读取 sessions 表结构失败: %w", err)
	}
	// 连接池限制为 1，执行 ALTER 前显式关闭结果集，避免占用唯一连接。
	if err := rows.Close(); err != nil {
		return fmt.Errorf("读取 sessions 表结构失败: %w", err)
	}
	alterColumn := func(column, definition string) error {
		if columns[column] {
			return nil
		}
		if _, err := conn.Exec(`ALTER TABLE sessions ADD COLUMN ` + definition); err != nil {
			return fmt.Errorf("为 sessions 表补充 %s 列失败: %w", column, err)
		}
		return nil
	}
	if err := alterColumn("login_ip", `login_ip TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := alterColumn("previous_ip", `previous_ip TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := alterColumn("ip_switched_at", `ip_switched_at DATETIME`); err != nil {
		return err
	}
	if err := alterColumn("revoked_reason", `revoked_reason TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	// 旧会话没有登录 IP 记录，用当前有效 IP 回填，保证 strict 策略有基准。
	if _, err := conn.Exec(`UPDATE sessions SET login_ip=ip WHERE login_ip=''`); err != nil {
		return fmt.Errorf("回填 sessions 表 login_ip 列失败: %w", err)
	}
	return nil
}
