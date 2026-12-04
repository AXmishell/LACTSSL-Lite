package db

import "strings"

// Dialect 表示数据库方言。Lite 版仅支持 SQLite。
type Dialect string

const (
	// SQLite 是默认的嵌入式数据库。
	SQLite Dialect = "sqlite"
)

// Rebind 返回原样 SQL；SQLite 使用 ? 占位符，无需重绑定。
func (d Dialect) Rebind(query string) string {
	return query
}

// QuoteIdent 按 SQLite 规则引用标识符。
func (d Dialect) QuoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// DateKeyExpr 返回把时间列格式化为 YYYY-MM-DD 的表达式。
// 调用方传入的 column 必须是代码内的固定列名，不能拼接用户输入。
func (d Dialect) DateKeyExpr(column string) string {
	return "substr(" + column + ",1,10)"
}

// ContainsFoldExpr 返回大小写不敏感的包含判断表达式。
// 表达式内含一个 ? 占位符。
func (d Dialect) ContainsFoldExpr(column string) string {
	return "instr(lower(" + column + "), lower(?)) > 0"
}
