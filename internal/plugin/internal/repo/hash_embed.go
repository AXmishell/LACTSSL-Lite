//go:build embed

package pluginrepo

import (
	_ "embed"
)

// embeddedIndexSHA256 是构建时写入的官方索引哈希。
// 构建脚本会把 plugins/plugins.json.sha256 复制到 dist/ 后再编译，
// 文件内容为 64 位十六进制（可带 sha256sum 的文件名后缀）。
//
//go:embed dist/plugins.json.sha256
var embeddedIndexSHA256 string

// DefaultIndexSHA256 返回构建时嵌入的官方索引 SHA-256；内容非法时返回空。
func DefaultIndexSHA256() string {
	return normalizeIndexSHA256(embeddedIndexSHA256)
}
