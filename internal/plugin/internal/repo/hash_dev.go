//go:build !embed

package pluginrepo

import (
	"os"
)

// DefaultIndexSHA256 在非 embed 构建中从仓库读取哈希文件，便于 go run / go test。
// 发布构建使用 hash_embed.go，把同一份文件写入二进制。
func DefaultIndexSHA256() string {
	for _, path := range []string{
		"plugins/plugins.json.sha256",
		"../../../../plugins/plugins.json.sha256",
	} {
		raw, err := os.ReadFile(path)
		if err == nil {
			if value := normalizeIndexSHA256(string(raw)); value != "" {
				return value
			}
		}
	}
	return ""
}
