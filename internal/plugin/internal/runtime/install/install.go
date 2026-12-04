// Package plugininstall 提供插件文件路径安全工具。
package plugininstall

import (
	"path/filepath"
	"regexp"
	"strings"

	"lactssl/internal/i18n"
)

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// SafePath 把文件名拼到目录下，拒绝路径穿越。
func SafePath(dir, name string) (string, error) {
	clean := strings.ReplaceAll(name, "\\", "/")
	if clean != filepath.Base(clean) || clean == "." || clean == ".." || !namePattern.MatchString(clean) {
		return "", i18n.E("plugin.install.invalid_name", "name", name)
	}
	return filepath.Join(dir, clean), nil
}
