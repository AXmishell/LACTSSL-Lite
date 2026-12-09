package api

import (
	"os"
	"path/filepath"
	"strings"

	pluginapi "lactssl/internal/plugin"
	"lactssl/internal/service"
)

// pluginKindDir 返回插件类别目录及该类别是否启用。
func (s *Server) pluginKindDir(kind string) (string, bool) {
	switch kind {
	case pluginKindDNS:
		return strings.TrimSpace(s.PluginDir), s.PluginsEnabled
	case pluginKindDeploy:
		return strings.TrimSpace(s.DeployPluginDir), s.DeployPluginsEnabled
	case pluginKindNotify:
		return strings.TrimSpace(s.NotifyPluginDir), s.NotifyPluginsEnabled
	default:
		return "", false
	}
}

// rescanPluginKind 重新发现指定类别的插件并返回错误。
func (s *Server) rescanPluginKind(kind string) []string {
	switch kind {
	case pluginKindDNS:
		return s.DiscoverPlugins().Errors
	case pluginKindDeploy:
		return s.DiscoverDeployPlugins().Errors
	case pluginKindNotify:
		return s.DiscoverNotifyPlugins().Errors
	default:
		return nil
	}
}

// canonicalPluginID 把已合并的旧部署目标 ID 归一化为规范 ID。
func canonicalPluginID(kind, id string) string {
	if kind == pluginKindDeploy {
		if canonical, ok := service.DeprecatedDeployTypeCanonical[id]; ok {
			return canonical
		}
	}
	return id
}

// pluginLuaDirID 返回 Lua 文件名去掉扩展名后的目录标识。
// 运行时身份仍是 Lua 文件名，目录布局只是文件所在位置。
func pluginLuaDirID(filename string) string {
	return strings.TrimSuffix(filename, filepath.Ext(filename))
}

// resolvePluginLuaPath 把 Lua 文件名解析为插件根目录中的实际路径。
// 运行时布局为 <root>/<id>/<name>.lua；ZIP 上传时插件目录名可能与
// manifest ID 不一致，因此再扫描一层直接子目录。优先返回已存在的普通
// 文件；都不存在时返回按文件名推导的默认路径，交由调用方处理“文件不存在”。
func resolvePluginLuaPath(root, filename string) (string, error) {
	root = strings.TrimSpace(root)
	if _, err := pluginapi.SafePluginPath(root, filename); err != nil {
		return "", err
	}
	if root == "" {
		return filename, nil
	}
	// 文件名可以安全地转换为目录名：SafePluginPath 会拒绝路径穿越。
	id := pluginLuaDirID(filename)
	if id != "" && id != filename {
		if nested, ok := existingPluginFile(root, id, filename); ok {
			return nested, nil
		}
	}
	// 上传接口以清单 ID 命名目录、保留用户提供的 Lua 文件名，因此目录名
	// 可能与文件名不一致。这里只扫描一层直接子目录，按名称排序取第一个
	// 匹配项，保证结果稳定；隐藏目录与符号链接目录一律跳过。
	entries, readErr := os.ReadDir(root)
	if readErr == nil {
		for _, entry := range entries {
			if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			if nested, ok := existingPluginFile(root, entry.Name(), filename); ok {
				return nested, nil
			}
		}
	}
	// 文件不存在时返回默认的 ID 目录路径。
	if id != "" && id != filename {
		if nested, ok := safePluginPath(root, id, filename); ok {
			return nested, nil
		}
	}
	return filepath.Join(root, filename), nil
}

// existingPluginFile 返回 <root>/<dir>/<filename> 对应的普通文件路径。
func existingPluginFile(root, dir, filename string) (string, bool) {
	path, ok := safePluginPath(root, dir, filename)
	if !ok {
		return "", false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	return path, true
}

// safePluginPath 依次校验目录名与文件名后拼接路径。
func safePluginPath(root, dir, filename string) (string, bool) {
	pluginDir, err := pluginapi.SafePluginPath(root, dir)
	if err != nil {
		return "", false
	}
	path, err := pluginapi.SafePluginPath(pluginDir, filename)
	if err != nil {
		return "", false
	}
	return path, true
}

// pluginFileScript 返回某类插件脚本的实际路径。
func pluginFileScript(dir, filename string) string {
	path, err := resolvePluginLuaPath(dir, filename)
	if err != nil {
		return filepath.Join(dir, filename)
	}
	return path
}

// findPluginLuaInDir 返回插件目录中的 Lua 脚本文件名及文件信息。
// 目录内通常只有一个脚本；存在多个时按名称排序取第一个，保证结果稳定。
func findPluginLuaInDir(dir string) (string, os.FileInfo, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", nil, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !entry.Type().IsRegular() || !strings.EqualFold(filepath.Ext(name), ".lua") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		return name, info, nil
	}
	return "", nil, os.ErrNotExist
}

// pluginDirWithLua 返回根目录下（跳过 skipDir）包含指定 Lua 文件名的直接子目录。
// 运行时身份是 Lua 文件名，跨插件目录重名会造成数据库键与摘要校验冲突。
func pluginDirWithLua(root, filename, skipDir string) string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	skip := ""
	if strings.TrimSpace(skipDir) != "" {
		skip = filepath.Clean(skipDir)
	}
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		if skip != "" && filepath.Clean(dir) == skip {
			continue
		}
		if lua, _, findErr := findPluginLuaInDir(dir); findErr == nil && strings.EqualFold(lua, filename) {
			return dir
		}
	}
	return ""
}
