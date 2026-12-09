package api

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
	"lactssl/internal/service"
)

const (
	// maxPluginArchiveSize 是 ZIP 插件包的压缩文件大小上限。
	maxPluginArchiveSize int64 = 32 << 20
	// maxPluginArchiveEntrySize 是 ZIP 中单个文件解压后的大小上限。
	maxPluginArchiveEntrySize int64 = 4 << 20
	// maxPluginArchiveUncompressed 是 ZIP 解压后的总大小上限，避免压缩炸弹。
	maxPluginArchiveUncompressed int64 = 64 << 20
	// maxPluginArchiveEntries 是 ZIP 中允许的条目数量上限。
	maxPluginArchiveEntries = 2000
	// maxPluginsPerArchive 是单个 ZIP 包允许安装的插件数量上限。
	maxPluginsPerArchive = 200
	// maxPluginUploadBodySize 是 multipart 请求体的总上限，留出表单开销。
	maxPluginUploadBodySize int64 = maxPluginArchiveSize + (2 << 20)
)

var (
	errPluginUploadTooLarge = errors.New("插件上传文件过大")
	errPluginUploadEmpty    = errors.New("插件上传文件为空")
	// luaKindPattern 从 Lua 源码中提取 manifest 的 kind，用于优先选择探测类型。
	// 最终类别仍以实际执行 manifest 的结果为准。
	luaKindPattern = regexp.MustCompile(`(?i)\bkind\s*=\s*["'](dns|deploy|notify)["']`)
)

// archiveCompanionAllowed 判断 ZIP 插件目录中的非 Lua 文件是否允许安装。
// 与仓库安装保持一致：只接受运行时读取的元数据/图标文件。
var archiveCompanionAllowed = map[string]bool{
	"plugin.json": true,
	"i18n.json":   true,
	"icon.svg":    true,
	"icon.png":    true,
	"icon.webp":   true,
}

// pluginUploadResult 描述一个成功安装的插件，供 ZIP 多插件上传响应使用。
type pluginUploadResult struct {
	Kind     string   `json:"kind"`
	PluginID string   `json:"plugin_id"`
	Dir      string   `json:"dir"`
	File     string   `json:"file"`
	Name     string   `json:"name,omitempty"`
	Version  string   `json:"version,omitempty"`
	SHA256   string   `json:"sha256,omitempty"`
	Items    []string `json:"items"`
}

// archivePluginSource 是 ZIP 中识别出的一个插件目录。
type archivePluginSource struct {
	dir         string
	dirName     string
	lua         string
	root        bool
	info        uploadedPlugin
	kind        string
	oldLua      string
	rootDir     string
	target      string
	stage       string
	existed     bool
	wasDisabled bool
}

// uploadPlugin 接收 ZIP 插件包，自动识别插件类别后安装。
func (s *Server) uploadPlugin(c *gin.Context) {
	// 同一时间只处理一个上传，避免同名文件互相覆盖或重扫结果交错。
	s.pluginUploadMu.Lock()
	defer s.pluginUploadMu.Unlock()

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxPluginUploadBodySize)
	if err := c.Request.ParseMultipartForm(32 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			failKey(c, http.StatusRequestEntityTooLarge, "api.error.plugin_archive_too_large")
			return
		}
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if c.Request.MultipartForm != nil {
		defer c.Request.MultipartForm.RemoveAll()
	}

	fileHeader, err := c.FormFile("file")
	if err != nil {
		failKey(c, http.StatusBadRequest, "api.error.plugin_file_required")
		return
	}
	if fileHeader.Size <= 0 {
		failKey(c, http.StatusBadRequest, "api.error.plugin_file_required")
		return
	}
	if !strings.EqualFold(filepath.Ext(fileHeader.Filename), ".zip") {
		failKey(c, http.StatusBadRequest, "api.error.plugin_zip_required")
		return
	}
	if fileHeader.Size > maxPluginArchiveSize {
		failKey(c, http.StatusRequestEntityTooLarge, "api.error.plugin_archive_too_large")
		return
	}
	overwrite := strings.EqualFold(strings.TrimSpace(c.Request.FormValue("overwrite")), "true")

	tempRoot, err := os.MkdirTemp("", "lactssl-plugin-upload-*")
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	defer func() { _ = os.RemoveAll(tempRoot) }()

	zipPath := filepath.Join(tempRoot, "plugin.zip")
	if err := saveMultipartFile(fileHeader, zipPath, maxPluginArchiveSize); err != nil {
		if errors.Is(err, errPluginUploadTooLarge) {
			failKey(c, http.StatusRequestEntityTooLarge, "api.error.plugin_archive_too_large")
			return
		}
		if errors.Is(err, errPluginUploadEmpty) {
			failKey(c, http.StatusBadRequest, "api.error.plugin_file_required")
			return
		}
		failErr(c, http.StatusBadRequest, err)
		return
	}
	s.installPluginArchive(c, zipPath, fileHeader.Filename, overwrite)
}

// saveMultipartFile 把上传文件写入临时路径，并限制最大字节数。
func saveMultipartFile(header *multipart.FileHeader, dst string, limit int64) error {
	src, err := header.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(out, io.LimitReader(src, limit+1))
	if copyErr != nil {
		_ = out.Close()
		return copyErr
	}
	if written == 0 {
		_ = out.Close()
		return errPluginUploadEmpty
	}
	if written > limit {
		_ = out.Close()
		return errPluginUploadTooLarge
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// detectUploadedPluginKind 依次探测三类清单，返回 manifest 中声明的类别。
// Lua 源码中的 kind 会优先尝试，减少无意义的子进程启动。
func (s *Server) detectUploadedPluginKind(path string) (string, uploadedPlugin, error) {
	order := make([]string, 0, 3)
	seen := make(map[string]bool, 3)
	add := func(kind string) {
		kind = strings.ToLower(strings.TrimSpace(kind))
		switch kind {
		case pluginKindDNS, pluginKindDeploy, pluginKindNotify:
		default:
			return
		}
		if seen[kind] {
			return
		}
		seen[kind] = true
		order = append(order, kind)
	}
	if raw, err := os.ReadFile(path); err == nil {
		if match := luaKindPattern.FindSubmatch(raw); len(match) == 2 {
			add(string(match[1]))
		}
	}
	add(pluginKindDNS)
	add(pluginKindDeploy)
	add(pluginKindNotify)

	failures := make([]string, 0, len(order))
	for _, kind := range order {
		info, err := s.inspectUploadedPlugin(kind, path)
		if err == nil {
			return kind, info, nil
		}
		failures = append(failures, fmt.Sprintf("%s: %v", kind, err))
	}
	if len(failures) == 0 {
		return "", uploadedPlugin{}, fmt.Errorf("无法识别插件类别")
	}
	return "", uploadedPlugin{}, fmt.Errorf("无法从 Lua manifest 识别插件类别: %s", strings.Join(failures, "; "))
}

// installPluginArchive 解压 ZIP，按 Lua manifest 的 kind 安装一个或多个插件。
func (s *Server) installPluginArchive(c *gin.Context, archivePath, uploadName string, overwrite bool) {
	extractRoot := filepath.Join(filepath.Dir(archivePath), "extract")
	if err := os.MkdirAll(extractRoot, 0o700); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if err := extractPluginArchive(archivePath, extractRoot); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.plugin_archive_invalid",
			"error", service.SanitizeErrorText(err.Error()))
		return
	}
	sources, err := collectArchivePluginSources(extractRoot)
	if err != nil {
		failKey(c, http.StatusBadRequest, "api.error.plugin_archive_invalid",
			"error", service.SanitizeErrorText(err.Error()))
		return
	}
	if len(sources) == 0 {
		failKey(c, http.StatusBadRequest, "api.error.plugin_archive_empty")
		return
	}
	if len(sources) > maxPluginsPerArchive {
		failKey(c, http.StatusBadRequest, "api.error.plugin_archive_too_many")
		return
	}

	targets := make(map[string]bool, len(sources))
	luaKeys := make(map[string]bool, len(sources))
	pluginIDs := make(map[string]bool, len(sources))
	itemKeys := make(map[string]bool, len(sources))
	for i := range sources {
		src := &sources[i]
		luaPath := filepath.Join(src.dir, src.lua)
		if stat, statErr := os.Stat(luaPath); statErr != nil {
			failKey(c, http.StatusBadRequest, "api.error.plugin_archive_invalid",
				"error", service.SanitizeErrorText(statErr.Error()))
			return
		} else if stat.Size() > maxLuaPluginSize {
			failKey(c, http.StatusRequestEntityTooLarge, "api.error.plugin_file_too_large")
			return
		}
		kind, info, detectErr := s.detectUploadedPluginKind(luaPath)
		if detectErr != nil {
			failKey(c, http.StatusBadRequest, "api.error.plugin_manifest_invalid",
				"file", src.lua, "error", service.SanitizeErrorText(detectErr.Error()))
			return
		}
		src.kind = kind
		src.info = info

		dirName := src.dirName
		if src.root || strings.TrimSpace(dirName) == "" {
			dirName = strings.TrimSpace(info.pluginID)
		}
		dirName = filepath.Base(strings.ReplaceAll(strings.TrimSpace(dirName), "\\", "/"))
		if dirName == "" || dirName == "." || dirName == ".." || !pluginFileNamePattern.MatchString(dirName) {
			// ZIP 外层目录名不可用时退回到 manifest ID，避免因压缩工具生成
			// 的临时目录名导致合法插件无法安装。
			dirName = filepath.Base(strings.ReplaceAll(strings.TrimSpace(info.pluginID), "\\", "/"))
		}
		if dirName == "" || dirName == "." || dirName == ".." || !pluginFileNamePattern.MatchString(dirName) {
			failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
			return
		}
		if !pluginFileNamePattern.MatchString(src.lua) || !strings.EqualFold(filepath.Ext(src.lua), ".lua") {
			failKey(c, http.StatusBadRequest, "api.error.plugin_name_invalid")
			return
		}
		targetKey := kind + "/" + strings.ToLower(dirName)
		if targets[targetKey] {
			failKey(c, http.StatusConflict, "api.error.plugin_exists")
			return
		}
		targets[targetKey] = true
		luaKey := kind + "/" + strings.ToLower(src.lua)
		if luaKeys[luaKey] {
			failKey(c, http.StatusConflict, "api.error.plugin_exists")
			return
		}
		luaKeys[luaKey] = true

		// 同一插件包内不允许重复的插件 ID 或运行时条目，否则安装记录与
		// 注册表会互相覆盖，最终只有一个插件生效。
		pluginKey := kind + "/" + strings.ToLower(strings.TrimSpace(info.pluginID))
		if pluginIDs[pluginKey] {
			failKey(c, http.StatusConflict, "api.error.plugin_conflict", "plugin", info.name)
			return
		}
		pluginIDs[pluginKey] = true
		localItems := make(map[string]bool)
		for _, id := range append(append([]string{}, info.items...), info.aliases...) {
			if id = normalizePluginItemID(kind, id); id != "" {
				localItems[kind+"/"+id] = true
			}
		}
		for key := range localItems {
			if itemKeys[key] {
				failKey(c, http.StatusConflict, "api.error.plugin_conflict", "plugin", info.name)
				return
			}
		}
		for key := range localItems {
			itemKeys[key] = true
		}

		root, enabled := s.pluginKindDir(kind)
		if !enabled {
			failPluginKindDisabled(c, kind)
			return
		}
		root = strings.TrimSpace(root)
		if root == "" {
			failKey(c, http.StatusBadRequest, "api.error.plugin_dir_unavailable")
			return
		}
		src.rootDir = filepath.Clean(root)
		src.dirName = dirName
		src.target = filepath.Join(src.rootDir, dirName)
		if src.target == src.rootDir || filepath.Dir(src.target) != src.rootDir {
			failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
			return
		}
	}

	// 先完成全部校验，再统一落盘；任意插件失败都不会留下半个安装结果。
	for i := range sources {
		src := &sources[i]
		if stat, statErr := os.Lstat(src.target); statErr == nil {
			if stat.Mode()&os.ModeSymlink != 0 || !stat.IsDir() {
				failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
				return
			}
			src.existed = true
			if oldLua, _, findErr := findPluginLuaInDir(src.target); findErr == nil {
				src.oldLua = oldLua
				src.wasDisabled = s.fileDisabledSet(src.kind)[normalizePluginFile(oldLua)]
			} else if !errors.Is(findErr, os.ErrNotExist) {
				failErr(c, http.StatusInternalServerError, findErr)
				return
			}
			if !overwrite {
				failKey(c, http.StatusConflict, "api.error.plugin_exists")
				return
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			failErr(c, http.StatusInternalServerError, statErr)
			return
		}
		if other := pluginDirWithLua(src.rootDir, src.lua, src.target); other != "" {
			failKey(c, http.StatusConflict, "api.error.plugin_exists")
			return
		}
		ignored := []string{src.lua}
		if src.oldLua != "" {
			ignored = append(ignored, src.oldLua)
		}
		if conflict := s.detectPluginConflicts(src.kind, src.info.items, src.info.aliases, false, src.info.pluginID, src.info.name, ignored...); conflict != nil {
			failPluginConflict(c, conflict)
			return
		}
	}

	// 把插件目录复制到目标根目录下的隐藏临时目录，保证最终 rename 在同一分区。
	stages := make([]string, 0, len(sources))
	defer func() {
		for _, stage := range stages {
			_ = os.RemoveAll(stage)
		}
	}()
	for i := range sources {
		src := &sources[i]
		if err := os.MkdirAll(src.rootDir, 0o700); err != nil {
			failErr(c, http.StatusInternalServerError, err)
			return
		}
		stage, err := os.MkdirTemp(src.rootDir, ".upload-plugin-*")
		if err != nil {
			failErr(c, http.StatusInternalServerError, err)
			return
		}
		stages = append(stages, stage)
		if err := copyPluginDirectory(src.dir, stage, src.lua); err != nil {
			failKey(c, http.StatusBadRequest, "api.error.plugin_archive_invalid",
				"error", service.SanitizeErrorText(err.Error()))
			return
		}
		src.stage = stage
	}

	type archiveCommit struct {
		src    *archivePluginSource
		backup string
	}
	committed := make([]archiveCommit, 0, len(sources))
	rollback := func() {
		for i := len(committed) - 1; i >= 0; i-- {
			item := committed[i]
			_ = os.RemoveAll(item.src.target)
			if item.backup != "" {
				_ = os.Rename(item.backup, item.src.target)
			}
		}
	}
	for i := range sources {
		src := &sources[i]
		backup := ""
		if src.existed {
			backup = filepath.Join(src.rootDir, fmt.Sprintf(".replaced-%d-%s", time.Now().UnixNano(), src.dirName))
			if err := os.Rename(src.target, backup); err != nil {
				rollback()
				failErr(c, http.StatusInternalServerError, err)
				return
			}
		}
		if err := os.Rename(src.stage, src.target); err != nil {
			if backup != "" {
				_ = os.Rename(backup, src.target)
			}
			rollback()
			failErr(c, http.StatusInternalServerError, err)
			return
		}
		committed = append(committed, archiveCommit{src: src, backup: backup})
	}
	for _, item := range committed {
		if item.backup != "" {
			_ = os.RemoveAll(item.backup)
		}
	}

	// 落盘成功后更新安装记录、元数据与文件级启停状态。
	scanKinds := make(map[string]bool, len(committed))
	for _, item := range committed {
		src := item.src
		s.dropPluginInstallationsForFile(src.kind, src.lua)
		if src.oldLua != "" && src.oldLua != src.lua {
			s.dropPluginInstallationsForFile(src.kind, src.oldLua)
		}
		if s.Store != nil {
			if err := s.Store.UpsertPluginInstallation(model.PluginInstallation{
				Kind:     src.kind,
				ID:       src.info.pluginID,
				Version:  src.info.version,
				Filename: src.lua,
				SHA256:   src.info.digest,
				Source:   "upload",
			}); err != nil && s.Logger != nil {
				s.Logger.Warn("记录插件安装失败", "kind", src.kind, "file", src.lua, "error", service.SafeError(err))
			}
		}
		s.upsertPluginFileMeta(src.kind, src.lua, src.info.name, src.info.version, src.info.digest, src.info.items)
		s.prunePluginEnabledWhitelist(src.kind)
		if src.existed && src.oldLua != "" {
			if err := s.updatePluginFileEnabled(src.kind, src.lua, !src.wasDisabled); err != nil {
				s.Store.AddLogKey("settings", 0, "warning", "log.settings.plugin_file_state_failed", map[string]any{
					"kind": src.kind, "file": src.lua, "error": service.SafeError(err),
				})
			}
			if src.oldLua != src.lua {
				s.dropPluginFileMeta(src.kind, src.oldLua)
			}
		} else {
			s.disablePluginItemsForNewFile(src.kind, src.lua, src.info.items)
			if err := s.updatePluginFileEnabled(src.kind, src.lua, false); err != nil {
				s.Store.AddLogKey("settings", 0, "warning", "log.settings.plugin_file_state_failed", map[string]any{
					"kind": src.kind, "file": src.lua, "error": service.SafeError(err),
				})
			}
		}
		scanKinds[src.kind] = true
	}

	scanErrors := make([]string, 0)
	for _, kind := range sortedPluginKinds(scanKinds) {
		scanErrors = append(scanErrors, s.rescanPluginKind(kind)...)
	}

	results := make([]pluginUploadResult, 0, len(committed))
	for _, item := range committed {
		src := item.src
		results = append(results, pluginUploadResult{
			Kind:     src.kind,
			PluginID: src.info.pluginID,
			Dir:      src.dirName,
			File:     src.lua,
			Name:     src.info.name,
			Version:  src.info.version,
			SHA256:   src.info.digest,
			Items:    src.info.items,
		})
		s.Store.AddLogKey("settings", 0, "warning", pluginUploadLogKey(src.kind), map[string]any{
			"kind":      src.kind,
			"plugin_id": src.info.pluginID,
			"file":      src.lua,
			"name":      src.info.name,
			"version":   src.info.version,
			"items":     len(src.info.items),
		})
	}

	messageKey := "api.ok.plugin_uploaded"
	messageParams := map[string]any{"file": filepath.Base(strings.ReplaceAll(uploadName, "\\", "/"))}
	if len(results) > 1 {
		messageKey = "api.ok.plugins_uploaded"
		messageParams = map[string]any{"count": len(results)}
	} else if len(results) == 1 {
		messageParams = map[string]any{"file": results[0].File}
	}
	payload := gin.H{
		"file":      filepath.Base(strings.ReplaceAll(uploadName, "\\", "/")),
		"installed": len(results),
		"plugins":   results,
		"errors":    scanErrors,
		"message":   i18n.T(locale(c), messageKey, messageParams),
	}
	// 单插件包同时返回与单 Lua 上传一致的顶层字段，方便旧客户端直接读取。
	if len(results) == 1 {
		payload["kind"] = results[0].Kind
		payload["plugin_id"] = results[0].PluginID
		payload["name"] = results[0].Name
		payload["version"] = results[0].Version
		payload["sha256"] = results[0].SHA256
		payload["items"] = results[0].Items
	}
	ok(c, payload)
}

// extractPluginArchive 安全解压 ZIP：拒绝路径穿越、符号链接与超限文件。
func extractPluginArchive(archivePath, dest string) error {
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("打开 ZIP 失败: %v", err)
	}
	defer reader.Close()
	if len(reader.File) > maxPluginArchiveEntries {
		return fmt.Errorf("ZIP 条目数量超过 %d", maxPluginArchiveEntries)
	}

	seen := make(map[string]bool, len(reader.File))
	var total int64
	for _, entry := range reader.File {
		cleaned, skip, err := cleanArchiveEntry(entry.Name)
		if err != nil {
			return err
		}
		if skip || cleaned == "" {
			continue
		}
		if seen[cleaned] {
			return fmt.Errorf("ZIP 中存在重复路径: %s", cleaned)
		}
		seen[cleaned] = true
		target, err := safeArchiveTarget(dest, cleaned)
		if err != nil {
			return err
		}
		// 部分 ZIP 工具不写目录位，只靠结尾斜杠表示目录。
		if entry.FileInfo().IsDir() || strings.HasSuffix(entry.Name, "/") || strings.HasSuffix(entry.Name, "\\") {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			continue
		}
		if entry.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("ZIP 中不允许符号链接: %s", cleaned)
		}
		if !entry.Mode().IsRegular() {
			return fmt.Errorf("ZIP 中只允许普通文件: %s", cleaned)
		}
		if entry.UncompressedSize64 > uint64(maxPluginArchiveEntrySize) {
			return fmt.Errorf("ZIP 文件解压后过大: %s", cleaned)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		src, err := entry.Open()
		if err != nil {
			return fmt.Errorf("读取 ZIP 文件失败: %v", err)
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			_ = src.Close()
			return err
		}
		written, copyErr := io.Copy(out, io.LimitReader(src, maxPluginArchiveEntrySize+1))
		closeErr := out.Close()
		_ = src.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if written > maxPluginArchiveEntrySize {
			return fmt.Errorf("ZIP 文件解压后过大: %s", cleaned)
		}
		total += written
		if total > maxPluginArchiveUncompressed {
			return fmt.Errorf("ZIP 解压后总大小超过 %d 字节", maxPluginArchiveUncompressed)
		}
	}
	return nil
}

// cleanArchiveEntry 规范化 ZIP 路径并过滤隐藏/系统目录。
func cleanArchiveEntry(name string) (string, bool, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	if strings.TrimSpace(name) == "" || strings.HasPrefix(name, "/") || filepath.IsAbs(filepath.FromSlash(name)) {
		return "", false, fmt.Errorf("ZIP 中包含非法路径: %q", name)
	}
	parts := strings.Split(name, "/")
	cleaned := make([]string, 0, len(parts))
	skip := false
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." || strings.ContainsAny(part, "\\\x00") || strings.Contains(part, ":") {
			return "", false, fmt.Errorf("ZIP 中包含非法路径: %q", name)
		}
		if strings.HasPrefix(part, ".") || strings.EqualFold(part, "__MACOSX") {
			skip = true
			continue
		}
		cleaned = append(cleaned, part)
	}
	if skip {
		return "", true, nil
	}
	if len(cleaned) == 0 {
		return "", true, nil
	}
	return strings.Join(cleaned, "/"), false, nil
}

// safeArchiveTarget 把 ZIP 内相对路径拼接为解压目录下的真实路径。
func safeArchiveTarget(dest, rel string) (string, error) {
	target := filepath.Join(dest, filepath.FromSlash(rel))
	base := filepath.Clean(dest)
	clean := filepath.Clean(target)
	if clean == base {
		return "", fmt.Errorf("ZIP 中包含非法路径: %q", rel)
	}
	prefix := base + string(filepath.Separator)
	if !strings.HasPrefix(clean, prefix) {
		return "", fmt.Errorf("ZIP 中包含非法路径: %q", rel)
	}
	return clean, nil
}

// collectArchivePluginSources 在解压目录中查找包含一个 Lua 的插件目录。
// 支持 ZIP 根目录直接放插件文件，也支持外层再包一层目录。
func collectArchivePluginSources(root string) ([]archivePluginSource, error) {
	out := make([]archivePluginSource, 0, 4)
	var walk func(dir string, isRoot bool) error
	walk = func(dir string, isRoot bool) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		var luaFiles []string
		var subdirs []string
		var otherFiles []string
		for _, entry := range entries {
			name := entry.Name()
			if isHiddenArchiveEntry(name) {
				continue
			}
			path := filepath.Join(dir, name)
			if entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("插件包中不允许符号链接: %s", filepath.ToSlash(path))
			}
			if entry.IsDir() {
				subdirs = append(subdirs, path)
				continue
			}
			if !entry.Type().IsRegular() {
				return fmt.Errorf("插件包中只允许普通文件: %s", filepath.ToSlash(path))
			}
			if strings.EqualFold(filepath.Ext(name), ".lua") {
				luaFiles = append(luaFiles, name)
				continue
			}
			otherFiles = append(otherFiles, name)
		}
		if len(luaFiles) > 1 {
			sort.Strings(luaFiles)
			return fmt.Errorf("插件目录 %s 中包含多个 Lua 脚本: %s", filepath.ToSlash(dir), strings.Join(luaFiles, ", "))
		}
		if len(luaFiles) == 1 {
			if len(subdirs) > 0 {
				return fmt.Errorf("插件目录 %s 中不允许子目录", filepath.ToSlash(dir))
			}
			for _, name := range otherFiles {
				if !archiveCompanionAllowed[strings.ToLower(name)] {
					return fmt.Errorf("插件目录 %s 中包含不支持的文件: %s", filepath.ToSlash(dir), name)
				}
			}
			dirName := filepath.Base(dir)
			if isRoot {
				dirName = ""
			}
			out = append(out, archivePluginSource{
				dir:     dir,
				dirName: dirName,
				lua:     luaFiles[0],
				root:    isRoot,
			})
			return nil
		}
		// 没有 Lua 的目录视为外层包装目录或无效目录，继续向下查找插件目录。
		for _, sub := range subdirs {
			if err := walk(sub, false); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(root, true); err != nil {
		return nil, err
	}
	return out, nil
}

// copyPluginDirectory 把解压出的插件目录复制到目标根目录下的临时目录。
func copyPluginDirectory(srcDir, dstDir, luaName string) error {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	foundLua := false
	for _, entry := range entries {
		name := entry.Name()
		if isHiddenArchiveEntry(name) {
			continue
		}
		if entry.IsDir() {
			return fmt.Errorf("插件目录中不允许子目录: %s", name)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("插件目录中只允许普通文件: %s", name)
		}
		if strings.EqualFold(filepath.Ext(name), ".lua") {
			if !strings.EqualFold(name, luaName) {
				return fmt.Errorf("插件目录中包含多个 Lua 脚本")
			}
			foundLua = true
		} else if !archiveCompanionAllowed[strings.ToLower(name)] {
			return fmt.Errorf("插件目录中包含不支持的文件: %s", name)
		}
		limit := maxPluginArchiveEntrySize
		if strings.EqualFold(filepath.Ext(name), ".lua") {
			limit = maxLuaPluginSize
		}
		if err := copyUploadFile(filepath.Join(srcDir, name), filepath.Join(dstDir, name), limit); err != nil {
			return err
		}
	}
	if !foundLua {
		return fmt.Errorf("插件目录缺少 Lua 脚本")
	}
	return nil
}

// copyUploadFile 复制普通文件并限制最大字节数。
func copyUploadFile(srcPath, dstPath string, limit int64) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(out, io.LimitReader(src, limit+1))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written > limit {
		_ = os.Remove(dstPath)
		return fmt.Errorf("文件过大: %s", filepath.Base(srcPath))
	}
	return nil
}

func isHiddenArchiveEntry(name string) bool {
	return strings.HasPrefix(name, ".") || strings.EqualFold(name, "__MACOSX")
}

// failPluginKindDisabled 返回与插件类别对应的“未启用”错误。
func failPluginKindDisabled(c *gin.Context, kind string) {
	switch kind {
	case pluginKindDNS:
		failKey(c, http.StatusBadRequest, "api.error.plugins_disabled")
	case pluginKindDeploy:
		failKey(c, http.StatusBadRequest, "api.error.deploy_plugins_disabled")
	case pluginKindNotify:
		failKey(c, http.StatusBadRequest, "api.error.notify_plugins_disabled")
	default:
		failKey(c, http.StatusBadRequest, "api.error.plugin_kind_invalid")
	}
}

func pluginUploadLogKey(kind string) string {
	switch kind {
	case pluginKindDeploy:
		return "log.settings.deploy_plugin_uploaded"
	case pluginKindNotify:
		return "log.settings.notify_plugin_uploaded"
	default:
		return "log.settings.plugin_uploaded"
	}
}

func sortedPluginKinds(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for kind := range set {
		out = append(out, kind)
	}
	sort.Strings(out)
	return out
}
