package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
	pluginapi "lactssl/internal/plugin"
	"lactssl/internal/service"
)

const (
	// pluginRepoURLSetting 保存插件仓库索引地址。
	pluginRepoURLSetting = "plugins.repo.url"
	// pluginRepoDownloadsSetting 保存插件文件下载基地址列表（JSON 数组）。
	pluginRepoDownloadsSetting = "plugins.repo.downloads"
	// pluginRepoLegacyCDNSetting 是旧版“CDN 加速地址”设置，仅用于迁移读取。
	pluginRepoLegacyCDNSetting = "plugins.repo.cdn"
	// pluginRepoMaxDownloads 限制下载地址数量，避免配置无限增长。
	pluginRepoMaxDownloads = 16
)

// repoIndexURL 返回当前配置的插件索引地址。
func (s *Server) repoIndexURL() string {
	if s.Store == nil {
		return pluginapi.DefaultRepoIndexURL()
	}
	value := strings.TrimSpace(s.setting(pluginRepoURLSetting, pluginapi.DefaultRepoIndexURL()))
	if value == "" {
		return pluginapi.DefaultRepoIndexURL()
	}
	return value
}

// pluginRepoDownloadURLs 返回当前配置的下载基地址列表。
// 旧版 plugins.repo.cdn 会在首次读取时迁移为单项列表。
func (s *Server) pluginRepoDownloadURLs() []string {
	if s.Store == nil {
		return []string{pluginapi.DefaultRepoDownloadURL()}
	}
	if raw := strings.TrimSpace(s.setting(pluginRepoDownloadsSetting, "")); raw != "" {
		var list []string
		if err := json.Unmarshal([]byte(raw), &list); err == nil {
			if normalized, err := normalizeRepoDownloadURLs(list); err == nil {
				return normalized
			}
		}
	}
	if legacy := strings.TrimSpace(s.setting(pluginRepoLegacyCDNSetting, "")); legacy != "" {
		if normalized, err := normalizeRepoDownloadURLs([]string{legacy}); err == nil {
			return normalized
		}
	}
	return []string{pluginapi.DefaultRepoDownloadURL()}
}

// StartPluginRepositorySync 在程序启动后后台同步一次插件索引。
// 同步失败时回退到编译进程序的内置索引，不阻塞 HTTP 服务启动。
func (s *Server) StartPluginRepositorySync() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		warning, err := s.syncPluginRepositoryIndex(ctx, true)
		if err != nil {
			if s.Logger != nil {
				s.Logger.Warn("同步插件仓库索引失败", "error", service.SafeError(err))
			}
			return
		}
		if warning != "" && s.Logger != nil {
			s.Logger.Warn("远程插件索引不可用，已使用内置索引", "error", warning)
		}
	}()
}

// syncPluginRepositoryIndex 拉取远程索引；失败时解析内置索引并返回警告。
// force 为 false 且已有缓存时直接返回缓存。
func (s *Server) syncPluginRepositoryIndex(ctx context.Context, force bool) (string, error) {
	s.pluginRepoSyncMu.Lock()
	defer s.pluginRepoSyncMu.Unlock()

	if !force {
		s.pluginRepoMu.RLock()
		if s.pluginRepoIndexLoaded {
			warning := s.pluginRepoIndexWarning
			s.pluginRepoMu.RUnlock()
			return warning, nil
		}
		s.pluginRepoMu.RUnlock()
	}

	indexURL := s.repoIndexURL()
	index, fetchErr := pluginapi.FetchRepoIndex(ctx, indexURL)
	warning := ""
	if fetchErr != nil {
		embedded, embeddedErr := pluginapi.EmbeddedRepoIndex()
		if embeddedErr != nil {
			return "", embeddedErr
		}
		index = embedded
		warning = service.SanitizeErrorText(fetchErr.Error())
	}

	s.pluginRepoMu.Lock()
	s.pluginRepoIndex = index
	s.pluginRepoIndexURL = indexURL
	s.pluginRepoIndexWarning = warning
	s.pluginRepoIndexLoaded = true
	s.pluginRepoMu.Unlock()
	return warning, nil
}

// pluginRepoSnapshot 返回当前缓存的索引；首次使用时同步，refresh 为真时强制刷新。
func (s *Server) pluginRepoSnapshot(ctx context.Context, refresh bool) (pluginapi.RepoIndex, string, string, error) {
	s.pluginRepoMu.RLock()
	if s.pluginRepoIndexLoaded && !refresh {
		index := s.pluginRepoIndex
		indexURL := s.pluginRepoIndexURL
		warning := s.pluginRepoIndexWarning
		s.pluginRepoMu.RUnlock()
		return index, indexURL, warning, nil
	}
	s.pluginRepoMu.RUnlock()

	warning, err := s.syncPluginRepositoryIndex(ctx, refresh)
	if err != nil {
		return pluginapi.RepoIndex{}, "", "", err
	}
	s.pluginRepoMu.RLock()
	index := s.pluginRepoIndex
	indexURL := s.pluginRepoIndexURL
	s.pluginRepoMu.RUnlock()
	return index, indexURL, warning, nil
}

// listPluginRepository 返回插件仓库索引与本地安装状态。
// ?refresh=1 会强制重新拉取远程索引。
func (s *Server) listPluginRepository(c *gin.Context) {
	refresh := queryBool(c.Query("refresh"))
	index, indexURL, warning, err := s.pluginRepoSnapshot(c.Request.Context(), refresh)
	if err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.plugin_repo_fetch_failed",
			"error", service.SanitizeErrorText(err.Error()))
		return
	}

	installed := map[string]model.PluginInstallation{}
	if s.Store != nil {
		if records, err := s.Store.ListPluginInstallations(); err == nil {
			for _, record := range records {
				installed[record.Kind+"/"+record.ID] = record
			}
		}
	}

	entries := append([]pluginapi.RepoEntry(nil), index.Plugins...)
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Kind != entries[j].Kind {
			return entries[i].Kind < entries[j].Kind
		}
		return entries[i].ID < entries[j].ID
	})
	plugins := make([]gin.H, 0, len(entries))
	for _, entry := range entries {
		record, found := installed[entry.Kind+"/"+entry.ID]
		plugins = append(plugins, gin.H{
			"kind":              entry.Kind,
			"id":                entry.ID,
			"version":           entry.Version,
			"name":              entry.Name,
			"path":              entry.Path,
			"lua":               entry.Lua,
			"sha256":            entry.SHA256,
			"installed":         found,
			"installed_version": record.Version,
			"update_available":  found && record.Version != entry.Version,
		})
	}

	payload := gin.H{
		"index_url":     indexURL,
		"download_urls": s.pluginRepoDownloadURLs(),
		"schema":        index.Schema,
		"plugins":       plugins,
	}
	if warning != "" {
		payload["warning"] = i18n.T(locale(c), "api.error.plugin_repo_fetch_failed", map[string]any{
			"error": warning,
		})
	}
	ok(c, payload)
}

// updatePluginRepository 保存索引地址与下载地址，并立即同步索引。
func (s *Server) updatePluginRepository(c *gin.Context) {
	var body struct {
		IndexURL     *string   `json:"index_url"`
		DownloadURLs *[]string `json:"download_urls"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}

	indexURL := s.repoIndexURL()
	downloadURLs := s.pluginRepoDownloadURLs()

	if body.IndexURL != nil {
		normalized, err := normalizeRepoIndexURL(*body.IndexURL)
		if err != nil {
			failKey(c, http.StatusBadRequest, "api.error.invalid_params")
			return
		}
		indexURL = normalized
	}
	if body.DownloadURLs != nil {
		normalized, err := normalizeRepoDownloadURLs(*body.DownloadURLs)
		if err != nil {
			failKey(c, http.StatusBadRequest, "api.error.invalid_params")
			return
		}
		downloadURLs = normalized
	}

	if s.Store == nil {
		failErr(c, http.StatusInternalServerError, errors.New("设置存储不可用"))
		return
	}
	if err := s.Store.SetSetting(pluginRepoURLSetting, indexURL); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	encoded, err := json.Marshal(downloadURLs)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if err := s.Store.SetSetting(pluginRepoDownloadsSetting, string(encoded)); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.Store.AddLogKey("settings", 0, "info", "log.settings.plugin_repo_updated", map[string]any{
		"url":       indexURL,
		"downloads": len(downloadURLs),
	})

	warning, err := s.syncPluginRepositoryIndex(c.Request.Context(), true)
	if err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.plugin_repo_fetch_failed",
			"error", service.SanitizeErrorText(err.Error()))
		return
	}
	payload := gin.H{
		"index_url":     indexURL,
		"download_urls": downloadURLs,
	}
	if warning != "" {
		payload["warning"] = i18n.T(locale(c), "api.error.plugin_repo_fetch_failed", map[string]any{
			"error": warning,
		})
	}
	ok(c, payload)
}

// installPluginRepository 从当前缓存的插件索引安装单个插件。
func (s *Server) installPluginRepository(c *gin.Context) {
	// 与上传/删除/启停共用一把锁，避免安装过程中目录被扫描或覆盖。
	s.pluginUploadMu.Lock()
	defer s.pluginUploadMu.Unlock()

	var body struct {
		Kind         string   `json:"kind"`
		ID           string   `json:"id"`
		SHA256       string   `json:"sha256"`
		DownloadURLs []string `json:"download_urls"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(body.Kind))
	id := strings.TrimSpace(body.ID)
	if id == "" {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}

	dir, enabled := s.pluginKindDir(kind)
	switch kind {
	case pluginKindDNS, pluginKindDeploy, pluginKindNotify:
	default:
		failKey(c, http.StatusBadRequest, "api.error.plugin_kind_invalid")
		return
	}
	if !enabled {
		switch kind {
		case pluginKindDNS:
			failKey(c, http.StatusBadRequest, "api.error.plugins_disabled")
		case pluginKindDeploy:
			failKey(c, http.StatusBadRequest, "api.error.deploy_plugins_disabled")
		case pluginKindNotify:
			failKey(c, http.StatusBadRequest, "api.error.notify_plugins_disabled")
		}
		return
	}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		failKey(c, http.StatusBadRequest, "api.error.plugin_dir_unavailable")
		return
	}

	index, indexURL, _, err := s.pluginRepoSnapshot(c.Request.Context(), false)
	if err != nil {
		failKey(c, http.StatusInternalServerError, "api.error.plugin_repo_fetch_failed",
			"error", service.SanitizeErrorText(err.Error()))
		return
	}
	entry, found := pluginapi.FindRepoEntry(index, kind, id)
	if !found {
		failKey(c, http.StatusNotFound, "api.error.plugin_repo_plugin_missing")
		return
	}
	if want := strings.ToLower(strings.TrimSpace(body.SHA256)); want != "" && want != entry.SHA256 {
		failKey(c, http.StatusConflict, "api.error.plugin_repo_changed")
		return
	}

	downloadURLs := s.pluginRepoDownloadURLs()
	if len(body.DownloadURLs) > 0 {
		normalized, err := normalizeRepoDownloadURLs(body.DownloadURLs)
		if err != nil {
			failKey(c, http.StatusBadRequest, "api.error.invalid_params")
			return
		}
		downloadURLs = normalized
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	result, err := pluginapi.DownloadRepoPlugin(c.Request.Context(), entry, pluginapi.RepoDownloadOptions{
		IndexURL:     indexURL,
		IndexBaseURL: index.BaseURL,
		DownloadURLs: downloadURLs,
		MaxFileBytes: maxLuaPluginSize,
	})
	if err != nil {
		s.failPluginRepoDownload(c, err, entry)
		return
	}

	tempDir, err := os.MkdirTemp(dir, ".repo-install-*")
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.RemoveAll(tempDir)
		}
	}()
	for name, data := range result.Files {
		if !safePluginRepoFileName(name) {
			failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
			return
		}
		// 统一写 LF：索引按规范化内容计算哈希，下载源可能提供 CRLF。
		// 这样落盘后的 Lua 摘要才能与 entry.SHA256 一致。
		if err := os.WriteFile(filepath.Join(tempDir, name), pluginapi.CanonicalizeRepoFile(data), 0o600); err != nil {
			failErr(c, http.StatusInternalServerError, err)
			return
		}
	}
	luaPath := filepath.Join(tempDir, entry.Lua)
	if stat, statErr := os.Lstat(luaPath); statErr != nil || !stat.Mode().IsRegular() {
		failKey(c, http.StatusBadRequest, "api.error.plugin_manifest_invalid")
		return
	}
	// 在落盘到最终位置前先探测 manifest，非法脚本不会污染插件目录。
	info, err := s.inspectUploadedPlugin(kind, luaPath)
	if err != nil {
		failKey(c, http.StatusBadRequest, "api.error.plugin_manifest_invalid",
			"error", service.SanitizeErrorText(err.Error()))
		return
	}
	if !strings.EqualFold(info.digest, entry.SHA256) {
		failKey(c, http.StatusBadGateway, "api.error.plugin_repo_hash_mismatch")
		return
	}

	if !pluginFileNamePattern.MatchString(entry.ID) {
		failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
		return
	}
	root := filepath.Clean(dir)
	targetDir := filepath.Join(root, entry.ID)
	if targetDir == root || filepath.Dir(targetDir) != root {
		failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
		return
	}

	existed := false
	wasDisabled := false
	if stat, statErr := os.Lstat(targetDir); statErr == nil {
		if stat.Mode()&os.ModeSymlink != 0 || !stat.IsDir() {
			failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
			return
		}
		existed = true
		if oldLua, _, findErr := findPluginLuaInDir(targetDir); findErr == nil {
			wasDisabled = s.fileDisabledSet(kind)[normalizePluginFile(oldLua)]
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		failErr(c, http.StatusInternalServerError, statErr)
		return
	}

	backup := ""
	if existed {
		backup = filepath.Join(root, fmt.Sprintf(".repo-backup-%d-%s", time.Now().UnixNano(), entry.ID))
		if err := os.Rename(targetDir, backup); err != nil {
			failErr(c, http.StatusInternalServerError, err)
			return
		}
		if err := os.Rename(tempDir, targetDir); err != nil {
			_ = os.Rename(backup, targetDir)
			failErr(c, http.StatusInternalServerError, err)
			return
		}
	} else if err := os.Rename(tempDir, targetDir); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	removeTemp = false
	if backup != "" {
		_ = os.RemoveAll(backup)
	}

	// 升级保留原文件级启停状态；全新安装默认停用文件。
	if existed {
		if err := s.updatePluginFileEnabled(kind, entry.Lua, !wasDisabled); err != nil {
			s.Store.AddLogKey("settings", 0, "warning", "log.settings.plugin_file_state_failed", map[string]any{
				"kind": kind, "file": entry.Lua, "error": service.SafeError(err),
			})
		}
	} else if err := s.updatePluginFileEnabled(kind, entry.Lua, false); err != nil {
		s.Store.AddLogKey("settings", 0, "warning", "log.settings.plugin_file_state_failed", map[string]any{
			"kind": kind, "file": entry.Lua, "error": service.SafeError(err),
		})
	}

	if s.Store != nil {
		s.dropStalePluginInstallations(kind, entry.ID, entry.Lua)
		if err := s.Store.UpsertPluginInstallation(model.PluginInstallation{
			Kind:        kind,
			ID:          entry.ID,
			Version:     info.version,
			Filename:    entry.Lua,
			SHA256:      info.digest,
			AssetSHA256: entry.SHA256,
			Source:      "repo",
			RepoURL:     indexURL,
		}); err != nil {
			if s.Logger != nil {
				s.Logger.Warn("记录插件安装失败", "kind", kind, "file", entry.Lua, "error", service.SafeError(err))
			}
		}
	}
	s.upsertPluginFileMeta(kind, entry.Lua, info.name, info.version, info.digest, info.items)
	if !existed {
		s.disablePluginItemsForNewFile(kind, entry.Lua, info.items)
	}

	scanErrors := s.rescanPluginKind(kind)
	verifiedFiles := make([]string, 0, len(result.Files))
	for name := range result.Files {
		verifiedFiles = append(verifiedFiles, name)
	}
	sort.Strings(verifiedFiles)
	companionCount := len(verifiedFiles) - 1
	if companionCount < 0 {
		companionCount = 0
	}
	s.Store.AddLogKey("settings", 0, "info", "log.settings.plugin_installed", map[string]any{
		"kind":          kind,
		"id":            entry.ID,
		"version":       info.version,
		"file":          entry.Lua,
		"hash_verified": true,
		"files":         len(verifiedFiles),
	})
	ok(c, gin.H{
		"kind":           kind,
		"id":             entry.ID,
		"file":           entry.Lua,
		"version":        info.version,
		"sha256":         info.digest,
		"items":          info.items,
		"errors":         scanErrors,
		"hash_verified":  true,
		"verified_files": verifiedFiles,
		"message": i18n.T(locale(c), "api.ok.plugin_repo_installed", map[string]any{
			"file":  entry.Lua,
			"count": companionCount,
		}),
	})
}

// failPluginRepoDownload 把下载层的可翻译错误映射为 API 错误码。
func (s *Server) failPluginRepoDownload(c *gin.Context, err error, entry pluginapi.RepoEntry) {
	var localized *i18n.Error
	if errors.As(err, &localized) {
		switch localized.Key {
		case "plugin.repo.hash_mismatch":
			failKey(c, http.StatusBadGateway, "api.error.plugin_repo_hash_mismatch")
			return
		case "plugin.repo.companion_hash_mismatch":
			file, _ := localized.Params["file"].(string)
			if file == "" {
				file = entry.Lua
			}
			failKey(c, http.StatusBadGateway, "api.error.plugin_repo_companion_mismatch", "file", file)
			return
		case "plugin.repo.companion_missing", "plugin.repo.companion_mismatch":
			failKey(c, http.StatusBadGateway, "api.error.plugin_repo_companion_mismatch", "file", entry.Lua)
			return
		}
	}
	failErr(c, http.StatusBadGateway, err)
}

// dropStalePluginInstallations 删除同一文件名但 ID 已变化的旧安装记录。
func (s *Server) dropStalePluginInstallations(kind, id, filename string) {
	if s.Store == nil {
		return
	}
	records, err := s.Store.ListPluginInstallations()
	if err != nil {
		return
	}
	for _, record := range records {
		if record.Kind == kind && record.Filename == filename && record.ID != id {
			_ = s.Store.DeletePluginInstallation(kind, record.ID)
		}
	}
}

// safePluginRepoFileName 拒绝目录穿越、点文件与空文件名。
func safePluginRepoFileName(name string) bool {
	return name != "" &&
		!strings.HasPrefix(name, ".") &&
		!strings.ContainsAny(name, "/\\") &&
		filepath.Base(name) == name
}

// normalizeRepoIndexURL 校验并规范化索引地址，空值恢复默认。
func normalizeRepoIndexURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return pluginapi.DefaultRepoIndexURL(), nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("索引地址必须使用 http/https")
	}
	if u.Host == "" {
		return "", fmt.Errorf("索引地址缺少主机名")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("索引地址不能包含凭据、查询或片段")
	}
	return u.String(), nil
}

// normalizeRepoDownloadURLs 校验并规范化下载基地址列表。
// 空列表恢复默认下载地址；自动补全末尾斜杠并去重。
func normalizeRepoDownloadURLs(input []string) ([]string, error) {
	if len(input) > pluginRepoMaxDownloads {
		return nil, fmt.Errorf("下载地址数量不能超过 %d 个", pluginRepoMaxDownloads)
	}
	seen := make(map[string]bool, len(input))
	out := make([]string, 0, len(input))
	for _, raw := range input {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil, err
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("下载地址必须使用 http/https")
		}
		if u.Host == "" {
			return nil, fmt.Errorf("下载地址缺少主机名")
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("下载地址不能包含凭据、查询或片段")
		}
		if !strings.HasSuffix(u.Path, "/") {
			u.Path += "/"
		}
		value := u.String()
		if seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	if len(out) == 0 {
		return []string{pluginapi.DefaultRepoDownloadURL()}, nil
	}
	return out, nil
}

// queryBool 解析 refresh 等布尔查询参数。
func queryBool(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
