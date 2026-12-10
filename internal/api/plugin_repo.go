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
	"regexp"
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
	// pluginRepoSHA256Setting 保存用户显式配置的索引文件 SHA-256。
	// 留空时官方默认索引使用构建时嵌入的哈希。
	pluginRepoSHA256Setting = "plugins.repo.sha256"
	// pluginRepoDownloadsSetting 保存插件文件下载基地址列表（JSON 数组）。
	pluginRepoDownloadsSetting = "plugins.repo.downloads"
	// pluginRepoLegacyCDNSetting 是旧版“CDN 加速地址”设置，仅用于迁移读取。
	pluginRepoLegacyCDNSetting = "plugins.repo.cdn"
	// pluginRepoMaxDownloads 限制下载地址数量，避免配置无限增长。
	pluginRepoMaxDownloads = 16
)

// repoSHA256Pattern 校验索引文件哈希值格式。
var repoSHA256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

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

// repoIndexStoredSHA256 返回用户显式配置的索引哈希；未配置或格式非法时返回空。
func (s *Server) repoIndexStoredSHA256() string {
	if s.Store == nil {
		return ""
	}
	value := strings.ToLower(strings.TrimSpace(s.setting(pluginRepoSHA256Setting, "")))
	if !repoSHA256Pattern.MatchString(value) {
		return ""
	}
	return value
}

// repoIndexSHA256 返回实际用于校验的索引哈希。
// 用户显式配置优先；官方默认索引在未配置时使用构建时嵌入的哈希。
func (s *Server) repoIndexSHA256(indexURL string) string {
	if value := s.repoIndexStoredSHA256(); value != "" {
		return value
	}
	if indexURL == pluginapi.DefaultRepoIndexURL() {
		return pluginapi.DefaultRepoIndexSHA256()
	}
	return ""
}

// pluginRepoDownloadURLs 返回当前配置的下载基地址列表。
// 旧版 plugins.repo.cdn 会在首次读取时迁移为单项列表。
func (s *Server) pluginRepoDownloadURLs() []string {
	if s.Store == nil {
		return pluginapi.DefaultRepoDownloadURLs()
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
	return pluginapi.DefaultRepoDownloadURLs()
}

// StartPluginRepositorySync 在程序启动后后台同步一次插件索引。
// 同步失败只记录日志，不阻塞 HTTP 服务启动；后续请求会重新拉取。
func (s *Server) StartPluginRepositorySync() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.syncPluginRepositoryIndex(ctx, true); err != nil {
			if s.Logger != nil {
				s.Logger.Warn("同步插件仓库索引失败", "error", service.SafeError(err))
			}
		}
	}()
}

// syncPluginRepositoryIndex 拉取远程索引并写入缓存。
// force 为 false 且已有缓存时直接返回缓存。
func (s *Server) syncPluginRepositoryIndex(ctx context.Context, force bool) error {
	s.pluginRepoSyncMu.Lock()
	defer s.pluginRepoSyncMu.Unlock()

	if !force {
		s.pluginRepoMu.RLock()
		if s.pluginRepoIndexLoaded {
			s.pluginRepoMu.RUnlock()
			return nil
		}
		s.pluginRepoMu.RUnlock()
	}

	indexURL := s.repoIndexURL()
	index, err := pluginapi.FetchRepoIndexVerified(ctx, indexURL, s.repoIndexSHA256(indexURL))
	if err != nil {
		return err
	}

	s.pluginRepoMu.Lock()
	s.pluginRepoIndex = index
	s.pluginRepoIndexURL = indexURL
	s.pluginRepoIndexLoaded = true
	s.pluginRepoMu.Unlock()
	return nil
}

// pluginRepoSnapshot 返回当前缓存的索引；首次使用时同步，refresh 为真时强制刷新。
func (s *Server) pluginRepoSnapshot(ctx context.Context, refresh bool) (pluginapi.RepoIndex, string, error) {
	s.pluginRepoMu.RLock()
	if s.pluginRepoIndexLoaded && !refresh {
		index := s.pluginRepoIndex
		indexURL := s.pluginRepoIndexURL
		s.pluginRepoMu.RUnlock()
		return index, indexURL, nil
	}
	s.pluginRepoMu.RUnlock()

	if err := s.syncPluginRepositoryIndex(ctx, refresh); err != nil {
		return pluginapi.RepoIndex{}, "", err
	}
	s.pluginRepoMu.RLock()
	index := s.pluginRepoIndex
	indexURL := s.pluginRepoIndexURL
	s.pluginRepoMu.RUnlock()
	return index, indexURL, nil
}

// listPluginRepository 返回插件仓库索引与本地安装状态。
// ?refresh=1 会强制重新拉取远程索引。
func (s *Server) listPluginRepository(c *gin.Context) {
	refresh := queryBool(c.Query("refresh"))
	index, indexURL, err := s.pluginRepoSnapshot(c.Request.Context(), refresh)
	if err != nil {
		s.failPluginRepoFetch(c, err)
		return
	}

	installed := map[string]model.PluginInstallation{}
	if s.Store != nil {
		if records, err := s.Store.ListPluginInstallations(); err == nil {
			for _, record := range records {
				// 管理员可能直接在插件目录中删除插件，安装记录不会随之消失。
				// 仓库状态必须回到磁盘确认，否则删掉的插件仍显示「已安装」。
				if !s.pluginInstallationOnDisk(record) {
					s.dropMissingPluginInstallation(record)
					continue
				}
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
		"index_url":            indexURL,
		"index_sha256":         s.repoIndexStoredSHA256(),
		"default_index_sha256": pluginapi.DefaultRepoIndexSHA256(),
		"download_urls":        s.pluginRepoDownloadURLs(),
		"schema":               index.Schema,
		"plugins":              plugins,
	}
	ok(c, payload)
}

// updatePluginRepository 保存索引地址与下载地址，并立即同步索引。
func (s *Server) updatePluginRepository(c *gin.Context) {
	var body struct {
		IndexURL     *string   `json:"index_url"`
		IndexSHA256  *string   `json:"index_sha256"`
		DownloadURLs *[]string `json:"download_urls"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}

	oldIndexURL := s.repoIndexURL()
	indexURL := oldIndexURL
	indexSHA256 := s.repoIndexStoredSHA256()
	downloadURLs := s.pluginRepoDownloadURLs()

	if body.IndexURL != nil {
		normalized, err := normalizeRepoIndexURL(*body.IndexURL)
		if err != nil {
			failKey(c, http.StatusBadRequest, "api.error.invalid_params")
			return
		}
		indexURL = normalized
	}
	if body.IndexSHA256 != nil {
		normalized, err := normalizeRepoSHA256(*body.IndexSHA256)
		if err != nil {
			failKey(c, http.StatusBadRequest, "api.error.invalid_params")
			return
		}
		indexSHA256 = normalized
	} else if indexURL != oldIndexURL {
		// 索引地址变化后旧哈希不再适用；未同时提交新哈希时清空，避免误拦新索引。
		indexSHA256 = ""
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
	if err := s.Store.SetSetting(pluginRepoSHA256Setting, indexSHA256); err != nil {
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
		"hash":      s.repoIndexSHA256(indexURL) != "",
	})

	if err := s.syncPluginRepositoryIndex(c.Request.Context(), true); err != nil {
		s.failPluginRepoFetch(c, err)
		return
	}
	ok(c, gin.H{
		"index_url":            indexURL,
		"index_sha256":         indexSHA256,
		"default_index_sha256": pluginapi.DefaultRepoIndexSHA256(),
		"download_urls":        downloadURLs,
	})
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

	index, indexURL, err := s.pluginRepoSnapshot(c.Request.Context(), false)
	if err != nil {
		s.failPluginRepoFetch(c, err)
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
		s.failPluginRepoDownload(c, err)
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
	installedFiles := make([]string, 0, len(result.Files))
	for name := range result.Files {
		installedFiles = append(installedFiles, name)
	}
	sort.Strings(installedFiles)
	companionCount := len(installedFiles) - 1
	if companionCount < 0 {
		companionCount = 0
	}
	s.Store.AddLogKey("settings", 0, "info", "log.settings.plugin_installed", map[string]any{
		"kind":          kind,
		"id":            entry.ID,
		"version":       info.version,
		"file":          entry.Lua,
		"hash_verified": true,
		"files":         len(installedFiles),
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
		"verified_files": installedFiles,
		"message": i18n.T(locale(c), "api.ok.plugin_repo_installed", map[string]any{
			"file":  entry.Lua,
			"count": companionCount,
		}),
	})
}

// failPluginRepoFetch 把索引拉取错误映射为 API 错误码。
// 索引文件哈希不匹配时直接返回具体校验错误，便于前端提示期望/实际值。
func (s *Server) failPluginRepoFetch(c *gin.Context, err error) {
	var localized *i18n.Error
	if errors.As(err, &localized) && localized.Key == "plugin.repo.index_hash_mismatch" {
		failErr(c, http.StatusBadGateway, err)
		return
	}
	failKey(c, http.StatusInternalServerError, "api.error.plugin_repo_fetch_failed",
		"error", service.SanitizeErrorText(err.Error()))
}

// failPluginRepoDownload 把下载层的可翻译错误映射为 API 错误码。
func (s *Server) failPluginRepoDownload(c *gin.Context, err error) {
	var localized *i18n.Error
	if errors.As(err, &localized) {
		if localized.Key == "plugin.repo.hash_mismatch" {
			failKey(c, http.StatusBadGateway, "api.error.plugin_repo_hash_mismatch")
			return
		}
	}
	failErr(c, http.StatusBadGateway, err)
}

// pluginInstallationOnDisk 判断安装记录对应的 Lua 脚本是否仍在插件目录中。
// 插件直接删除目录后安装记录仍留在数据库里，展示状态前必须回磁盘确认。
func (s *Server) pluginInstallationOnDisk(record model.PluginInstallation) bool {
	path, ok := s.pluginInstallationPath(record)
	if !ok {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

// pluginInstallationPath 把安装记录解析为插件脚本的实际路径。
// 插件目录未配置或文件名非法时返回 false，调用方不应据此清理记录。
func (s *Server) pluginInstallationPath(record model.PluginInstallation) (string, bool) {
	dir, _ := s.pluginKindDir(record.Kind)
	filename := strings.TrimSpace(record.Filename)
	if strings.TrimSpace(dir) == "" || filename == "" {
		return "", false
	}
	path, err := resolvePluginLuaPath(dir, filename)
	if err != nil {
		return "", false
	}
	return path, true
}

// dropMissingPluginInstallation 清理确认已从磁盘删除的安装记录。
// 删除前重新读取记录并比对更新时间：安装/升级会刷新 updated_at，
// 若记录已被并发更新则保留，避免误删刚写入的安装记录。
func (s *Server) dropMissingPluginInstallation(record model.PluginInstallation) {
	if s.Store == nil {
		return
	}
	current, found, err := s.Store.GetPluginInstallation(record.Kind, record.ID)
	if err != nil || !found || !current.UpdatedAt.Equal(record.UpdatedAt) {
		return
	}
	path, ok := s.pluginInstallationPath(current)
	if !ok {
		return
	}
	if info, statErr := os.Lstat(path); statErr == nil && info.Mode().IsRegular() {
		return
	}
	if err := s.Store.DeletePluginInstallation(record.Kind, record.ID); err != nil {
		if s.Logger != nil {
			s.Logger.Warn("清理失效插件安装记录失败", "kind", record.Kind, "id", record.ID, "error", service.SafeError(err))
		}
	}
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

// normalizeRepoSHA256 校验索引文件哈希；空值表示不校验。
func normalizeRepoSHA256(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return "", nil
	}
	if !repoSHA256Pattern.MatchString(value) {
		return "", fmt.Errorf("索引哈希值必须是 64 位十六进制")
	}
	return value, nil
}

// normalizeRepoDownloadURLs 校验并规范化下载基地址列表。
// 空列表恢复默认下载地址；保留用户书写的末尾斜杠，并忽略斜杠差异去重。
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
		value := u.String()
		key := strings.TrimSuffix(value, "/")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, value)
	}
	if len(out) == 0 {
		return pluginapi.DefaultRepoDownloadURLs(), nil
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
