package api

import (
	"errors"
	"fmt"
	"io"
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
	pluginapi "lactssl/internal/plugin"
	"lactssl/internal/service"
)

// dnsPluginEnabledSetting 保存被管理员启用的插件服务商 ID（JSON 数组）。
// 使用“启用白名单”：新安装默认不启用任何 DNS 服务商，
// 管理员必须显式启用后才会出现在 DNS 服务商列表中。
const dnsPluginEnabledSetting = "plugins.dns.enabled_providers"

// dnsPluginLegacyDisabledSetting 是旧版“停用列表”键，写入新白名单时顺手清理。
const dnsPluginLegacyDisabledSetting = "plugins.dns.disabled_providers"

// deployPluginEnabledSetting 保存被管理员启用的部署目标 ID（JSON 数组）。
// 迁移前内置的部署目标默认启用，其余插件目标需要显式启用。
const deployPluginEnabledSetting = "plugins.deploy.enabled_deployers"

// notifyPluginEnabledSetting 保存被管理员启用的通知渠道 ID（JSON 数组）。
const notifyPluginEnabledSetting = "plugins.notify.enabled_channels"

const (
	pluginKindDNS    = "dns"
	pluginKindDeploy = "deploy"
	pluginKindNotify = "notify"
	// maxLuaPluginSize 是单个 Lua 插件脚本的大小上限，避免把二进制伪装成脚本。
	maxLuaPluginSize int64 = 2 << 20
)

// pluginFileNamePattern 限制上传后落盘的文件名，避免路径穿越与不可控字符。
var pluginFileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// uploadedPlugin 汇总上传插件脚本的清单信息，用于接口响应与操作日志。
type uploadedPlugin struct {
	pluginID string
	name     string
	version  string
	digest   string
	items    []string
	aliases  []string
}

// dropPluginInstallationsForFile 删除与插件脚本文件名匹配的仓库安装记录。
// 上传覆盖后文件不再受仓库安装记录锚定，保留旧记录会让发现阶段按旧摘要
// 拒绝新文件。
func (s *Server) dropPluginInstallationsForFile(kind, filename string) {
	if s.Store == nil {
		return
	}
	records, err := s.Store.ListPluginInstallations()
	if err != nil {
		if s.Logger != nil {
			s.Logger.Warn("读取插件安装记录失败", "kind", kind, "file", filename, "error", service.SafeError(err))
		}
		return
	}
	for _, record := range records {
		if record.Kind != kind || record.Filename != filename {
			continue
		}
		if err := s.Store.DeletePluginInstallation(kind, record.ID); err != nil {
			if s.Logger != nil {
				s.Logger.Warn("删除插件安装记录失败", "kind", kind, "id", record.ID, "error", service.SafeError(err))
			}
		}
	}
}

// DiscoverPlugins 按当前配置重新扫描外部 DNS 插件目录，并记录最近一次结果。
func (s *Server) DiscoverPlugins() pluginapi.DNSDiscoverResult {
	return s.pluginManagerService().DiscoverDNS()
}

// DiscoverDeployPlugins 按当前配置重新扫描外部证书部署插件目录。
func (s *Server) DiscoverDeployPlugins() pluginapi.DeployDiscoverResult {
	return s.pluginManagerService().DiscoverDeploy()
}

// DiscoverNotifyPlugins 按当前配置重新扫描外部通知插件目录。
func (s *Server) DiscoverNotifyPlugins() pluginapi.NotifyDiscoverResult {
	return s.pluginManagerService().DiscoverNotify()
}

// listPlugins 返回外部插件状态与目标清单，供设置页展示与排障。
func (s *Server) listPlugins(c *gin.Context) {
	manager := s.pluginManagerService()
	dnsResult := manager.DNSResult()
	deployResult := manager.DeployResult()
	notifyResult := manager.NotifyResult()

	providers := append([]pluginapi.DNSExternalProvider{}, pluginapi.BuiltinDNSProviders()...)
	providers = append(providers, pluginapi.ExternalDNSProviders()...)
	providers = append(providers, s.shadowDNSProviders()...)
	sort.Slice(providers, func(i, j int) bool { return providers[i].ID < providers[j].ID })
	deployers := append([]pluginapi.DeployExternalDeployer{}, pluginapi.BuiltinDeployers()...)
	deployers = append(deployers, visibleExternalDeployers()...)
	deployers = append(deployers, s.shadowDeployers()...)
	sort.Slice(deployers, func(i, j int) bool { return deployers[i].ID < deployers[j].ID })
	channels := append([]pluginapi.NotifyExternalChannel{}, pluginapi.BuiltinNotifyChannels()...)
	channels = append(channels, pluginapi.ExternalNotifyChannels()...)
	channels = append(channels, s.shadowNotifyChannels()...)
	sort.Slice(channels, func(i, j int) bool { return channels[i].ID < channels[j].ID })

	ok(c, gin.H{
		"enabled":        s.PluginsEnabled,
		"dir":            s.PluginDir,
		"scripts":        pluginapi.ExternalDNSScripts(),
		"providers":      providers,
		"files":          s.pluginFiles(pluginKindDNS),
		"errors":         dnsResult.Errors,
		"skipped":        dnsResult.Skipped,
		"disabled_files": dnsResult.DisabledFiles,
		"limits": gin.H{
			"memory_limit_mb": s.PluginMemoryLimitMB,
			"timeout_seconds": int(s.PluginTimeout.Seconds()),
			"max_output_kb":   s.PluginMaxOutputKB,
		},
		"deploy": gin.H{
			"enabled":        s.DeployPluginsEnabled,
			"dir":            s.DeployPluginDir,
			"scripts":        pluginapi.ExternalDeployScripts(),
			"deployers":      deployers,
			"files":          s.pluginFiles(pluginKindDeploy),
			"errors":         deployResult.Errors,
			"skipped":        deployResult.Skipped,
			"disabled":       deployResult.Disabled,
			"disabled_files": deployResult.DisabledFiles,
			"limits": gin.H{
				"memory_limit_mb": s.DeployPluginMemoryLimitMB,
				"timeout_seconds": int(s.DeployPluginTimeout.Seconds()),
				"max_output_kb":   s.DeployPluginMaxOutputKB,
			},
		},
		"notify": gin.H{
			"enabled":        s.NotifyPluginsEnabled,
			"dir":            s.NotifyPluginDir,
			"scripts":        pluginapi.ExternalNotifyScripts(),
			"channels":       channels,
			"files":          s.pluginFiles(pluginKindNotify),
			"errors":         notifyResult.Errors,
			"skipped":        notifyResult.Skipped,
			"disabled":       notifyResult.Disabled,
			"disabled_files": notifyResult.DisabledFiles,
			"limits": gin.H{
				"memory_limit_mb": s.NotifyPluginMemoryLimitMB,
				"timeout_seconds": int(s.NotifyPluginTimeout.Seconds()),
				"max_output_kb":   s.NotifyPluginMaxOutputKB,
			},
		},
	})
}

// pluginFileView 描述插件目录中的单个插件脚本文件，供管理界面展示与删除。
type pluginFileView struct {
	Kind          string   `json:"kind"`
	File          string   `json:"file"`
	Name          string   `json:"name,omitempty"`
	Size          int64    `json:"size"`
	Modified      string   `json:"modified,omitempty"`
	Source        string   `json:"source"`
	PluginID      string   `json:"id,omitempty"`
	Version       string   `json:"version,omitempty"`
	Enabled       bool     `json:"enabled"`
	Items         []string `json:"items"`
	IndexRevision uint64   `json:"index_revision,omitempty"`
	IndexDigest   string   `json:"index_digest,omitempty"`
	EntryDigest   string   `json:"entry_digest,omitempty"`
}

// pluginFiles 列出指定类型的插件目录中的 Lua 脚本文件。
// 新布局每个插件一个目录（<root>/<id>/<id>.lua），同时兼容旧的扁平脚本；
// 每个插件只返回一行，File 始终是 Lua 文件名，前端分组逻辑保持不变。
// 安装记录与发现结果用于标注来源和提供的条目；
// 即使 manifest 无法解析，文件仍会列出，方便管理员删除损坏的脚本。
func (s *Server) pluginFiles(kind string) []pluginFileView {
	dir, enabled := s.pluginKindDir(kind)
	if !enabled || strings.TrimSpace(dir) == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	records := map[string]model.PluginInstallation{}
	if list, err := s.Store.ListPluginInstallations(); err == nil {
		for _, record := range list {
			if record.Kind == kind {
				records[record.Filename] = record
			}
		}
	}
	out := make([]pluginFileView, 0, len(entries))
	disabled := s.fileDisabledSet(kind)
	metas := map[string]model.PluginFileMeta{}
	if list, err := s.Store.ListPluginFileMeta(kind); err == nil {
		for _, meta := range list {
			metas[meta.Filename] = meta
		}
	}
	// 兼容迁移过渡期同时存在扁平文件与同名目录的情况，按 Lua 文件名去重。
	seen := make(map[string]bool, len(entries))
	add := func(name, path string, info os.FileInfo) {
		key := normalizePluginFile(name)
		if name == "" || seen[key] {
			return
		}
		seen[key] = true
		items := []string(nil)
		version := ""
		if info != nil {
			items, version = s.pluginFileItems(kind, path)
		}
		meta, hasMeta := metas[name]
		if len(items) == 0 && hasMeta {
			for _, item := range meta.Entries {
				items = append(items, item.ID)
			}
			sort.Strings(items)
		}
		if version == "" && hasMeta {
			version = meta.Version
		}
		displayName := ""
		if hasMeta {
			displayName = meta.Name
		}
		item := pluginFileView{
			Kind:    kind,
			File:    name,
			Name:    displayName,
			Items:   items,
			Version: version,
			Enabled: !disabled[normalizePluginFile(name)],
		}
		if info != nil {
			item.Size = info.Size()
			item.Modified = info.ModTime().UTC().Format(time.RFC3339)
		}
		if record, found := records[name]; found {
			// 上传安装记录与仓库安装共用 plugin_installations；上传来源在
			// 管理界面仍按「手动安装」展示，避免引入前端未知的来源枚举。
			if strings.EqualFold(record.Source, "upload") {
				item.Source = "manual"
			} else {
				item.Source = "repo"
			}
			item.PluginID = record.ID
			item.Version = record.Version
			item.IndexRevision = record.IndexRevision
			item.IndexDigest = record.IndexDigest
			item.EntryDigest = record.EntryDigest
		} else {
			item.Source = "manual"
		}
		out = append(out, item)
	}
	for _, entry := range entries {
		name := entry.Name()
		// 点文件是上传/安装过程产生的临时文件；符号链接等非普通文件不列出。
		if strings.HasPrefix(name, ".") {
			continue
		}
		if entry.IsDir() {
			// 插件目录只认其中的 Lua 脚本，plugin.json/i18n.json/icon 等忽略。
			luaName, info, err := findPluginLuaInDir(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			add(luaName, filepath.Join(dir, name, luaName), info)
			continue
		}
		if !entry.Type().IsRegular() || !strings.EqualFold(filepath.Ext(name), ".lua") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		add(name, filepath.Join(dir, name), info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out
}

// visibleExternalDeployers 返回管理界面需要展示的部署目标。
// 合并后的规范目标存在时隐藏旧 ID，避免「插件」页出现重复条目。
func visibleExternalDeployers() []pluginapi.DeployExternalDeployer {
	all := pluginapi.ExternalDeployers()
	enabled := make(map[string]bool, len(all))
	for _, deployer := range all {
		enabled[deployer.ID] = deployer.Enabled
	}
	out := make([]pluginapi.DeployExternalDeployer, 0, len(all))
	for _, deployer := range all {
		if canonical, ok := service.DeprecatedDeployTypeCanonical[deployer.ID]; ok && enabled[canonical] && service.DeprecatedDeployTypeReplaced(deployer.ID) {
			continue
		}
		out = append(out, deployer)
	}
	return out
}

// rescanPlugins 手动重扫 DNS 与部署插件目录，避免新增插件后必须重启服务。
// 重扫本身不修改配置。
func (s *Server) rescanPlugins(c *gin.Context) {
	if !s.PluginsEnabled && !s.DeployPluginsEnabled && !s.NotifyPluginsEnabled {
		failKey(c, http.StatusBadRequest, "api.error.plugins_disabled")
		return
	}
	dnsResult := s.DiscoverPlugins()
	deployResult := s.DiscoverDeployPlugins()
	notifyResult := s.DiscoverNotifyPlugins()
	if s.PluginsEnabled {
		s.Store.AddLogKey("settings", 0, "info", "log.settings.plugins_rescanned", map[string]any{
			"providers": dnsResult.Providers,
			"scripts":   dnsResult.Scripts,
			"errors":    len(dnsResult.Errors),
		})
	}
	if s.DeployPluginsEnabled {
		s.Store.AddLogKey("settings", 0, "info", "log.settings.deploy_plugins_rescanned", map[string]any{
			"deployers": deployResult.Deployers,
			"scripts":   deployResult.Scripts,
			"errors":    len(deployResult.Errors),
		})
	}
	if s.NotifyPluginsEnabled {
		s.Store.AddLogKey("settings", 0, "info", "log.settings.notify_plugins_rescanned", map[string]any{
			"channels": notifyResult.Channels,
			"scripts":  notifyResult.Scripts,
			"errors":   len(notifyResult.Errors),
		})
	}
	ok(c, gin.H{
		"providers": dnsResult.Providers,
		"scripts":   dnsResult.Scripts,
		"errors":    dnsResult.Errors,
		"deploy":    deployResult,
		"notify":    notifyResult,
	})
}

// uploadPlugin 接收一个 Lua 插件脚本，校验清单后写入插件目录并立即重扫。
func (s *Server) uploadPlugin(c *gin.Context) {
	// 同一时间只处理一个上传，避免同名文件互相覆盖或重扫结果交错。
	s.pluginUploadMu.Lock()
	defer s.pluginUploadMu.Unlock()

	// 只允许 2 MB 的 Lua 脚本，额外预留 1 MB 给 multipart 头部等开销。
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxLuaPluginSize+(1<<20))
	if err := c.Request.ParseMultipartForm(32 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			failKey(c, http.StatusRequestEntityTooLarge, "api.error.plugin_file_too_large")
			return
		}
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if c.Request.MultipartForm != nil {
		defer c.Request.MultipartForm.RemoveAll()
	}

	kind := strings.ToLower(strings.TrimSpace(c.Request.FormValue("kind")))
	var dir string
	switch kind {
	case pluginKindDNS:
		if !s.PluginsEnabled {
			failKey(c, http.StatusBadRequest, "api.error.plugins_disabled")
			return
		}
		dir = strings.TrimSpace(s.PluginDir)
	case pluginKindDeploy:
		if !s.DeployPluginsEnabled {
			failKey(c, http.StatusBadRequest, "api.error.deploy_plugins_disabled")
			return
		}
		dir = strings.TrimSpace(s.DeployPluginDir)
	case pluginKindNotify:
		if !s.NotifyPluginsEnabled {
			failKey(c, http.StatusBadRequest, "api.error.notify_plugins_disabled")
			return
		}
		dir = strings.TrimSpace(s.NotifyPluginDir)
	default:
		failKey(c, http.StatusBadRequest, "api.error.plugin_kind_invalid")
		return
	}
	if dir == "" {
		failKey(c, http.StatusBadRequest, "api.error.plugin_dir_unavailable")
		return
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
	// 上传只接受 Lua 脚本，其他扩展名一律拒绝。
	if !strings.EqualFold(filepath.Ext(fileHeader.Filename), ".lua") {
		failKey(c, http.StatusBadRequest, "api.error.plugin_lua_required")
		return
	}
	if fileHeader.Size > maxLuaPluginSize {
		failKey(c, http.StatusRequestEntityTooLarge, "api.error.plugin_file_too_large")
		return
	}

	// name 可选：浏览器上传的文件名可能包含空格或中文，允许管理员另存为合法文件名。
	rawName := strings.TrimSpace(c.Request.FormValue("name"))
	if rawName == "" {
		rawName = fileHeader.Filename
	}
	name := filepath.Base(strings.ReplaceAll(rawName, "\\", "/"))
	if !pluginFileNamePattern.MatchString(name) {
		failKey(c, http.StatusBadRequest, "api.error.plugin_name_invalid")
		return
	}
	// 管理员可以通过 name 字段另存文件名，最终类型以落盘文件名为准。
	if !strings.EqualFold(filepath.Ext(name), ".lua") {
		failKey(c, http.StatusBadRequest, "api.error.plugin_lua_required")
		return
	}
	overwrite := strings.EqualFold(strings.TrimSpace(c.Request.FormValue("overwrite")), "true")

	if err := os.MkdirAll(dir, 0o700); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}

	src, err := fileHeader.Open()
	if err != nil {
		failKey(c, http.StatusBadRequest, "api.error.plugin_file_required")
		return
	}
	defer src.Close()

	// 先写入以点开头的临时文件，Discover 会跳过点文件，避免扫描到半成品。
	// 文件名固定保留 .lua 后缀，让探测函数能识别脚本类型。
	tmp, err := os.CreateTemp(dir, ".upload-*.lua")
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	tmpName := tmp.Name()
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	written, err := io.Copy(tmp, io.LimitReader(src, maxLuaPluginSize+1))
	if err != nil {
		_ = tmp.Close()
		failErr(c, http.StatusBadRequest, err)
		return
	}
	if written > maxLuaPluginSize {
		_ = tmp.Close()
		failKey(c, http.StatusRequestEntityTooLarge, "api.error.plugin_file_too_large")
		return
	}
	if written == 0 {
		_ = tmp.Close()
		failKey(c, http.StatusBadRequest, "api.error.plugin_file_required")
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if err := tmp.Close(); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}

	// 在落盘到最终位置前先探测 manifest，非法脚本不会污染插件目录。
	info, err := s.inspectUploadedPlugin(kind, tmpName)
	if err != nil {
		failKey(c, http.StatusBadRequest, "api.error.plugin_manifest_invalid",
			"error", service.SanitizeErrorText(err.Error()))
		return
	}

	// 运行时目录按插件 ID 组织：优先 manifest 顶层 ID，其次首个条目 ID，
	// 最后退回上传文件名。Lua 文件名仍是数据库中的稳定身份。
	pluginID := strings.TrimSpace(info.pluginID)
	if pluginID == "" && len(info.items) > 0 {
		pluginID = strings.TrimSpace(info.items[0])
	}
	if pluginID == "" {
		pluginID = pluginLuaDirID(name)
	}
	pluginID = filepath.Base(strings.ReplaceAll(pluginID, "\\", "/"))
	if pluginID == "" || pluginID == "." || pluginID == ".." || !pluginFileNamePattern.MatchString(pluginID) {
		failKey(c, http.StatusBadRequest, "api.error.plugin_name_invalid")
		return
	}
	info.pluginID = pluginID

	root := filepath.Clean(dir)
	targetDir := filepath.Join(root, pluginID)
	if targetDir == root || filepath.Dir(targetDir) != root {
		failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
		return
	}
	target := filepath.Join(targetDir, name)
	legacy := filepath.Join(root, name)

	// 目标插件目录已存在时必须是目录，并记录其中现有的 Lua 脚本。
	targetDirExisted := false
	existingLua := ""
	if stat, statErr := os.Lstat(targetDir); statErr == nil {
		targetDirExisted = true
		if !stat.IsDir() {
			failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
			return
		}
		if luaName, _, findErr := findPluginLuaInDir(targetDir); findErr == nil {
			existingLua = luaName
		} else if !errors.Is(findErr, os.ErrNotExist) {
			failErr(c, http.StatusInternalServerError, findErr)
			return
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		failErr(c, http.StatusInternalServerError, statErr)
		return
	}

	// 目标文件、目录内已有脚本以及旧的扁平文件都可能需要覆盖。
	targetExists := false
	if stat, statErr := os.Lstat(target); statErr == nil {
		if !stat.Mode().IsRegular() {
			failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
			return
		}
		targetExists = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		failErr(c, http.StatusInternalServerError, statErr)
		return
	}
	legacyExists := false
	if stat, statErr := os.Lstat(legacy); statErr == nil {
		if !stat.Mode().IsRegular() {
			failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
			return
		}
		legacyExists = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		failErr(c, http.StatusInternalServerError, statErr)
		return
	}
	// 同一插件目录里若已有不同名的 Lua 脚本，覆盖上传时用新脚本替换它，
	// 保证目录内始终只有一个脚本。
	replaceExisting := existingLua != "" && existingLua != name
	// Lua 文件名是运行时身份；其他插件目录已有同名脚本时不能再写入，
	// 否则摘要缓存与文件级启停会互相覆盖。
	if other := pluginDirWithLua(root, name, targetDir); other != "" {
		failKey(c, http.StatusConflict, "api.error.plugin_exists")
		return
	}
	exists := targetExists || legacyExists || replaceExisting
	if exists && !overwrite {
		failKey(c, http.StatusConflict, "api.error.plugin_exists")
		return
	}

	// 上传同样在落盘前检查 ID/别名冲突；排除即将写入或替换的目标文件，
	// 避免同一插件的目录脚本或旧扁平文件被误判为冲突。
	ignored := []string{name}
	if replaceExisting {
		ignored = append(ignored, existingLua)
	}
	if conflict := s.detectPluginConflicts(kind, info.items, info.aliases, false, pluginID, info.name, ignored...); conflict != nil {
		failPluginConflict(c, conflict)
		return
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if !targetDirExisted {
		// 失败回滚时清掉本次新建的空目录；成功写入后目录非空，删除会自然失败。
		defer func() { _ = os.Remove(targetDir) }()
	}

	// 覆盖时先把旧文件改名备份，rename 失败则恢复，避免上传失败导致插件丢失。
	type pluginBackup struct {
		original string
		backup   string
	}
	backups := make([]pluginBackup, 0, 3)
	backupFile := func(path string) bool {
		if strings.TrimSpace(path) == "" {
			return true
		}
		backup := filepath.Join(filepath.Dir(path), fmt.Sprintf(".replaced-%d-%s", time.Now().UnixNano(), filepath.Base(path)))
		if err := os.Rename(path, backup); err != nil {
			failErr(c, http.StatusInternalServerError, err)
			return false
		}
		backups = append(backups, pluginBackup{original: path, backup: backup})
		return true
	}
	restoreBackups := func() {
		for i := len(backups) - 1; i >= 0; i-- {
			_ = os.Rename(backups[i].backup, backups[i].original)
		}
	}
	discardBackups := func() {
		for _, item := range backups {
			_ = os.Remove(item.backup)
		}
	}
	if targetExists {
		if !backupFile(target) {
			restoreBackups()
			return
		}
	}
	if replaceExisting {
		if !backupFile(filepath.Join(targetDir, existingLua)) {
			restoreBackups()
			return
		}
	}
	if legacyExists {
		if !backupFile(legacy) {
			restoreBackups()
			return
		}
	}
	if err := os.Rename(tmpName, target); err != nil {
		restoreBackups()
		if !targetDirExisted {
			_ = os.Remove(targetDir)
		}
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	removeTemp = false
	discardBackups()

	// 覆盖同名仓库插件脚本时，旧安装记录会让发现阶段按旧摘要拒绝新文件；
	// 上传成功后该文件改由 plugin_file_meta 与新的上传记录锚定，因此移除旧记录。
	s.dropPluginInstallationsForFile(kind, name)
	if replaceExisting {
		s.dropPluginInstallationsForFile(kind, existingLua)
	}
	// 记录安装来源与摘要，让 plugin_installations 反映真实的上传安装，
	// 发现阶段也能据此拒绝落盘后被替换的文件。
	if s.Store != nil {
		if err := s.Store.UpsertPluginInstallation(model.PluginInstallation{
			Kind:     kind,
			ID:       pluginID,
			Version:  info.version,
			Filename: name,
			SHA256:   info.digest,
			Source:   "upload",
		}); err != nil && s.Logger != nil {
			s.Logger.Warn("记录插件安装失败", "kind", kind, "file", name, "error", service.SafeError(err))
		}
	}
	// 先缓存完整清单，再重扫；即使随后发现失败，插件页仍能展示条目并执行清理。
	s.upsertPluginFileMeta(kind, name, info.name, info.version, info.digest, info.items)
	s.prunePluginEnabledWhitelist(kind)
	// 目录内脚本改名后沿用原文件的启停状态，并清理旧文件名的缓存。
	if replaceExisting {
		wasDisabled := s.fileDisabledSet(kind)[normalizePluginFile(existingLua)]
		s.dropPluginFileMeta(kind, existingLua)
		if wasDisabled {
			_ = s.updatePluginFileEnabled(kind, name, false)
		} else if err := s.updatePluginFileEnabled(kind, name, true); err != nil {
			s.Store.AddLogKey("settings", 0, "warning", "log.settings.plugin_file_state_failed", map[string]any{
				"kind": kind, "file": name, "error": err.Error(),
			})
		}
	}
	// 新上传的插件脚本与仓库下载一致，默认停用文件级加载；覆盖已有文件保留原状态。
	if !exists {
		s.disablePluginItemsForNewFile(kind, name, info.items)
		if err := s.updatePluginFileEnabled(kind, name, false); err != nil {
			s.Store.AddLogKey("settings", 0, "warning", "log.settings.plugin_file_state_failed", map[string]any{
				"kind": kind, "file": name, "error": err.Error(),
			})
		}
	}

	// 安装完成后立即重扫，让新服务商/部署目标无需重启即可使用。
	var scanErrors []string
	var scanKey string
	switch kind {
	case pluginKindDNS:
		result := s.DiscoverPlugins()
		scanErrors = result.Errors
		scanKey = "log.settings.plugin_uploaded"
	case pluginKindDeploy:
		result := s.DiscoverDeployPlugins()
		scanErrors = result.Errors
		scanKey = "log.settings.deploy_plugin_uploaded"
	case pluginKindNotify:
		result := s.DiscoverNotifyPlugins()
		scanErrors = result.Errors
		scanKey = "log.settings.notify_plugin_uploaded"
	}
	s.Store.AddLogKey("settings", 0, "warning", scanKey, map[string]any{
		"kind":      kind,
		"plugin_id": info.pluginID,
		"file":      name,
		"name":      info.name,
		"version":   info.version,
		"items":     len(info.items),
	})
	ok(c, gin.H{
		"kind":      kind,
		"plugin_id": info.pluginID,
		"file":      name,
		"name":      info.name,
		"version":   info.version,
		"sha256":    info.digest,
		"items":     info.items,
		"errors":    scanErrors,
		"message":   i18n.T(locale(c), "api.ok.plugin_uploaded", map[string]any{"file": name}),
	})
}

// inspectUploadedPlugin 按插件类型探测临时文件，返回清单信息但不注册到运行时。
func (s *Server) inspectUploadedPlugin(kind, path string) (uploadedPlugin, error) {
	switch kind {
	case pluginKindDNS:
		manifest, digest, err := pluginapi.InspectDNSScript(path, pluginapi.DNSDiscoverConfig{
			SandboxProfile: s.PluginSandbox,
			MemoryLimitMB:  s.PluginMemoryLimitMB,
			Timeout:        s.PluginTimeout,
			MaxOutputKB:    s.PluginMaxOutputKB,
		})
		if err != nil {
			return uploadedPlugin{}, err
		}
		info := uploadedPlugin{pluginID: manifest.ID, name: manifest.Name, version: manifest.Version, digest: digest}
		for _, provider := range manifest.Providers {
			info.items = append(info.items, provider.ID)
			info.aliases = append(info.aliases, provider.Aliases...)
		}
		return info, nil
	case pluginKindDeploy:
		manifest, digest, err := pluginapi.InspectDeployScript(path, pluginapi.DeployDiscoverConfig{
			SandboxProfile: s.DeployPluginSandbox,
			MemoryLimitMB:  s.DeployPluginMemoryLimitMB,
			Timeout:        s.DeployPluginTimeout,
			MaxOutputKB:    s.DeployPluginMaxOutputKB,
			KnownIDs:       service.BuiltinDeployTypeIDs(),
		})
		if err != nil {
			return uploadedPlugin{}, err
		}
		info := uploadedPlugin{pluginID: manifest.ID, name: manifest.Name, version: manifest.Version, digest: digest}
		for _, deployer := range manifest.Deployers {
			info.items = append(info.items, deployer.ID)
			info.aliases = append(info.aliases, deployer.Aliases...)
		}
		return info, nil
	case pluginKindNotify:
		manifest, digest, err := pluginapi.InspectNotifyScript(path, pluginapi.NotifyDiscoverConfig{
			SandboxProfile: s.NotifyPluginSandbox,
			MemoryLimitMB:  s.NotifyPluginMemoryLimitMB,
			Timeout:        s.NotifyPluginTimeout,
			MaxOutputKB:    s.NotifyPluginMaxOutputKB,
			KnownIDs:       service.BuiltinNotifyChannelIDs(),
		})
		if err != nil {
			return uploadedPlugin{}, err
		}
		info := uploadedPlugin{pluginID: manifest.ID, name: manifest.Name, version: manifest.Version, digest: digest}
		for _, channel := range manifest.Channels {
			info.items = append(info.items, channel.ID)
			info.aliases = append(info.aliases, channel.Aliases...)
		}
		return info, nil
	default:
		return uploadedPlugin{}, fmt.Errorf("不支持的插件类型: %s", kind)
	}
}

// deletePluginFile 删除插件目录中的 Lua 脚本文件。
// 删除文件等同于卸载该脚本提供的全部条目；
// 同时清理仓库安装记录与启用白名单，随后重扫插件目录。
func (s *Server) deletePluginFile(c *gin.Context) {
	kind := strings.ToLower(strings.TrimSpace(c.Param("kind")))
	dir, enabled := s.pluginKindDir(kind)
	if strings.TrimSpace(dir) == "" || !enabled {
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
		return
	}
	name := strings.TrimSpace(c.Param("file"))
	path, err := resolvePluginLuaPath(dir, name)
	if err != nil {
		failKey(c, http.StatusBadRequest, "api.error.plugin_name_invalid")
		return
	}

	// 与上传/安装共用一把锁，避免删除过程中目录被重扫或同名文件被写回。
	s.pluginUploadMu.Lock()
	defer s.pluginUploadMu.Unlock()

	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			failKey(c, http.StatusNotFound, "api.error.plugin_file_not_found")
			return
		}
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if !info.Mode().IsRegular() {
		failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
		return
	}
	// 落盘文件名才是数据库中的稳定键，参数大小写或别名也能正确清理。
	name = filepath.Base(path)

	// 删除前先记录该文件提供的条目，删除后无法再从发现结果中获取。
	items, _ := s.pluginFileItems(kind, path)
	// 新布局下脚本位于 <root>/<id>/ 中，删除整个插件目录（含元数据/图标）；
	// 旧的扁平脚本只删除文件本身。目录必须是插件根目录的直接子目录。
	removeDir := ""
	root := filepath.Clean(dir)
	parent := filepath.Dir(filepath.Clean(path))
	if parent != root {
		rel, relErr := filepath.Rel(root, parent)
		if relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.Contains(rel, string(filepath.Separator)) {
			failKey(c, http.StatusBadRequest, "api.error.plugin_path_invalid")
			return
		}
		removeDir = parent
	}
	if removeDir != "" {
		err = os.RemoveAll(removeDir)
	} else {
		err = os.Remove(path)
	}
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	// 仓库安装记录按文件名匹配，兼容记录 ID 与 manifest 不一致的情况。
	if records, err := s.Store.ListPluginInstallations(); err == nil {
		for _, record := range records {
			if record.Kind == kind && record.Filename == name {
				_ = s.Store.DeletePluginInstallation(kind, record.ID)
			}
		}
	}
	s.removePluginFileData(kind, name, items)
	scanErrors := s.rescanPluginKind(kind)
	s.Store.AddLogKey("settings", 0, "warning", "log.settings.plugin_file_deleted", map[string]any{
		"kind":  kind,
		"file":  name,
		"items": len(items),
	})
	ok(c, gin.H{
		"deleted": kind + "/" + name,
		"items":   items,
		"errors":  scanErrors,
	})
}

// removePluginWhitelistEntries 从启用白名单移除指定条目。
// 默认启用的内置条目由 save* 函数保留，重新安装插件脚本后无需再次启用。
func (s *Server) removePluginWhitelistEntries(kind string, ids []string) {
	if len(ids) == 0 {
		return
	}
	switch kind {
	case pluginKindDNS:
		set := s.dnsPluginEnabledSet()
		for _, id := range ids {
			delete(set, id)
		}
		_ = s.saveDNSPluginEnabledSet(set)
	case pluginKindDeploy:
		set := s.deployPluginEnabledSet()
		for _, id := range ids {
			delete(set, id)
		}
		_ = s.saveDeployPluginEnabledSet(set)
	case pluginKindNotify:
		set := s.notifyPluginEnabledSet()
		for _, id := range ids {
			delete(set, id)
		}
		_ = s.saveNotifyPluginEnabledSet(set)
	}
}

// disablePluginItemsForNewFile 清理新安装文件条目在启用白名单中的默认勾选。
// 迁移阶段写入的内置默认白名单用于保留升级前的启用状态，但新下载的插件不应
// 因此自动启用条目：只有仍由其他已安装文件提供的条目才保留原状态。
// 升级或覆盖同名文件不会调用该函数，因此管理员已启用/停用的条目保持不变。
func (s *Server) disablePluginItemsForNewFile(kind, filename string, ids []string) {
	if len(ids) == 0 {
		return
	}
	others := make(map[string]bool)
	if s.Store != nil {
		if list, err := s.Store.ListPluginFileMeta(kind); err == nil {
			for _, meta := range list {
				if meta.Filename == filename {
					continue
				}
				for _, entry := range meta.Entries {
					others[normalizePluginItemID(kind, entry.ID)] = true
				}
			}
		}
	}
	switch kind {
	case pluginKindDNS:
		set := s.dnsPluginEnabledSet()
		changed := false
		for _, id := range ids {
			id = normalizePluginItemID(pluginKindDNS, id)
			if id == "" || others[id] {
				continue
			}
			if set[id] {
				delete(set, id)
				changed = true
			}
		}
		if changed {
			_ = s.saveDNSPluginEnabledSet(set)
		}
	case pluginKindDeploy:
		set := s.deployPluginEnabledSet()
		changed := false
		for _, id := range ids {
			canonical := normalizePluginItemID(pluginKindDeploy, id)
			if canonical == "" || others[canonical] {
				continue
			}
			// 合并目标可能同时以旧 ID 与规范 ID 留在白名单里，一并清理，
			// 避免读取白名单时被 promoteMergedDeployTypes 重新补回。
			for _, key := range deployWhitelistKeys(id) {
				if set[key] {
					delete(set, key)
					changed = true
				}
			}
		}
		if changed {
			_ = s.saveDeployPluginEnabledSet(set)
		}
	case pluginKindNotify:
		set := s.notifyPluginEnabledSet()
		changed := false
		for _, id := range ids {
			id = normalizePluginItemID(kind, id)
			if id == "" || others[id] {
				continue
			}
			if set[id] {
				delete(set, id)
				changed = true
			}
		}
		if changed {
			_ = s.saveNotifyPluginEnabledSet(set)
		}
	}
}

// deployWhitelistKeys 返回某个部署目标在启用白名单中可能使用的全部键。
func deployWhitelistKeys(id string) []string {
	canonical := normalizePluginItemID(pluginKindDeploy, id)
	keys := []string{strings.ToLower(strings.TrimSpace(id)), canonical}
	for legacy, canon := range service.DeprecatedDeployTypeCanonical {
		if canon == canonical {
			keys = append(keys, legacy)
		}
	}
	return keys
}

// setPluginProviderEnabled 启用或停用单个插件服务商。
// 内置服务商不属于插件，始终可用，不能通过该接口修改。
func (s *Server) setPluginProviderEnabled(c *gin.Context) {
	if !s.PluginsEnabled {
		failKey(c, http.StatusBadRequest, "api.error.plugins_disabled")
		return
	}
	id := strings.ToLower(strings.TrimSpace(c.Param("id")))
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if _, found := pluginapi.ExternalDNSProviderInfo(id); !found {
		// 只有编译进当前主程序的内置实现才算“内置”；
		// 未编译的服务商必须先由插件提供，不能通过停用列表操作。
		if plugin, registered := pluginapi.LookupDNS(id); registered && plugin.Source() == pluginapi.SourceBuiltin {
			failKey(c, http.StatusBadRequest, "api.error.plugin_provider_builtin")
			return
		}
		failKey(c, http.StatusNotFound, "api.error.plugin_provider_not_found")
		return
	}
	updated, _, err := s.updateDNSPluginProviders([]string{id}, *body.Enabled)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if len(updated) == 0 {
		failKey(c, http.StatusNotFound, "api.error.plugin_provider_not_found")
		return
	}
	result := s.DiscoverPlugins()
	action := "log.settings.plugin_provider_disabled"
	if *body.Enabled {
		action = "log.settings.plugin_provider_enabled"
	}
	s.Store.AddLogKey("settings", 0, "info", action, map[string]any{"provider": id})
	ok(c, gin.H{
		"id":      id,
		"enabled": *body.Enabled,
		"errors":  result.Errors,
	})
}

// setPluginProvidersEnabled 批量启用或停用插件服务商。
// ids 为空时作用于当前发现的所有插件服务商。
func (s *Server) setPluginProvidersEnabled(c *gin.Context) {
	if !s.PluginsEnabled {
		failKey(c, http.StatusBadRequest, "api.error.plugins_disabled")
		return
	}
	var body struct {
		Enabled *bool    `json:"enabled"`
		IDs     []string `json:"ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	ids := body.IDs
	if len(ids) == 0 {
		seen := map[string]bool{}
		add := func(id string) {
			id = strings.ToLower(strings.TrimSpace(id))
			if id != "" && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		for _, provider := range pluginapi.BuiltinDNSProviders() {
			add(provider.ID)
		}
		for _, provider := range pluginapi.ListDNS() {
			add(provider.ID())
		}
		for _, provider := range pluginapi.ExternalDNSProviders() {
			add(provider.ID)
		}
		for _, provider := range s.shadowDNSProviders() {
			add(provider.ID)
		}
	}
	updated, skipped, err := s.updateDNSPluginProviders(ids, *body.Enabled)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	result := pluginapi.DNSDiscoverResult{}
	if len(updated) > 0 {
		result = s.DiscoverPlugins()
		s.Store.AddLogKey("settings", 0, "info", "log.settings.plugin_providers_updated", map[string]any{
			"count": len(updated),
		})
	}
	ok(c, gin.H{
		"updated": len(updated),
		"ids":     updated,
		"skipped": skipped,
		"enabled": *body.Enabled,
		"errors":  result.Errors,
	})
}

// updateDNSPluginProviders 写入启用白名单并返回实际更新的服务商。
// 找不到对应插件元数据的 ID 会被跳过，避免白名单无限膨胀。

// defaultDNSPluginEnabledSet 返回默认启用的插件服务商集合。
// 新安装默认不启用任何 DNS 服务商，由管理员在插件页按需开启。

// setDeployPluginDeployerEnabled 启用或停用单个插件部署目标。
// 本地文件与 SSH 属于内置目标，始终可用，不能通过该接口修改。
func (s *Server) setDeployPluginDeployerEnabled(c *gin.Context) {
	if !s.DeployPluginsEnabled {
		failKey(c, http.StatusBadRequest, "api.error.deploy_plugins_disabled")
		return
	}
	id := strings.ToLower(strings.TrimSpace(c.Param("id")))
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if service.BuiltinDeployTypeIDs()[id] {
		// 本地文件与 SSH 不属于插件，不能通过该接口停用。
		failKey(c, http.StatusBadRequest, "api.error.plugin_deployer_builtin")
		return
	}
	if _, found := pluginapi.ExternalDeployerInfo(id); !found {
		failKey(c, http.StatusNotFound, "api.error.plugin_deployer_not_found")
		return
	}
	updated, _, err := s.updateDeployPluginDeployers([]string{id}, *body.Enabled)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if len(updated) == 0 {
		failKey(c, http.StatusNotFound, "api.error.plugin_deployer_not_found")
		return
	}
	result := s.DiscoverDeployPlugins()
	action := "log.settings.deploy_plugin_deployer_disabled"
	if *body.Enabled {
		action = "log.settings.deploy_plugin_deployer_enabled"
	}
	s.Store.AddLogKey("settings", 0, "info", action, map[string]any{"deployer": id})
	ok(c, gin.H{
		"id":      id,
		"enabled": *body.Enabled,
		"errors":  result.Errors,
	})
}

// setDeployPluginDeployersEnabled 批量启用或停用插件部署目标。
// ids 为空时作用于当前发现的所有插件部署目标。
func (s *Server) setDeployPluginDeployersEnabled(c *gin.Context) {
	if !s.DeployPluginsEnabled {
		failKey(c, http.StatusBadRequest, "api.error.deploy_plugins_disabled")
		return
	}
	var body struct {
		Enabled *bool    `json:"enabled"`
		IDs     []string `json:"ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	ids := body.IDs
	if len(ids) == 0 {
		seen := map[string]bool{}
		add := func(id string) {
			id = strings.ToLower(strings.TrimSpace(id))
			if id != "" && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		for _, deployer := range pluginapi.BuiltinDeployers() {
			add(deployer.ID)
		}
		for _, deployer := range pluginapi.ListDeployers() {
			add(deployer.ID())
		}
		for _, deployer := range visibleExternalDeployers() {
			add(deployer.ID)
		}
		for _, deployer := range s.shadowDeployers() {
			add(deployer.ID)
		}
	}
	updated, skipped, err := s.updateDeployPluginDeployers(ids, *body.Enabled)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	result := pluginapi.DeployDiscoverResult{}
	if len(updated) > 0 {
		result = s.DiscoverDeployPlugins()
		s.Store.AddLogKey("settings", 0, "info", "log.settings.deploy_plugin_deployers_updated", map[string]any{
			"count": len(updated),
		})
	}
	ok(c, gin.H{
		"updated": len(updated),
		"ids":     updated,
		"skipped": skipped,
		"enabled": *body.Enabled,
		"errors":  result.Errors,
	})
}

// updateDeployPluginDeployers 写入启用白名单并返回实际更新的部署目标。
// 找不到对应插件元数据的 ID 会被跳过，避免白名单无限膨胀。

// defaultDeployPluginEnabledSet 返回默认启用的插件部署目标集合。
// 迁移前内置的部署目标改由 Lua 插件提供后仍默认启用；其余插件目标默认停用。

// promoteMergedDeployTypes 在白名单包含旧目标时补充其合并后的规范目标。

// setNotifyPluginChannelEnabled 启用或停用单个插件通知渠道。
// 邮件属于内置渠道，始终可用，不能通过该接口修改。
func (s *Server) setNotifyPluginChannelEnabled(c *gin.Context) {
	if !s.NotifyPluginsEnabled {
		failKey(c, http.StatusBadRequest, "api.error.notify_plugins_disabled")
		return
	}
	id := strings.ToLower(strings.TrimSpace(c.Param("id")))
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if service.BuiltinNotifyChannelIDs()[id] {
		failKey(c, http.StatusBadRequest, "api.error.plugin_notify_channel_builtin")
		return
	}
	if _, found := pluginapi.ExternalNotifyChannelInfo(id); !found {
		failKey(c, http.StatusNotFound, "api.error.plugin_notify_channel_not_found")
		return
	}
	updated, _, err := s.updateNotifyPluginChannels([]string{id}, *body.Enabled)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if len(updated) == 0 {
		failKey(c, http.StatusNotFound, "api.error.plugin_notify_channel_not_found")
		return
	}
	result := s.DiscoverNotifyPlugins()
	action := "log.settings.notify_plugin_channel_disabled"
	if *body.Enabled {
		action = "log.settings.notify_plugin_channel_enabled"
	}
	s.Store.AddLogKey("settings", 0, "info", action, map[string]any{"channel": id})
	ok(c, gin.H{
		"id":      id,
		"enabled": *body.Enabled,
		"errors":  result.Errors,
	})
}

// setNotifyPluginChannelsEnabled 批量启用或停用插件通知渠道。
// ids 为空时作用于当前发现的所有插件通知渠道。
func (s *Server) setNotifyPluginChannelsEnabled(c *gin.Context) {
	if !s.NotifyPluginsEnabled {
		failKey(c, http.StatusBadRequest, "api.error.notify_plugins_disabled")
		return
	}
	var body struct {
		Enabled *bool    `json:"enabled"`
		IDs     []string `json:"ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	ids := body.IDs
	if len(ids) == 0 {
		seen := map[string]bool{}
		add := func(id string) {
			id = strings.ToLower(strings.TrimSpace(id))
			if id != "" && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		for _, channel := range pluginapi.BuiltinNotifyChannels() {
			add(channel.ID)
		}
		for _, channel := range pluginapi.ListNotifiers() {
			add(channel.Definition().ID)
		}
		for _, channel := range pluginapi.ExternalNotifyChannels() {
			add(channel.ID)
		}
		for _, channel := range s.shadowNotifyChannels() {
			add(channel.ID)
		}
	}
	updated, skipped, err := s.updateNotifyPluginChannels(ids, *body.Enabled)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	result := pluginapi.NotifyDiscoverResult{}
	if len(updated) > 0 {
		result = s.DiscoverNotifyPlugins()
		s.Store.AddLogKey("settings", 0, "info", "log.settings.notify_plugin_channels_updated", map[string]any{
			"count": len(updated),
		})
	}
	ok(c, gin.H{
		"updated": len(updated),
		"ids":     updated,
		"skipped": skipped,
		"enabled": *body.Enabled,
		"errors":  result.Errors,
	})
}

// updateNotifyPluginChannels 写入启用白名单并返回实际更新的渠道。

// defaultNotifyPluginEnabledSet 返回默认启用的通知渠道集合。
// 迁移前内置的渠道改由 Lua 插件提供后仍默认启用；其余插件渠道默认停用。
