package main

import (
	"log"
	"strings"

	"lactssl/internal/api"
	"lactssl/internal/config"
	plugin "lactssl/internal/plugin"
	"lactssl/internal/store"
)

// officialPluginLogPrefix 按插件类别给出同步失败时的中文提示。
// 与原有硬编码日志保持一致，避免运维脚本依赖的措辞发生变化。
var officialPluginLogPrefix = map[string]string{
	"notify": "同步官方通知脚本失败",
	"dns":    "同步官方 DNS 脚本失败",
	"deploy": "同步官方部署脚本失败",
}

// migrateOfficialPlugins 把旧版平铺的 <kind>/<id>.lua 迁移为
// <kind>/<id>/<id>.lua。Lua 文件名保持不变，因此数据库键与停用设置无需迁移。
// 迁移失败只记录日志，不阻断服务启动；旧布局仍可被扫描器兼容。
func migrateOfficialPlugins(kind, dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	if err := plugin.MigrateFlatPlugins(dir); err != nil {
		log.Printf("迁移旧版 %s 插件目录布局失败: %v", kind, err)
	}
}

// syncOfficialPlugins 把内嵌官方脚本同步到插件目录，并清理同名官方文件的
// 安装记录与摘要缓存，使脚本内容变化后能重新走统一的外部插件扫描流程。
// install 失败时仅记录日志，不阻断服务启动。
func syncOfficialPlugins(st *store.Store, kind, dir string, install func(string) ([]string, error)) {
	names, err := install(dir)
	if err != nil {
		prefix := officialPluginLogPrefix[kind]
		if prefix == "" {
			prefix = "同步官方插件脚本失败"
		}
		log.Printf("%s: %v", prefix, err)
		return
	}
	official := make(map[string]bool, len(names))
	for _, name := range names {
		official[strings.ToLower(name)] = true
	}
	if records, listErr := st.ListPluginInstallations(); listErr == nil {
		for _, record := range records {
			if record.Kind == kind && official[strings.ToLower(record.Filename)] {
				_ = st.DeletePluginInstallation(record.Kind, record.ID)
			}
		}
	}
	if metas, listErr := st.ListPluginFileMeta(kind); listErr == nil {
		for _, meta := range metas {
			if official[strings.ToLower(meta.Filename)] {
				_ = st.DeletePluginFileMeta(kind, meta.Filename)
			}
		}
	}
}

// logPluginDiscovery 输出三类插件的内置与上传数量，便于启动时确认目录配置。
func logPluginDiscovery(server *api.Server, cfg *config.Config) {
	dnsPlugins := server.DiscoverPlugins()
	log.Printf("DNS 插件: 内置 %d 个服务商 / 加载 %d 个插件脚本，启用类别=%t（上传目录 %s）", len(plugin.BuiltinDNSProviders()), dnsPlugins.Scripts, cfg.Plugins.Enabled, dnsPlugins.Dir)
	for _, message := range dnsPlugins.Errors {
		log.Printf("DNS 插件脚本警告: %s", message)
	}
	deployPlugins := server.DiscoverDeployPlugins()
	log.Printf("部署插件: 内置 %d 个目标 / 加载 %d 个插件脚本，启用类别=%t（上传目录 %s）", len(plugin.BuiltinDeployers()), deployPlugins.Scripts, cfg.DeployPlugins.Enabled, deployPlugins.Dir)
	for _, message := range deployPlugins.Errors {
		log.Printf("部署插件脚本警告: %s", message)
	}
	notifyPlugins := server.DiscoverNotifyPlugins()
	log.Printf("通知插件: 内置 %d 个渠道 / 加载 %d 个插件脚本，启用类别=%t（上传目录 %s）", len(plugin.BuiltinNotifyChannels()), notifyPlugins.Scripts, cfg.NotifyPlugins.Enabled, notifyPlugins.Dir)
	for _, message := range notifyPlugins.Errors {
		log.Printf("通知插件脚本警告: %s", message)
	}
}
