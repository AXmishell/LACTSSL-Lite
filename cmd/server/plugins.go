package main

import (
	"log"

	"lactssl/internal/api"
	"lactssl/internal/config"
	plugin "lactssl/internal/plugin"
)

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
