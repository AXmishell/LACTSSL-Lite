package api

import (
	pluginapi "lactssl/internal/plugin"
	"lactssl/internal/service"
)

func (s *Server) pluginManagerService() *pluginapi.Manager {
	s.pluginManagerOnce.Do(func() {
		s.pluginManager = pluginapi.NewManager(s.pluginManagerOptions(), s.Store)
	})
	// 插件开关可能在构造后被测试或嵌入式调用修改；每次使用前同步一次配置。
	s.pluginManager.Configure(s.pluginManagerOptions())
	return s.pluginManager
}

func (s *Server) pluginManagerOptions() pluginapi.ManagerOptions {
	return pluginapi.ManagerOptions{
		BuiltinEnabled: s.BuiltinPluginsEnabled,
		DNS: pluginapi.KindOptions{
			Enabled:       s.PluginsEnabled,
			Dir:           s.PluginDir,
			Sandbox:       s.PluginSandbox,
			MemoryLimitMB: s.PluginMemoryLimitMB,
			Timeout:       s.PluginTimeout,
			MaxOutputKB:   s.PluginMaxOutputKB,
		},
		Deploy: pluginapi.KindOptions{
			Enabled:       s.DeployPluginsEnabled,
			Dir:           s.DeployPluginDir,
			Sandbox:       s.DeployPluginSandbox,
			MemoryLimitMB: s.DeployPluginMemoryLimitMB,
			Timeout:       s.DeployPluginTimeout,
			MaxOutputKB:   s.DeployPluginMaxOutputKB,
		},
		Notify: pluginapi.KindOptions{
			Enabled:       s.NotifyPluginsEnabled,
			Dir:           s.NotifyPluginDir,
			Sandbox:       s.NotifyPluginSandbox,
			MemoryLimitMB: s.NotifyPluginMemoryLimitMB,
			Timeout:       s.NotifyPluginTimeout,
			MaxOutputKB:   s.NotifyPluginMaxOutputKB,
		},
		EnabledItems: func(kind string) []string {
			switch kind {
			case pluginapi.KindDNS:
				return s.dnsPluginEnabledProviders()
			case pluginapi.KindDeploy:
				return s.deployPluginEnabledDeployers()
			case pluginapi.KindNotify:
				return s.notifyPluginEnabledChannels()
			default:
				return nil
			}
		},
		KnownIDs: func(kind string) map[string]bool {
			switch kind {
			case pluginapi.KindDeploy:
				ids := service.BuiltinDeployTypeIDs()
				for id := range pluginapi.MigratedDeployIDs() {
					delete(ids, id)
				}
				return ids
			case pluginapi.KindNotify:
				// 官方通知渠道已改为 Lua 脚本，不再用 Go 内置 ID 保留命名空间。
				return nil
			default:
				return nil
			}
		},
		SyncFileMeta: s.syncPluginFileMeta,
		SyncMetadata: s.syncPluginMetadata,
		AfterDeployDiscover: func() {
			if s.Manager == nil {
				return
			}
			_ = s.Manager.MigrateDeployConfigSplit()
			_ = s.Manager.MigrateDeployTargets()
			_ = s.Manager.MigrateLocalDeployTargets()
		},
	}
}
