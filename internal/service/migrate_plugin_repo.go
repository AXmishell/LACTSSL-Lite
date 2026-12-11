package service

import (
	"encoding/json"
	"strings"

	pluginapi "lactssl/internal/plugin"
)

const (
	pluginRepoURLSettingKey       = "plugins.repo.url"
	pluginRepoDownloadsSettingKey = "plugins.repo.downloads"
	pluginRepoSHA256SettingKey    = "plugins.repo.sha256"
	legacyPluginRepoIndexURL      = "https://mirrors.gpcn.cc/LACTSSL/plugins.json"
	legacyPluginRepoDownloadURL   = "https://mirrors.gpcn.cc/LACTSSL"
)

// MigratePluginRepoDefaults 把旧版本写入设置表的镜像默认地址恢复为默认
// GitHub raw 地址。只替换与旧默认值完全一致的配置，用户自定义地址保持不变。
func (m *Manager) MigratePluginRepoDefaults() error {
	if m == nil || m.Store == nil {
		return nil
	}

	indexMigrated := false
	if value, ok, err := m.Store.LookupSetting(pluginRepoURLSettingKey); err != nil {
		return err
	} else if ok && strings.TrimSpace(value) == legacyPluginRepoIndexURL {
		if err := m.Store.SetSetting(pluginRepoURLSettingKey, pluginapi.DefaultRepoIndexURL()); err != nil {
			return err
		}
		indexMigrated = true
	}
	if indexMigrated {
		// 旧索引地址的哈希不能用于新索引；留空后默认索引会使用内置哈希。
		if _, ok, err := m.Store.LookupSetting(pluginRepoSHA256SettingKey); err != nil {
			return err
		} else if ok {
			if err := m.Store.SetSetting(pluginRepoSHA256SettingKey, ""); err != nil {
				return err
			}
		}
	}

	if value, ok, err := m.Store.LookupSetting(pluginRepoDownloadsSettingKey); err != nil {
		return err
	} else if ok {
		var list []string
		if json.Unmarshal([]byte(value), &list) == nil &&
			len(list) == 1 &&
			strings.TrimSpace(list[0]) == legacyPluginRepoDownloadURL {
			encoded, err := json.Marshal([]string{pluginapi.DefaultRepoDownloadURL()})
			if err != nil {
				return err
			}
			if err := m.Store.SetSetting(pluginRepoDownloadsSettingKey, string(encoded)); err != nil {
				return err
			}
		}
	}
	return nil
}
