// Package luaplugins 消费根 plugins 包内嵌的官方插件目录，并在启动时同步到
// 数据目录。每个插件以 <kind>/<id>/<id>.lua 的形式落盘，元数据与图标作为
// 普通文件一并安装，后续完全复用外部插件的扫描、摘要校验、文件级启停与
// 沙箱执行流程；主程序不再为官方插件保留单独的 Go 注册路径。
package luaplugins

import (
	"bytes"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	pluginbundle "lactssl/plugins/main"
)

// InstallNotify 把官方通知插件同步到 dir，返回安装的 Lua 文件名。
func InstallNotify(dir string) ([]string, error) {
	return installKind("notify", dir)
}

// InstallDeploy 把官方部署插件同步到 dir，返回安装的 Lua 文件名。
func InstallDeploy(dir string) ([]string, error) {
	return installKind("deploy", dir)
}

// InstallDNS 把官方 DNS 插件同步到 dir，返回安装的 Lua 文件名。
func InstallDNS(dir string) ([]string, error) {
	return installKind("dns", dir)
}

// RetiredDNSIDs 返回已从产品中移除、不再注册的 DNS provider ID。
// exec 需要命令执行，rfc2136 需要原始 DNS UPDATE，均无法在 Lua 沙箱实现。
func RetiredDNSIDs() map[string]bool {
	return map[string]bool{
		"exec":    true,
		"rfc2136": true,
	}
}

// MigratedDNSIDs 返回已经由 Lua 脚本替代的内置 DNS provider ID。
func MigratedDNSIDs() map[string]bool {
	return map[string]bool{
		"duckdns":          true,
		"freemyip":         true,
		"azion":            true,
		"beget":            true,
		"binarylane":       true,
		"bindman":          true,
		"bookmyname":       true,
		"bunny":            true,
		"checkdomain":      true,
		"civo":             true,
		"clouddns":         true,
		"cloudflare":       true,
		"dnscale":          true,
		"dnsexit":          true,
		"dnshomede":        true,
		"dnsimple":         true,
		"dnsla":            true,
		"dnsmadeeasy":      true,
		"dnsmint":          true,
		"dnsservices":      true,
		"dode":             true,
		"domeneshop":       true,
		"cloudns":          true,
		"cloudpress":       true,
		"cloudru":          true,
		"com35":            true,
		"connbyte":         true,
		"conoha":           true,
		"conohav3":         true,
		"constellix":       true,
		"corenetworks":     true,
		"cpanel":           true,
		"dreamhost":        true,
		"dyn":              true,
		"dynadot":          true,
		"dyndnsfree":       true,
		"dynu":             true,
		"easydns":          true,
		"edgecenter":       true,
		"edgedns":          true,
		"edgeone":          true,
		"efficientip":      true,
		"acmedns":          true,
		"active24":         true,
		"allinkl":          true,
		"alwaysdata":       true,
		"anexia":           true,
		"artfiles":         true,
		"arvancloud":       true,
		"auroradns":        true,
		"autodns":          true,
		"axelname":         true,
		"curanet":          true,
		"czechia":          true,
		"dandomain":        true,
		"ddnss":            true,
		"derak":            true,
		"desec":            true,
		"digitalocean":     true,
		"dinahosting":      true,
		"directadmin":      true,
		"dns51":            true,
		"hostinger":        true,
		"hostingnl":        true,
		"hosttech":         true,
		"hostup":           true,
		"httpnet":          true,
		"httpreq":          true,
		"hurricane":        true,
		"hyperone":         true,
		"infomaniak":       true,
		"internetbs":       true,
		"limacity":         true,
		"linode":           true,
		"liquidweb":        true,
		"loopia":           true,
		"luadns":           true,
		"mailinabox":       true,
		"manageengine":     true,
		"metaname":         true,
		"metaregistrar":    true,
		"mijnhost":         true,
		"gcore":            true,
		"gehirn":           true,
		"gigahostno":       true,
		"glesys":           true,
		"gname":            true,
		"godaddy":          true,
		"godaddyv3":        true,
		"gravity":          true,
		"hetzner":          true,
		"hostingde":        true,
		"mittwald":         true,
		"myaddr":           true,
		"mydnsjp":          true,
		"mythicbeasts":     true,
		"namecheap":        true,
		"namedotcom":       true,
		"namesilo":         true,
		"namesurfer":       true,
		"nearlyfreespeech": true,
		"neodigit":         true,
		"epik":             true,
		"eurodns":          true,
		"euserv":           true,
		"excedo":           true,
		"exoscale":         true,
		"f5xc":             true,
		"feno":             true,
		"fornex":           true,
		"gandi":            true,
		"gandiv5":          true,
		"inwx":             true,
		"ionos":            true,
		"ionoscloud":       true,
		"ipv64":            true,
		"ispconfig":        true,
		"ispconfigddns":    true,
		"joker":            true,
		"keyhelp":          true,
		"leaseweb":         true,
		"liara":            true,
		"selectelv2":       true,
		"selfhostde":       true,
		"selfhostdev2":     true,
		"servercow":        true,
		"shellrent":        true,
		"simply":           true,
		"sonic":            true,
		"spaceship":        true,
		"stackpath":        true,
		"syse":             true,
		"njalla":           true,
		"nodion":           true,
		"nordname":         true,
		"ns1":              true,
		"octenium":         true,
		"omglol":           true,
		"onecloudru":       true,
		"onlinenet":        true,
		"openprovider":     true,
		"opusdns":          true,
		"otc":              true,
		"ovh":              true,
		"pdns":             true,
		"plesk":            true,
		"pointdns":         true,
		"porkbun":          true,
		"poweradmin":       true,
		"primedns":         true,
		"rackspace":        true,
		"rage4":            true,
		"rainyun":          true,
		"rcodezero":        true,
		"regfish":          true,
		"regru":            true,
		"rimuhosting":      true,
		"safedns":          true,
		"sakuracloud":      true,
		"scaleway":         true,
		"scannet":          true,
		"selectel":         true,
		"nederhost":        true,
		"netcup":           true,
		"netcupv1":         true,
		"netlify":          true,
		"netnod":           true,
		"nexdns":           true,
		"ngenix":           true,
		"nicmanager":       true,
		"nicru":            true,
		"nifcloud":         true,
		"abion":            true,
		"bluecat":          true,
		"bluecatv2":        true,
		"ibmcloud":         true,
		"iijdpf":           true,
		"infoblox":         true,
		"jdcloud":          true,
		"katapult":         true,
		"lightsail":        true,
		"myra":             true,
		"technitium":       true,
		"tele3":            true,
		"timewebcloud":     true,
		"todaynic":         true,
		"transip":          true,
		"ultradns":         true,
		"uniteddomains":    true,
		"variomedia":       true,
		"veesp":            true,
		"vegadns":          true,
		"designate":        true,
		"tencentcloud":     true,
		"ucloud":           true,
		"volcengine":       true,
		"webnamesca":       true,
		"websupport":       true,
		"wedos":            true,
		"westcn":           true,
		"xinnet":           true,
		"yandex":           true,
		"yandex360":        true,
		"yandexcloud":      true,
		"zilore":           true,
		"zoneedit":         true,
		"vercel":           true,
		"versio":           true,
		"vinyldns":         true,
		"virtualname":      true,
		"vkcloud":          true,
		"vscale":           true,
		"vultr":            true,
		"wannafind":        true,
		"webglobe":         true,
		"webnames":         true,
		"zoneee":           true,
		"zonomi":           true,
		"alidns":           true,
		"aliesa":           true,
		"azuredns":         true,
		"baiducloud":       true,
		"huaweicloud":      true,
		"route53":          true,
		"gcloud":           true,
		"oraclecloud":      true,
	}
}

// MigratedDeployIDs 返回已经由 Lua 脚本替代的内置部署目标 ID。
// 这些 ID 不再注册 Go 实现，避免与脚本冲突。
func MigratedDeployIDs() map[string]bool {
	return map[string]bool{
		"webhook":             true,
		"rainyun":             true,
		"doge":                true,
		"lucky":               true,
		"btwaf":               true,
		"lecdn":               true,
		"proxmox":             true,
		"baota":               true,
		"1panel":              true,
		"safeline":            true,
		"acepanel":            true,
		"nginx_proxy_manager": true,
		"plesk":               true,
		"synology":            true,
		"cdnfly":              true,
		"upyun_cdn":           true,
		"baidu_cdn":           true,
		"huawei_cdn":          true,
		"qiniu":               true,
		"ucloud_cdn":          true,
		"tencent":             true,
		"volcengine":          true,
		"aliyun":              true,
		"ftp":                 true,
		"smtp":                true,
	}
}

// installKind 选择内嵌插件的新目录布局；为兼容尚未切换的源码树保留旧平铺布局。
func installKind(kind, dir string) ([]string, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("插件目录为空")
	}
	root, ok := embeddedKindRoot(kind)
	if !ok {
		return nil, fmt.Errorf("未找到官方 %s 插件的内嵌目录", kind)
	}
	if root == path.Join("plugins", kind) {
		return installPluginDirs(pluginbundle.Scripts, root, dir)
	}
	// 兼容旧的 scripts/<kind>/*.lua 内嵌布局，启动迁移会再把它们整理成目录。
	return installFlatScripts(pluginbundle.Scripts, root, dir)
}

// embeddedKindRoot 返回某一类官方插件的内嵌根目录，优先使用新布局。
func embeddedKindRoot(kind string) (string, bool) {
	for _, root := range []string{path.Join("plugins", kind), path.Join("scripts", kind)} {
		if info, err := fs.Stat(pluginbundle.Scripts, root); err == nil && info.IsDir() {
			return root, true
		}
	}
	return "", false
}

// installPluginDirs 遍历内嵌的 <kind>/<id>/ 目录，把 Lua 脚本与可选元数据
// 安装到 <dir>/<id>/。返回的 Lua 文件名继续作为运行时身份与清理键。
func installPluginDirs(source fs.FS, root, dir string) ([]string, error) {
	entries, err := fs.ReadDir(source, root)
	if err != nil {
		return nil, err
	}
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		luaName, found, err := installPluginDir(source, root, entry.Name(), dir)
		if err != nil {
			return names, err
		}
		if found {
			names = append(names, luaName)
		}
	}
	sort.Strings(names)
	return names, nil
}

// installPluginDir 安装单个官方插件目录，返回其中的 Lua 文件名。
func installPluginDir(source fs.FS, root, id, dir string) (string, bool, error) {
	pluginRoot := path.Join(root, id)
	entries, err := fs.ReadDir(source, pluginRoot)
	if err != nil {
		return "", false, err
	}
	var luaNames []string
	var metadata []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		if strings.EqualFold(filepath.Ext(name), ".lua") {
			luaNames = append(luaNames, name)
			continue
		}
		switch strings.ToLower(name) {
		case "plugin.json", "i18n.json", "icon.svg", "icon.png", "icon.webp":
			metadata = append(metadata, name)
		}
	}
	if len(luaNames) == 0 {
		// 只含元数据的目录不是可安装插件，忽略以免未来扩展目录导致启动失败。
		return "", false, nil
	}
	if len(luaNames) > 1 {
		sort.Strings(luaNames)
		return "", false, fmt.Errorf("官方插件目录 %s 包含多个 Lua 脚本（%s）", pluginRoot, strings.Join(luaNames, ", "))
	}
	sort.Strings(metadata)
	targetDir := filepath.Join(dir, id)
	if err := ensureDir(targetDir); err != nil {
		return "", false, err
	}
	files := append(append([]string(nil), luaNames...), metadata...)
	for _, name := range files {
		if err := installFile(source, path.Join(pluginRoot, name), targetDir, name); err != nil {
			return "", false, err
		}
	}
	return luaNames[0], true, nil
}

// installFlatScripts 兼容旧的 scripts/<kind>/*.lua 内嵌布局。
func installFlatScripts(source fs.FS, root, dir string) ([]string, error) {
	entries, err := fs.ReadDir(source, root)
	if err != nil {
		return nil, err
	}
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".lua") {
			continue
		}
		name := entry.Name()
		if err := installFile(source, path.Join(root, name), dir, name); err != nil {
			return names, err
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// ensureDir 创建插件目录并收紧权限；MkdirAll 不会修改已存在目录的模式。
func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// installFile 把内嵌文件原子写入目标目录；内容一致时跳过。
func installFile(source fs.FS, srcPath, destDir, name string) error {
	data, err := fs.ReadFile(source, srcPath)
	if err != nil {
		return err
	}
	dest := filepath.Join(destDir, name)
	if existing, err := os.ReadFile(dest); err == nil && bytes.Equal(existing, data) {
		return nil
	}
	return writeAtomic(dest, data)
}

// MigrateFlatPlugins 把旧版平铺的 <dir>/<id>.lua 迁移到 <dir>/<id>/<id>.lua。
//
// 迁移只改变文件位置，不改变 Lua 文件名，因此已有数据库安装记录、文件级
// 启停设置和摘要缓存仍按原文件名生效。目录已存在时：内容相同则删除旧文件；
// 已有同名脚本或无法安全合并时记录日志并跳过，绝不覆盖用户文件。
func MigrateFlatPlugins(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("读取插件目录失败: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.EqualFold(filepath.Ext(name), ".lua") {
			continue
		}
		if entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("读取插件文件 %s 失败: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			log.Printf("跳过旧版插件迁移 %s: 不是普通文件", name)
			continue
		}
		id := strings.TrimSuffix(name, filepath.Ext(name))
		if id == "" {
			log.Printf("跳过旧版插件迁移 %s: 无法从文件名解析插件 ID", name)
			continue
		}
		source := filepath.Join(dir, name)
		targetDir := filepath.Join(dir, id)
		target := filepath.Join(targetDir, name)
		if err := migrateFlatFile(source, targetDir, target); err != nil {
			return err
		}
	}
	return nil
}

func migrateFlatFile(source, targetDir, target string) error {
	info, err := os.Lstat(targetDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("检查插件目录 %s 失败: %w", targetDir, err)
		}
		if err := ensureDir(targetDir); err != nil {
			return fmt.Errorf("创建插件目录 %s 失败: %w", targetDir, err)
		}
		return moveFile(source, target)
	}
	if !info.IsDir() {
		log.Printf("跳过旧版插件迁移 %s: 目标路径 %s 不是目录", filepath.Base(source), targetDir)
		return nil
	}
	if targetInfo, err := os.Lstat(target); err == nil {
		if targetInfo.Mode().IsRegular() && sameFile(source, target) {
			if err := os.Remove(source); err != nil {
				return fmt.Errorf("清理已迁移的旧版插件 %s 失败: %w", filepath.Base(source), err)
			}
			return nil
		}
		log.Printf("跳过旧版插件迁移 %s: 目标 %s 已存在且内容不同", filepath.Base(source), target)
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("检查插件文件 %s 失败: %w", target, err)
	}
	// 目录已存在但没有同名脚本：只要目录内还没有任何 Lua 文件，就可以安全
	// 把旧文件放进去；否则会形成同一插件目录多个脚本的歧义布局。
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		return fmt.Errorf("读取插件目录 %s 失败: %w", targetDir, err)
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.EqualFold(filepath.Ext(entry.Name()), ".lua") {
			log.Printf("跳过旧版插件迁移 %s: 目录 %s 已包含 Lua 脚本", filepath.Base(source), targetDir)
			return nil
		}
	}
	return moveFile(source, target)
}

func moveFile(source, target string) error {
	if err := os.Rename(source, target); err != nil {
		return fmt.Errorf("迁移旧版插件 %s 失败: %w", filepath.Base(source), err)
	}
	return nil
}

func sameFile(left, right string) bool {
	leftData, err := os.ReadFile(left)
	if err != nil {
		return false
	}
	rightData, err := os.ReadFile(right)
	if err != nil {
		return false
	}
	return bytes.Equal(leftData, rightData)
}

func writeAtomic(dest string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".lua-install-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		// Windows 上部分文件系统不允许 rename 覆盖已存在文件；
		// 新内容已完整写入临时文件，删除旧文件后重试是安全的。
		_ = os.Remove(dest)
		return os.Rename(tmpName, dest)
	}
	return nil
}
