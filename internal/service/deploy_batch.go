package service

import (
	"context"
	"strings"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
	pluginapi "lactssl/internal/plugin"
	"lactssl/internal/util"
)

// DeployObject 是一个可部署对象，例如面板上的网站。
type DeployObject struct {
	Value       string
	Name        string
	Domains     []string
	Identifiers []string
	// Webroot 是面板站点的网站根目录，供 HTTP-01 验证文件写入使用。
	Webroot string
}

// DeployObjectPlan 是目标系统返回的部署对象清单。
type DeployObjectPlan struct {
	Field    string
	Multiple bool
	Objects  []DeployObject
}

// DeployObjectInfo 是统一解析后的部署对象语义。
// Field 非空时表示 plan 对象值写入该部署字段；Singleton 表示目标自身就是
// 唯一对象（例如面板证书），两者互斥。Kind 用于前端/宿主选择站点、域名等文案。
type DeployObjectInfo struct {
	Field     string
	Multiple  bool
	Fallback  bool
	Singleton bool
	Kind      string
}

// ResolveDeployObject 解析部署目标的部署对象语义。
//
// 解析顺序：
//  1. 插件 manifest 声明的 ObjectRules 中 ShowIf 命中的规则；
//  2. 没有 ObjectRules 的旧插件/内置目标使用历史兼容规则；
//  3. 字段名启发式（site/sites/website/websites 等）；
//  4. 都不是对象型目标。
//
// 插件一旦声明了 ObjectRules，就以声明为准：未命中的模式视为非对象目标，
// 不再回退到字段名启发式，避免把普通字段误认为部署对象。
func ResolveDeployObject(def ProviderDef, cfg map[string]string) (DeployObjectInfo, bool) {
	if len(def.ObjectRules) > 0 {
		return resolveDeclaredDeployObject(def, cfg)
	}
	if info, ok := resolveLegacyDeployObject(def, cfg); ok {
		if info.Singleton {
			return info, true
		}
		field, found := deployObjectFieldDef(def, info.Field)
		if !found || !field.VisibleIn(def.DeployFields, cfg) {
			return DeployObjectInfo{}, false
		}
		info.Multiple = info.Multiple || field.Multiple
		return info, true
	}
	// 新部署插件可能使用自定义的站点字段名。只在字段名明确表达
	// “站点/网站”语义时才识别，避免把 CDN 的 domains 字段当成站点。
	if key, ok := detectDeployObjectField(def, cfg); ok {
		field, found := deployObjectFieldDef(def, key)
		if !found {
			return DeployObjectInfo{}, false
		}
		return DeployObjectInfo{Field: key, Multiple: field.Multiple}, true
	}
	return DeployObjectInfo{}, false
}

// DeployObjectFieldInfo 返回对象型部署目标的字段信息。
// key 是写入部署参数的字段，multiple 表示字段允许逗号分隔的多个值，
// fallback 表示字段留空时插件会回退到证书域名。单例目标没有字段。
func DeployObjectFieldInfo(def ProviderDef, cfg map[string]string) (key string, multiple, fallback, ok bool) {
	info, ok := ResolveDeployObject(def, cfg)
	if !ok || info.Singleton || strings.TrimSpace(info.Field) == "" {
		return "", false, false, false
	}
	return info.Field, info.Multiple, info.Fallback, true
}

// DeployObjectIsSingleton 判断部署目标是面板自身的唯一证书。
func DeployObjectIsSingleton(def ProviderDef, cfg map[string]string) bool {
	info, ok := ResolveDeployObject(def, cfg)
	return ok && info.Singleton
}

// MergeDeployObjectPlan 用 plan 返回的运行时字段补全解析结果。
// 声明了 ObjectRules 的插件以声明为准，plan.Field 不能覆盖字段语义；
// 旧插件没有声明时，仍允许 plan 修正字段名和 multiple。
func MergeDeployObjectPlan(def ProviderDef, info DeployObjectInfo, planField string, planMultiple bool) DeployObjectInfo {
	if len(def.ObjectRules) > 0 {
		return info
	}
	if field := strings.TrimSpace(planField); field != "" {
		info.Field = field
	}
	if planMultiple {
		info.Multiple = true
	}
	return info
}

func resolveDeclaredDeployObject(def ProviderDef, cfg map[string]string) (DeployObjectInfo, bool) {
	for _, rule := range def.ObjectRules {
		if !deployConditionMatches(rule.ShowIf, def.DeployFields, cfg) {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(rule.Kind))
		if rule.Singleton {
			return DeployObjectInfo{Singleton: true, Kind: kind}, true
		}
		fieldKey := strings.TrimSpace(rule.Field)
		if fieldKey == "" {
			continue
		}
		field, found := deployObjectFieldDef(def, fieldKey)
		if !found || !field.VisibleIn(def.DeployFields, cfg) {
			return DeployObjectInfo{}, false
		}
		return DeployObjectInfo{
			Field:    fieldKey,
			Multiple: rule.Multiple || field.Multiple,
			Fallback: rule.Fallback,
			Kind:     kind,
		}, true
	}
	return DeployObjectInfo{}, false
}

// resolveLegacyDeployObject 保留已合并目标在旧插件/旧缓存元数据上的识别逻辑。
// 新插件应通过 manifest 的 ObjectRules 声明同样的语义；这里至少保留一个版本，
// 待旧插件退场后可删除。
func resolveLegacyDeployObject(def ProviderDef, cfg map[string]string) (DeployObjectInfo, bool) {
	value := strings.ToLower(strings.TrimSpace(def.Value))
	mode := strings.ToLower(strings.TrimSpace(cfg["target"]))
	if legacyDeployObjectSingleton(value, mode) {
		return DeployObjectInfo{Singleton: true, Kind: "panel"}, true
	}
	switch value {
	case "baota", "baota_site":
		// 合并后的宝塔目标只有在网站模式下才会回退到证书域名，
		// Docker 网站必须显式填写站点名称。
		return DeployObjectInfo{Field: "sites", Multiple: true, Fallback: mode != "docker", Kind: "site"}, true
	case "baota_docker":
		return DeployObjectInfo{Field: "sites", Multiple: true, Fallback: false, Kind: "site"}, true
	case "1panel", "1panel_site":
		return DeployObjectInfo{Field: "website", Multiple: false, Fallback: false, Kind: "site"}, true
	case "acepanel":
		return DeployObjectInfo{Field: "websites", Multiple: true, Fallback: true, Kind: "site"}, true
	case "qiniu", "qiniu_cdn", "qiniu_kodo":
		// 七牛云一个域名就是一个部署对象；留空时插件回退到证书域名。
		return DeployObjectInfo{Field: "domains", Multiple: true, Fallback: true, Kind: "domain"}, true
	}
	return DeployObjectInfo{}, false
}

func legacyDeployObjectSingleton(value, mode string) bool {
	switch value {
	case "baota_panel", "1panel_panel", "acepanel_panel", "safeline_panel", "safeline_portal":
		return true
	case "baota", "1panel", "acepanel":
		return mode == "panel"
	case "safeline":
		return mode == "panel" || mode == "portal"
	}
	return false
}

// deployConditionMatches 判断部署对象规则的显示条件是否命中。
// 与 FieldDef.VisibleIn 保持一致：字段缺省时使用同组字段的默认值。
func deployConditionMatches(condition *Condition, fields []FieldDef, cfg map[string]string) bool {
	if condition == nil {
		return true
	}
	value := strings.TrimSpace(cfg[condition.Key])
	if value == "" {
		for _, field := range fields {
			if field.Key == condition.Key {
				value = strings.TrimSpace(field.Default)
				break
			}
		}
	}
	if len(condition.Values) > 0 {
		for _, candidate := range condition.Values {
			if value == candidate {
				return true
			}
		}
		return false
	}
	return value == condition.Value
}

// PlanDeployObjects 调用部署插件读取目标系统中真实存在的部署对象。
// 只传认证与部署参数，不传证书私钥。
func (m *Manager) PlanDeployObjects(ctx context.Context, account *model.DeployAccount, deployConfig map[string]string, locale string) (DeployObjectPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if account == nil {
		return DeployObjectPlan{}, i18n.E("service.deploy.certificate_or_account_missing")
	}
	deployConfig = deployModeFallback(account, deployConfig)
	deployerID := account.Type
	// 与 DeployContext 保持一致：规范目标不支持某个部署对象时回退到旧 ID，
	// 旧版 Lua 插件也可能只注册旧 ID。
	if key, value, ok := deployTargetModeForAccount(*account); ok && !deployTargetSupports(account.Type, key, value) {
		if legacy := legacyDeployerID(account.Type, deployConfig); legacy != "" {
			deployerID = legacy
		}
	}
	if !pluginapi.HasDeployer(deployerID) {
		if legacy := legacyDeployerID(account.Type, deployConfig); legacy != "" {
			deployerID = legacy
		}
	}
	result, err := pluginapi.PlanDeploy(ctx, deployerID, pluginapi.DeployPlanRequest{
		Auth:   account.Config,
		Config: deployConfig,
		Locale: locale,
	})
	if err != nil {
		return DeployObjectPlan{}, err
	}
	out := DeployObjectPlan{Field: result.Field, Multiple: result.Multiple, Objects: make([]DeployObject, 0, len(result.Objects))}
	for _, object := range result.Objects {
		out.Objects = append(out.Objects, DeployObject{
			Value:       object.Value,
			Name:        object.Name,
			Domains:     object.Domains,
			Identifiers: object.Identifiers,
			Webroot:     object.Webroot,
		})
	}
	return out, nil
}

// MatchDeployObjects 按证书域名和用户显式选择筛选部署对象。
// selected 为空时返回所有命中证书域名的对象；非空时还必须命中用户选择值。
func MatchDeployObjects(objects []DeployObject, selected, domains []string) []DeployObject {
	out := make([]DeployObject, 0, len(objects))
	for _, object := range objects {
		if !objectMatchesDomains(object, domains) {
			continue
		}
		if len(selected) > 0 && !objectSelected(object, selected) {
			continue
		}
		out = append(out, object)
	}
	return out
}

// DeployObjectValues 返回写入部署参数字段的值，去重并保持稳定顺序。
func DeployObjectValues(objects []DeployObject) []string {
	out := make([]string, 0, len(objects))
	seen := make(map[string]bool, len(objects))
	for _, object := range objects {
		if object.Value == "" || seen[object.Value] {
			continue
		}
		seen[object.Value] = true
		out = append(out, object.Value)
	}
	return out
}

// ForceDeployValues 返回强制部署时写入的值。
// 用户显式填写时保留原值；留空时使用证书域名尝试下发。
func ForceDeployValues(cfg map[string]string, key string, domains []string) []string {
	values := util.SplitList(cfg[key])
	if len(values) > 0 {
		return values
	}
	return append([]string(nil), domains...)
}

// NormalizeDeployDomains 去重并规范化证书域名。
func NormalizeDeployDomains(values []string) []string {
	out := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		value = normalizeDeployDomain(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func objectMatchesDomains(object DeployObject, domains []string) bool {
	for _, host := range objectHosts(object) {
		if siteMatchesDomains(host, domains) {
			return true
		}
	}
	return false
}

func objectSelected(object DeployObject, selected []string) bool {
	hosts := append(objectHosts(object), object.Identifiers...)
	for _, value := range selected {
		value = normalizeDeployDomain(value)
		if value == "" {
			continue
		}
		for _, host := range hosts {
			if normalizeDeployDomain(host) == value {
				return true
			}
		}
	}
	return false
}

func objectHosts(object DeployObject) []string {
	out := make([]string, 0, len(object.Domains)+2)
	out = append(out, object.Domains...)
	out = append(out, object.Value, object.Name)
	result := make([]string, 0, len(out))
	seen := make(map[string]bool, len(out))
	for _, host := range out {
		host = normalizeDeployDomain(host)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		result = append(result, host)
	}
	return result
}

// detectDeployObjectField 是旧插件的字段名启发式兜底。
func detectDeployObjectField(def ProviderDef, cfg map[string]string) (string, bool) {
	for _, field := range def.DeployFields {
		key := strings.ToLower(strings.TrimSpace(field.Key))
		switch key {
		case "site", "sites", "website", "websites", "site_name", "website_name", "site_id", "website_id":
			if field.VisibleIn(def.DeployFields, cfg) {
				return field.Key, true
			}
		}
	}
	return "", false
}

func deployObjectFieldDef(def ProviderDef, key string) (FieldDef, bool) {
	for _, field := range def.DeployFields {
		if field.Key == key {
			return field, true
		}
	}
	return FieldDef{}, false
}

// siteMatchesDomains 判断站点名称是否属于证书覆盖的域名。
// 证书包含通配符域名时，通配符下的任意子域名也视为匹配。
func siteMatchesDomains(site string, domains []string) bool {
	site = normalizeDeployDomain(site)
	if site == "" {
		return false
	}
	for _, domain := range domains {
		domain = normalizeDeployDomain(domain)
		if domain == "" {
			continue
		}
		if site == domain {
			return true
		}
		if strings.HasPrefix(domain, "*.") {
			base := strings.TrimPrefix(domain, "*.")
			if site == base || strings.HasSuffix(site, "."+base) {
				return true
			}
		}
	}
	return false
}

func normalizeDeployDomain(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}
