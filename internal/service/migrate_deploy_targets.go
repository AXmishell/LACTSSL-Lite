package service

import (
	"strings"

	"lactssl/internal/model"
)

// deployTargetMergeMigrationKey 使用 v2：新增腾讯云、阿里云、雷池、宝塔 Docker 等
// 合并规则后必须重新执行一次；旧标记不删除，便于回滚与排查。
const deployTargetMergeMigrationKey = "migration.deploy_target_merge.v2"

// deployTargetMergeRule 描述一个旧部署目标合并到新目标后的默认部署对象。
// 旧账号和新账号都可能在凭据配置中保留该字段，作为任务节点未提供时的兜底。
type deployTargetMergeRule struct {
	Legacy    string
	Canonical string
	ModeKey   string
	ModeValue string
}

var deployTargetMergeRules = []deployTargetMergeRule{
	{Legacy: "qiniu_cdn", Canonical: "qiniu", ModeKey: "domain_type", ModeValue: "cdn"},
	{Legacy: "qiniu_kodo", Canonical: "qiniu", ModeKey: "domain_type", ModeValue: "kodo"},
	{Legacy: "baota_site", Canonical: "baota", ModeKey: "target", ModeValue: "site"},
	{Legacy: "baota_panel", Canonical: "baota", ModeKey: "target", ModeValue: "panel"},
	{Legacy: "baota_docker", Canonical: "baota", ModeKey: "target", ModeValue: "docker"},
	{Legacy: "1panel_site", Canonical: "1panel", ModeKey: "target", ModeValue: "site"},
	{Legacy: "1panel_panel", Canonical: "1panel", ModeKey: "target", ModeValue: "panel"},
	{Legacy: "acepanel_panel", Canonical: "acepanel", ModeKey: "target", ModeValue: "panel"},
	{Legacy: "safeline_panel", Canonical: "safeline", ModeKey: "target", ModeValue: "panel"},
	{Legacy: "safeline_portal", Canonical: "safeline", ModeKey: "target", ModeValue: "portal"},
	{Legacy: "tencent_cdn", Canonical: "tencent", ModeKey: "target", ModeValue: "cdn"},
	{Legacy: "tencent_cos", Canonical: "tencent", ModeKey: "target", ModeValue: "cos"},
	{Legacy: "tencent_teo", Canonical: "tencent", ModeKey: "target", ModeValue: "teo"},
	{Legacy: "tencent_waf", Canonical: "tencent", ModeKey: "target", ModeValue: "waf"},
	{Legacy: "aliyun_cdn", Canonical: "aliyun", ModeKey: "target", ModeValue: "cdn"},
	{Legacy: "aliyun_dcdn", Canonical: "aliyun", ModeKey: "target", ModeValue: "dcdn"},
	{Legacy: "aliyun_esa", Canonical: "aliyun", ModeKey: "target", ModeValue: "esa"},
	{Legacy: "aliyun_oss", Canonical: "aliyun", ModeKey: "target", ModeValue: "oss"},
	{Legacy: "aliyun_waf", Canonical: "aliyun", ModeKey: "target", ModeValue: "waf"},
	{Legacy: "volcengine_cdn", Canonical: "volcengine", ModeKey: "target", ModeValue: "cdn"},
	{Legacy: "volcengine_dcdn", Canonical: "volcengine", ModeKey: "target", ModeValue: "dcdn"},
}

// deployTargetMode 描述合并目标在凭据中保存的部署对象字段及允许值。
type deployTargetMode struct {
	Key    string
	Values []string
}

var deployTargetModes = map[string]deployTargetMode{
	"qiniu":      {Key: "domain_type", Values: []string{"cdn", "kodo"}},
	"baota":      {Key: "target", Values: []string{"site", "panel", "docker"}},
	"1panel":     {Key: "target", Values: []string{"site", "panel"}},
	"acepanel":   {Key: "target", Values: []string{"site", "panel"}},
	"safeline":   {Key: "target", Values: []string{"waf", "panel", "portal"}},
	"tencent":    {Key: "target", Values: []string{"cdn", "cos", "teo", "waf"}},
	"aliyun":     {Key: "target", Values: []string{"cdn", "dcdn", "esa", "oss", "waf"}},
	"volcengine": {Key: "target", Values: []string{"cdn", "dcdn"}},
}

func deployTargetMergeRuleFor(deployType string) (deployTargetMergeRule, bool) {
	deployType = strings.TrimSpace(deployType)
	for _, rule := range deployTargetMergeRules {
		if rule.Legacy == deployType {
			return rule, true
		}
	}
	return deployTargetMergeRule{}, false
}

// deployTargetModeForAccount 返回账号原本的部署对象。
// 旧账号由类型推导；已经迁移过的账号从凭据配置中的兜底字段恢复。
func deployTargetModeForAccount(account model.DeployAccount) (key, value string, ok bool) {
	if rule, found := deployTargetMergeRuleFor(account.Type); found {
		return rule.ModeKey, rule.ModeValue, true
	}
	mode, found := deployTargetModes[strings.TrimSpace(account.Type)]
	if !found {
		return "", "", false
	}
	value = strings.TrimSpace(account.Config[mode.Key])
	for _, allowed := range mode.Values {
		if value == allowed {
			return mode.Key, value, true
		}
	}
	return "", "", false
}

// MigrateDeployTargets 把已合并的部署目标从旧类型迁移到规范类型，并把原来的
// 部署对象（网站/面板/Docker、CDN/Kodo、CDN/COS/OSS 等）写入任务部署节点。
//
// 必须在 MigrateDeployConfigSplit 之后执行：旧迁移仍按旧类型从凭据中提取
// 部署参数，先改类型会导致七牛云 Kodo 的单域名 domain 字段无法识别。
func (m *Manager) MigrateDeployTargets() error {
	if value, err := m.Store.GetSetting(deployTargetMergeMigrationKey); err != nil {
		return err
	} else if value == "1" {
		return nil
	}

	accounts, err := m.Store.ListDeployAccounts()
	if err != nil {
		return err
	}
	modes := make(map[int64][2]string, len(accounts))
	allMigrated := true
	for _, account := range accounts {
		rule, found := deployTargetMergeRuleFor(account.Type)
		if found && !deployTargetSupports(rule.Canonical, rule.ModeKey, rule.ModeValue) {
			// 插件尚未提供合并目标或对应部署对象：保留旧类型，等下次启动再迁移。
			allMigrated = false
			continue
		}
		if key, value, ok := deployTargetModeForAccount(account); ok {
			modes[account.ID] = [2]string{key, value}
		}
	}

	tasks, err := m.Store.ListTasks()
	if err != nil {
		return err
	}
	for i := range tasks {
		task := &tasks[i]
		if !task.HasPipeline() && len(task.DeployIDs) == 0 {
			continue
		}
		pipeline := task.EffectivePipeline()
		changed := !task.HasPipeline()
		for j := range pipeline {
			node := &pipeline[j]
			if node.Type != model.PipelineDeploy || node.Config.DeployAccountID <= 0 {
				continue
			}
			mode, found := modes[node.Config.DeployAccountID]
			if !found {
				continue
			}
			if node.Config.DeployConfig == nil {
				node.Config.DeployConfig = map[string]string{}
			}
			if strings.TrimSpace(node.Config.DeployConfig[mode[0]]) != "" {
				continue
			}
			node.Config.DeployConfig[mode[0]] = mode[1]
			changed = true
		}
		if !changed {
			continue
		}
		task.Pipeline = pipeline
		task.DeployIDs = pipelineDeployIDs(pipeline)
		if err := m.Store.UpdateTask(task); err != nil {
			return err
		}
	}

	for i := range accounts {
		account := &accounts[i]
		rule, found := deployTargetMergeRuleFor(account.Type)
		if !found || !deployTargetSupports(rule.Canonical, rule.ModeKey, rule.ModeValue) {
			continue
		}
		if account.Config == nil {
			account.Config = map[string]string{}
		}
		// 记录原部署对象，供没有显式任务参数的历史调用兜底；保存凭据时会被过滤。
		if strings.TrimSpace(account.Config[rule.ModeKey]) == "" {
			account.Config[rule.ModeKey] = rule.ModeValue
		}
		account.Type = rule.Canonical
		if err := m.Store.UpdateDeployAccount(account); err != nil {
			return err
		}
	}

	if !allMigrated {
		return nil
	}
	return m.Store.SetSetting(deployTargetMergeMigrationKey, "1")
}
