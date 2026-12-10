package service

import "lactssl/internal/model"

// deployLocalDirectMigrationKey 标记「本地文件」目标从凭据迁移为直连节点的完成状态。
// 迁移只改写任务流程，不删除历史 local 凭据行，便于回滚与排查。
const deployLocalDirectMigrationKey = "migration.deploy_local_direct.v1"

// MigrateLocalDeployTargets 把引用历史 local 凭据的部署节点转换为无凭据直连目标：
// DeployType="local"、DeployAccountID=0、DeployConfig 保存路径与重载命令。
//
// 必须在 MigrateDeployConfigSplit 与 MigrateDeployTargets 之后执行，确保部署参数
// 已经拆分到任务节点、历史合并目标也已规范。函数幂等，全部成功后才写入迁移标记；
// 插件元数据尚未就绪时不写标记，等下一次启动或插件发现完成后重试。
func (m *Manager) MigrateLocalDeployTargets() error {
	// 数据库锁定时账号凭据不可读，直接跳过且不写标记，解锁后重试。
	if m.SecretsReady != nil && !m.SecretsReady() {
		return nil
	}
	if value, err := m.Store.GetSetting(deployLocalDirectMigrationKey); err != nil {
		return err
	} else if value == "1" {
		return nil
	}

	tasks, err := m.Store.ListTasks()
	if err != nil {
		return err
	}
	allResolved := true
	for i := range tasks {
		task := &tasks[i]
		if !task.HasPipeline() && len(task.DeployIDs) == 0 {
			continue
		}
		pipeline := task.EffectivePipeline()
		pipelineChanged := false
		for j := range pipeline {
			node := &pipeline[j]
			if node.Type != model.PipelineDeploy || node.Config.DeployAccountID <= 0 {
				continue
			}
			account, err := m.Store.GetDeployAccount(node.Config.DeployAccountID)
			if err != nil {
				// 账号已被删除的任务保持原样，避免迁移把错误引用变成无目标节点。
				continue
			}
			def, found := DeployTypeInfo(account.Type)
			if !found {
				// 部署插件元数据尚未加载，稍后重试。
				allResolved = false
				continue
			}
			if !def.Credentialless {
				continue
			}
			deployCfg := FilterDeployConfig(def, node.Config.DeployConfig)
			if len(deployCfg) == 0 {
				deployCfg = ExtractDeployConfig(def, account.Config)
			}
			node.Config.DeployType = def.Value
			node.Config.DeployAccountID = 0
			node.Config.DeployConfig = FilterDeployConfig(def, deployCfg)
			pipelineChanged = true
		}
		// 即使没有 local 节点转换，也要修正历史 DeployIDs 中残留的 0 或失效 ID。
		ids := pipelineDeployIDs(pipeline)
		if !pipelineChanged && sameIDs(task.DeployIDs, ids) {
			continue
		}
		if pipelineChanged || task.HasPipeline() {
			task.Pipeline = pipeline
		}
		task.DeployIDs = ids
		if err := m.Store.UpdateTask(task); err != nil {
			return err
		}
	}

	if !allResolved {
		return nil
	}
	return m.Store.SetSetting(deployLocalDirectMigrationKey, "1")
}
