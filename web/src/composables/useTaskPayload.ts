// 任务负载的构建与归一化：创建/编辑弹窗与列表行开关共用同一套逻辑，
// 避免行内启用/暂停时丢失 ca_pool_id、dns_routes、flow_mode、target_flow。
import { normalizeDeployConfig } from '../deployConfig'
import { splitLines } from '../utils'
import type {
  DeployAccount,
  FlowMode,
  PipelineNode,
  Task,
  TaskFormState,
  TaskPayload,
  TargetFlowConfig
} from '../types'

let nodeSeq = 0

export function nextNodeId(prefix: string): string {
  nodeSeq += 1
  return `${prefix}-${Date.now()}-${nodeSeq}`
}

export function defaultTargetFlow(): TargetFlowConfig {
  return {
    sources: [],
    selection: { mode: 'all', keys: [] },
    policy: { strategy: 'smart', max_domains_per_cert: 100, extra_domains: {} },
    group_overrides: []
  }
}

export function normalizeTargetFlowConfig(input?: TargetFlowConfig | null): TargetFlowConfig {
  const base = defaultTargetFlow()
  if (!input) return base
  return {
    sources: (input.sources || []).map((source) => ({
      deploy_account_id: source.deploy_account_id,
      deploy_config: { ...(source.deploy_config || {}) }
    })),
    selection: {
      ...base.selection,
      ...(input.selection || {}),
      keys: [...(input.selection?.keys || [])],
      include_domains: [...(input.selection?.include_domains || [])],
      exclude_domains: [...(input.selection?.exclude_domains || [])]
    },
    policy: {
      ...base.policy,
      ...(input.policy || {}),
      extra_domains: { ...(input.policy?.extra_domains || {}) }
    },
    group_overrides: [...(input.group_overrides || [])],
    last_result: input.last_result || null
  }
}

export function clonePipeline(nodes: PipelineNode[]): PipelineNode[] {
  return nodes.map((node) => ({
    ...node,
    config: { ...node.config }
  }))
}

export function createPipelineNode(type: 'deploy' | 'notify', deployAccounts: DeployAccount[]): PipelineNode {
  if (type === 'deploy') {
    const account = deployAccounts[0]
    return {
      id: nextNodeId('deploy'),
      type,
      name: '',
      enabled: true,
      config: {
        deploy_account_id: account?.id || 0,
        deploy_config: normalizeDeployConfig(account?.type, {})
      }
    }
  }
  return {
    id: nextNodeId('notify'),
    type: 'notify',
    name: '',
    enabled: true,
    config: { notify_channel: 'all', notify_channels: [], notify_on: 'always', subject: '' }
  }
}

export function defaultPipeline(deployAccounts: DeployAccount[]): PipelineNode[] {
  return [
    { id: 'apply', type: 'apply', name: '', enabled: true, config: {} },
    createPipelineNode('notify', deployAccounts)
  ]
}

// 旧任务可能没有 pipeline，用顶层字段还原成等价节点，保证列表摘要与编辑一致。
export function taskPipelineForRow(row: Task, deployAccounts: DeployAccount[]): PipelineNode[] {
  if (row.pipeline?.length) return row.pipeline
  const nodes: PipelineNode[] = [
    {
      id: 'apply',
      type: 'apply',
      name: '',
      enabled: true,
      config: {
        domains: row.domains,
        dns_account_id: row.dns_account_id,
        ca: row.ca,
        ca_pool_id: row.ca_pool_id,
        key_type: row.key_type,
        no_key_storage: !!row.no_key_storage,
        auto_renew: row.auto_renew,
        renew_days: row.renew_days
      }
    }
  ]
  ;(row.deploy_ids || []).forEach((id, index) => {
    const account = deployAccounts.find((item) => item.id === id)
    nodes.push({
      id: `deploy-${index + 1}`,
      type: 'deploy',
      name: '',
      enabled: true,
      config: {
        deploy_account_id: id,
        deploy_config: normalizeDeployConfig(account?.type, account?.config)
      }
    })
  })
  nodes.push({
    id: 'notify',
    type: 'notify',
    name: '',
    enabled: true,
    config: { notify_channel: 'all', notify_on: 'always' }
  })
  return nodes
}

export function buildTaskPayload(form: TaskFormState): TaskPayload {
  const domains = form.flow_mode === 'target_beta' ? [] : splitLines(form.domainsText)
  const pipeline: PipelineNode[] = form.pipeline
    .filter((node) => form.flow_mode !== 'target_beta' || node.type !== 'deploy')
    .map((node) => {
      if (node.type === 'apply') {
        return {
          ...node,
          config: {
            domains,
            dns_account_id: form.dns_account_id || 0,
            ca: form.ca_mode === 'pool' ? '' : form.ca,
            ca_pool_id: form.ca_mode === 'pool' ? form.ca_pool_id || 0 : 0,
            key_type: form.key_type,
            no_key_storage: form.no_key_storage,
            auto_renew: form.auto_renew,
            renew_days: form.renew_days
          }
        }
      }
      return { ...node, config: { ...node.config } }
    })
  return {
    name: form.name.trim(),
    domains,
    challenge: 'dns01',
    dns_account_id: form.dns_account_id || 0,
    dns_routes: form.dns_routes.map((route) => ({ ...route })),
    ca: form.ca_mode === 'pool' ? '' : form.ca,
    ca_pool_id: form.ca_mode === 'pool' ? form.ca_pool_id || 0 : 0,
    key_type: form.key_type,
    no_key_storage: form.no_key_storage,
    auto_renew: form.auto_renew,
    renew_days: form.renew_days,
    deploy_ids: pipeline
      .filter((node) => node.type === 'deploy' && node.enabled)
      .map((node) => node.config.deploy_account_id || 0)
      .filter(Boolean),
    pipeline,
    flow_mode: form.flow_mode,
    target_flow: form.flow_mode === 'target_beta' ? form.target_flow : undefined,
    enabled: form.enabled
  }
}

// 列表行的启用/暂停只改变 enabled，其余字段原样回写。
// 必须带上 ca_pool_id、dns_routes、flow_mode、target_flow，否则调度组任务
// 或目标流程 Beta 任务会在开关后被后端重置为单 CA / 普通流程。
export function buildTaskRowPayload(
  row: Task,
  deployAccounts: DeployAccount[],
  enabled: boolean
): TaskPayload {
  const flowMode: FlowMode = row.flow_mode === 'target_beta' ? 'target_beta' : 'standard'
  return {
    name: row.name,
    domains: row.domains,
    challenge: 'dns01',
    dns_account_id: row.dns_account_id,
    dns_routes: (row.dns_routes || []).map((route) => ({ ...route })),
    ca: row.ca,
    ca_pool_id: row.ca_pool_id || 0,
    key_type: row.key_type,
    no_key_storage: !!row.no_key_storage,
    auto_renew: row.auto_renew,
    renew_days: row.renew_days,
    deploy_ids: row.deploy_ids,
    pipeline: clonePipeline(taskPipelineForRow(row, deployAccounts)),
    flow_mode: flowMode,
    target_flow: flowMode === 'target_beta' ? row.target_flow : undefined,
    enabled
  }
}
