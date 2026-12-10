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
    site_domains: {},
    group_overrides: [],
    challenge: 'dns01',
    http01: { keep_challenge: false, retention_days: 0, probe_before_submit: false }
  }
}

export function isTargetFlowMode(mode: FlowMode | undefined): boolean {
  return !!mode && mode !== 'standard'
}

function normalizeRetentionDays(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return 0
  return Math.min(3650, Math.max(0, Math.trunc(value)))
}

// 手动域名为空或重复时丢弃，避免保存无效键和重复域名。
function normalizeSiteDomains(input?: Record<string, string[]>): Record<string, string[]> {
  const result: Record<string, string[]> = {}
  for (const [key, values] of Object.entries(input || {})) {
    const siteKey = String(key || '').trim()
    if (!siteKey) continue
    const domains: string[] = []
    const seen = new Set<string>()
    for (const item of values || []) {
      const domain = String(item || '').trim()
      if (!domain || seen.has(domain)) continue
      seen.add(domain)
      domains.push(domain)
    }
    if (domains.length) result[siteKey] = domains
  }
  return result
}

export function normalizeTargetFlowConfig(input?: TargetFlowConfig | null): TargetFlowConfig {
  const base = defaultTargetFlow()
  if (!input) return base
  const http01 = input.http01 || {}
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
    site_domains: normalizeSiteDomains(input.site_domains),
    group_overrides: [...(input.group_overrides || [])],
    last_result: input.last_result || null,
    challenge: input.challenge === 'http01' ? 'http01' : 'dns01',
    http01: {
      keep_challenge: http01.keep_challenge === true,
      retention_days: normalizeRetentionDays(http01.retention_days),
      probe_before_submit: http01.probe_before_submit === true
    }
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
    // 没有目标凭据时直接使用无需凭据的本地文件，避免新增节点不可用。
    if (!account) {
      return {
        id: nextNodeId('deploy'),
        type,
        name: '',
        enabled: true,
        config: {
          deploy_type: 'local',
          deploy_account_id: 0,
          deploy_config: normalizeDeployConfig('local', {})
        }
      }
    }
    return {
      id: nextNodeId('deploy'),
      type,
      name: '',
      enabled: true,
      config: {
        deploy_type: '',
        deploy_account_id: account.id,
        deploy_config: normalizeDeployConfig(account.type, {})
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
    // 历史 local 账号不会再出现在列表中；找不到账号时跳过，避免生成非法节点。
    if (!account) return
    nodes.push({
      id: `deploy-${index + 1}`,
      type: 'deploy',
      name: '',
      enabled: true,
      config: {
        deploy_type: '',
        deploy_account_id: account.id,
        deploy_config: normalizeDeployConfig(account.type, account.config)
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
  const target = isTargetFlowMode(form.flow_mode)
  const http01 = form.flow_mode === 'target_http01'
  const domains = target ? [] : splitLines(form.domainsText)
  const pipeline: PipelineNode[] = form.pipeline
    .filter((node) => !target || node.type !== 'deploy')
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
  let targetFlow: TargetFlowConfig | undefined
  if (target) {
    targetFlow = normalizeTargetFlowConfig(form.target_flow)
    targetFlow.challenge = http01 ? 'http01' : 'dns01'
  }
  return {
    name: form.name.trim(),
    domains,
    challenge: http01 ? 'http01' : 'dns01',
    dns_account_id: form.dns_account_id || 0,
    dns_routes: form.dns_routes.map((route) => ({ ...route })),
    ca: form.ca_mode === 'pool' ? '' : form.ca,
    ca_pool_id: form.ca_mode === 'pool' ? form.ca_pool_id || 0 : 0,
    key_type: form.key_type,
    no_key_storage: form.no_key_storage,
    auto_renew: form.auto_renew,
    renew_days: form.renew_days,
    deploy_ids: pipeline
      .filter((node) => node.type === 'deploy' && node.enabled && (node.config.deploy_account_id || 0) > 0)
      .map((node) => node.config.deploy_account_id || 0),
    pipeline,
    flow_mode: form.flow_mode,
    target_flow: targetFlow,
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
  const flowMode: FlowMode =
    row.flow_mode === 'target_http01'
      ? 'target_http01'
      : row.flow_mode === 'target_beta'
        ? 'target_beta'
        : 'standard'
  const target = isTargetFlowMode(flowMode)
  const http01 = flowMode === 'target_http01'
  let targetFlow: TargetFlowConfig | undefined
  if (target) {
    targetFlow = normalizeTargetFlowConfig(row.target_flow)
    targetFlow.challenge = http01 ? 'http01' : 'dns01'
  }
  return {
    name: row.name,
    domains: row.domains,
    challenge: http01 ? 'http01' : row.challenge === 'http01' ? 'http01' : 'dns01',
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
    target_flow: targetFlow,
    enabled
  }
}
