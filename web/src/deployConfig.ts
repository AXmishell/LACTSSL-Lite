import { state } from './store'
import type { DeployAccount, FieldCondition, FieldDef, ProviderDef } from './types'
import { fieldVisible } from './utils'

// 部署目标的元数据来自全局 meta，登录后由 App 加载。
export function deployTypeDef(type?: string): ProviderDef | undefined {
  return (state.meta?.deploy_types || []).find((item) => item.value === type)
}

export function deployLabel(value?: string): string {
  return deployTypeDef(value)?.label || value || ''
}

// isCredentiallessDeployType 判断部署类型是否无需目标凭据。
// 目前只有内置的本地文件，后续插件也可通过 manifest 声明 credentialless。
export function isCredentiallessDeployType(type?: string): boolean {
  return !!deployTypeDef(type)?.credentialless
}

// localDeployType 返回本地文件部署类型定义，供无需凭据的部署节点复用。
export function localDeployType(): ProviderDef | undefined {
  return deployTypeDef('local')
}

export function isLocalDeployType(type?: string): boolean {
  return type === 'local'
}

// isLocalDeployConfig 判断部署节点/手动部署目标是否为本地文件直连。
export function isLocalDeployConfig(config?: { deploy_type?: string }): boolean {
  return config?.deploy_type === 'local'
}

// localDeployAccount 返回“本地文件”的虚拟凭据对象，供部署参数组件复用。
// 本地目标不落库，id 固定为 0；label 由调用方按当前语言传入。
export function localDeployAccount(label?: string): DeployAccount {
  return {
    id: 0,
    name: label || deployLabel('local') || 'local',
    type: 'local',
    config: {},
    remark: '',
    verify_status: '',
    verify_message: '',
    verify_mode: '',
    verified_at: null,
    created_at: '',
    updated_at: ''
  }
}

export function defaultDeployConfig(type?: string): Record<string, string> {
  const config: Record<string, string> = {}
  for (const field of deployTypeDef(type)?.deploy_fields || []) {
    if (field.default) config[field.key] = field.default
    else if (field.type === 'select' && field.options?.length) config[field.key] = field.options[0].value
    else config[field.key] = ''
  }
  return config
}

export function normalizeDeployConfig(
  type: string | undefined,
  current: Record<string, string> | undefined
): Record<string, string> {
  const def = deployTypeDef(type)
  // 插件未安装时元数据不在列表中，保留原参数，避免编辑任务时误清空。
  if (!def) return { ...(current || {}) }
  const fields = def.deploy_fields || []
  const allowed = new Set(fields.map((field) => field.key))
  const out: Record<string, string> = {}
  for (const [key, value] of Object.entries(current || {})) {
    if (allowed.has(key)) out[key] = value
  }
  for (const [key, value] of Object.entries(defaultDeployConfig(type))) {
    if (out[key] === undefined) out[key] = value
  }
  // 合并目标必须显式带上部署对象，否则站点字段可能不可见。
  if (fields.some((field) => field.key === 'target') && !out.target) {
    out.target = defaultDeployMode(type)
  }
  return out
}

function defaultDeployMode(type?: string): string {
  switch (type) {
    case 'baota':
    case '1panel':
    case 'acepanel':
      return 'site'
    case 'qiniu':
      return 'cdn'
    case 'tencent':
    case 'aliyun':
    case 'volcengine':
      return 'cdn'
    default:
      return ''
  }
}

// DeployObjectInfo 是前端解析后的部署对象语义，与后端 service.DeployObjectInfo 对齐。
export interface DeployObjectInfo {
  field: string
  multiple: boolean
  fallback: boolean
  singleton: boolean
  kind: string
  ok: boolean
}

const emptyDeployObjectInfo = (): DeployObjectInfo => ({
  field: '',
  multiple: false,
  fallback: false,
  singleton: false,
  kind: '',
  ok: false
})

// resolveDeployObject 解析部署对象语义。
// 优先使用插件 manifest 声明的 object_rules；旧插件没有声明时退回字段名启发式。
// 前端不再按 provider ID 硬编码目标字段。
export function resolveDeployObject(
  type: string | undefined,
  config: Record<string, string> | undefined
): DeployObjectInfo {
  const def = deployTypeDef(type)
  if (!def) return emptyDeployObjectInfo()
  const fields = def.deploy_fields || []
  const rules = def.object_rules || []
  if (rules.length) {
    for (const rule of rules) {
      if (!deployConditionMatches(rule.show_if, fields, config)) continue
      const kind = String(rule.kind || '').trim().toLowerCase()
      if (rule.singleton) {
        return { field: '', multiple: false, fallback: false, singleton: true, kind, ok: true }
      }
      const field = String(rule.field || '').trim()
      if (!field) continue
      const fieldDef = fields.find((item) => item.key === field)
      if (!fieldDef || !fieldVisible(fieldDef, fields, config)) continue
      return {
        field,
        multiple: !!rule.multiple || !!fieldDef.multiple,
        fallback: !!rule.fallback,
        singleton: false,
        kind,
        ok: true
      }
    }
    return emptyDeployObjectInfo()
  }
  const preferred = ['sites', 'website', 'websites']
  for (const key of preferred) {
    const field = fields.find((item) => item.key === key)
    if (field && fieldVisible(field, fields, config)) {
      return { field: field.key, multiple: !!field.multiple, fallback: false, singleton: false, kind: '', ok: true }
    }
  }
  const fallback = fields.find(
    (field) => fieldVisible(field, fields, config) && /(^|_)(site|sites|website|websites|site_name|website_name|site_id|website_id)$/i.test(field.key)
  )
  if (!fallback) return emptyDeployObjectInfo()
  return { field: fallback.key, multiple: !!fallback.multiple, fallback: false, singleton: false, kind: '', ok: true }
}

// deployConditionMatches 判断 object_rules.show_if 是否命中。
// 条件字段缺省时使用同一组字段的默认值，与后端 Condition 判断一致。
function deployConditionMatches(
  condition: FieldCondition | undefined,
  fields: FieldDef[],
  config: Record<string, string> | undefined
): boolean {
  if (!condition) return true
  const source = fields.find((item) => item.key === condition.key)
  const value = config?.[condition.key] || source?.default || ''
  if (condition.values?.length) return condition.values.includes(value)
  return value === condition.value
}

// deployObjectFieldKey 返回写入部署对象的字段；单例或非对象目标返回空。
export function deployObjectFieldKey(type: string | undefined, config: Record<string, string> | undefined): string {
  return resolveDeployObject(type, config).field
}

// deployDomainMatchesSite 判断网站名称是否属于证书覆盖的域名。
// 与后端 siteMatchesDomains 保持一致：通配符证书覆盖同一主域名下的子域名。
export function deployDomainMatchesSite(site: string, domains: string[]): boolean {
  const name = normalizeDeployDomain(site)
  if (!name) return false
  for (const item of domains) {
    const domain = normalizeDeployDomain(item)
    if (!domain) continue
    if (name === domain) return true
    if (domain.startsWith('*.')) {
      const base = domain.slice(2)
      if (name === base || name.endsWith(`.${base}`)) return true
    }
  }
  return false
}

function normalizeDeployDomain(value: string): string {
  return String(value || '').trim().toLowerCase().replace(/\.$/, '')
}

export function siteFieldOf(account: DeployAccount | undefined, config: Record<string, string> | undefined): string {
  if (!account) return ''
  return deployObjectFieldKey(account.type, config)
}

export function isSiteDeployAccount(account: DeployAccount): boolean {
  const info = resolveDeployObject(account.type, normalizeDeployConfig(account.type, account.config))
  if (!info.ok || info.singleton || !info.field) return false
  // kind 缺省表示旧插件，只按站点字段启发式判断；明确声明时仅接受可映射的对象类型。
  return !info.kind || ['site', 'domain', 'bucket'].includes(info.kind)
}

// 目标流程 Beta 的站点来源必须是部署插件声明了 planner 接口、
// 且当前配置能读到站点字段的目标。能力接口完全来自插件 manifest，不在前端维护白名单。
export const PLANNER_INTERFACE = 'planner'
export const CHALLENGER_INTERFACE = 'challenger'

export function hasDeployInterface(def: ProviderDef | undefined, name: string): boolean {
  return !!def?.interfaces?.some((item) => item.name === name)
}

export function supportsTargetFlowPlan(type: string | undefined): boolean {
  return hasDeployInterface(deployTypeDef(type), PLANNER_INTERFACE)
}

export function supportsChallengeWrite(type: string | undefined): boolean {
  return hasDeployInterface(deployTypeDef(type), CHALLENGER_INTERFACE)
}

export function isTargetFlowSource(account: DeployAccount): boolean {
  return supportsTargetFlowPlan(account.type) && isSiteDeployAccount(account)
}

export function visibleDeployFields(type: string | undefined, config: Record<string, string> | undefined): FieldDef[] {
  const fields = deployTypeDef(type)?.deploy_fields || []
  return fields.filter((field) => fieldVisible(field, fields, config))
}
