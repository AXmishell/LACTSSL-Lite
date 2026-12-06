// 目标流程图形化控制的状态层：负责站点发现/纯分组预览、选择与手动分组，
// 并把结果写回任务配置。画布、工具栏与检查器共享同一份计划状态。
import { computed, getCurrentScope, onScopeDispose, reactive, ref, watch } from 'vue'
import type { Ref } from 'vue'
import { api, errorText } from '../api'
import type {
  CertGroup,
  CertGroupOverride,
  CertPolicy,
  CertStrategy,
  ChallengeType,
  FlowMode,
  SiteSelectionMode,
  StrategyRecommendation,
  TargetFlowConfig,
  TargetFlowGraphSummary,
  TargetFlowPreview,
  TargetSite
} from '../types'

export interface UseTargetFlowPlanOptions {
  config: Ref<TargetFlowConfig>
  publicCa: () => boolean
  noKeyStorage: () => boolean
  flowMode: () => FlowMode | undefined
  challenge: () => ChallengeType | undefined
}

const PREVIEW_DEBOUNCE_MS = 250

function cleanDomains(domains: string[]): string[] {
  const result: string[] = []
  const seen = new Set<string>()
  for (const item of domains || []) {
    const domain = String(item || '').trim()
    if (!domain || seen.has(domain)) continue
    seen.add(domain)
    result.push(domain)
  }
  return result
}

function sortedDomains(domains?: string[]): string[] {
  return cleanDomains(domains || []).sort()
}

function sortedRecord(record?: Record<string, string>): Record<string, string> {
  const result: Record<string, string> = {}
  for (const key of Object.keys(record || {}).sort()) {
    result[key] = String((record || {})[key] ?? '')
  }
  return result
}

function sortedExtraDomains(extra?: Record<string, string[]>): Record<string, string[]> {
  const result: Record<string, string[]> = {}
  for (const key of Object.keys(extra || {}).sort()) {
    result[key] = sortedDomains(extra?.[key])
  }
  return result
}

// 手动域名签名：键和域名都排序，空数组不参与比较，避免无意义 dirty。
function sortedSiteDomains(siteDomains?: Record<string, string[]>): Record<string, string[]> {
  const result: Record<string, string[]> = {}
  for (const key of Object.keys(siteDomains || {}).sort()) {
    const domains = sortedDomains(siteDomains?.[key])
    if (domains.length) result[key] = domains
  }
  return result
}

function sortedOverrides(overrides?: CertGroupOverride[]): Array<Record<string, unknown>> {
  return (overrides || [])
    .map((override) => ({
      key: override.key || '',
      label: override.label || '',
      domains: sortedDomains(override.domains),
      sites: [...(override.sites || [])].sort()
    }))
    .sort((a, b) => String(a.key).localeCompare(String(b.key)))
}

export function useTargetFlowPlan(options: UseTargetFlowPlanOptions) {
  const config = options.config

  const sites = ref<TargetSite[]>([])
  const groups = ref<CertGroup[]>([])
  const recommendation = ref<StrategyRecommendation | null>(null)
  const warnings = ref<string[]>([])
  const loading = ref(false)
  const error = ref('')
  const discoveredAt = ref('')
  // 首次加载时保留任务里保存的勾选，避免 start() 的首次 preview 丢掉已有选择。
  const selectedKeys = ref<string[]>([...(config.value.selection?.keys || [])])
  // 手动分组：站点 key → 证书组标签。custom 策略下由它重建 group_overrides。
  const manualGroups = reactive<Record<string, string>>({})
  const manualDirty = ref(false)
  const baselineSignature = ref('')

  const isCustom = computed(() => config.value.policy?.strategy === 'custom')
  // 只读快照，供画布/检查器展示当前手动分组；写入仍通过下面的动作函数。
  const customGroups = computed<Record<string, string>>(() => ({ ...manualGroups }))

  function effectiveChallenge(): ChallengeType {
    return options.challenge() || config.value.challenge || 'dns01'
  }

  function sourceSignature(): string {
    return JSON.stringify(
      (config.value.sources || []).map((source) => ({
        id: source.deploy_account_id,
        config: sortedRecord(source.deploy_config)
      }))
    )
  }

  // 配置签名用于判断预览是否过期；顺序无关的字段先排序，避免无意义的 dirty。
  function signature(): string {
    const selection = config.value.selection || { mode: 'all' }
    const policy = config.value.policy || { strategy: 'smart' }
    return JSON.stringify({
      sources: (config.value.sources || []).map((source) => ({
        id: source.deploy_account_id,
        config: sortedRecord(source.deploy_config)
      })),
      selection: {
        mode: selection.mode || 'all',
        keys: [...(selection.keys || [])].sort(),
        include: sortedDomains(selection.include_domains),
        exclude: sortedDomains(selection.exclude_domains)
      },
      policy: {
        strategy: policy.strategy || 'smart',
        max: policy.max_domains_per_cert || 0,
        extra: sortedExtraDomains(policy.extra_domains)
      },
      siteDomains: sortedSiteDomains(config.value.site_domains),
      overrides: sortedOverrides(config.value.group_overrides),
      publicCa: options.publicCa() === true,
      noKeyStorage: options.noKeyStorage() === true,
      challenge: effectiveChallenge()
    })
  }

  const dirty = computed(() => manualDirty.value || signature() !== baselineSignature.value)

  // 风险来源与检查器 riskItems 保持一致：顶层、推荐、站点级、证书组级警告去重计数。
  function collectRiskCount(): number {
    const seen = new Set<string>()
    const add = (values?: string[]) => {
      for (const value of values || []) {
        const text = String(value || '').trim()
        if (text) seen.add(text)
      }
    }
    add(warnings.value)
    add(recommendation.value?.warnings)
    for (const site of sites.value) add(site.warnings)
    for (const group of groups.value) add(group.warnings)
    return seen.size
  }

  const summary = computed<TargetFlowGraphSummary>(() => {
    const reuseCount = groups.value.filter((group) => !!group.reuse_cert_id).length
    const riskCount = collectRiskCount()
    return {
      siteCount: sites.value.length,
      selectedCount: selectedKeys.value.length,
      groupCount: groups.value.length,
      orderCount: Math.max(0, groups.value.length - reuseCount),
      reuseCount,
      riskCount
    }
  })

  function siteOf(key: string): TargetSite | undefined {
    return sites.value.find((site) => site.key === key)
  }

  function fallbackLabel(siteKey: string): string {
    const site = siteOf(siteKey)
    return (site?.name || site?.value || siteKey || '').trim()
  }

  // 把任务配置里保存的 group_overrides 还原成「站点 → 组标签」映射。
  function seedManualGroupsFromConfig(): void {
    for (const override of config.value.group_overrides || []) {
      const label = (override.label || override.key || '').trim()
      if (!label) continue
      for (const key of override.sites || []) {
        if (key && !manualGroups[key]) manualGroups[key] = label
      }
    }
  }

  // 首次进入 custom 时，以当前 groups 的标签为所有组内站点建立手动映射。
  // 未出现在任何组里的已选站点不预先写映射，交给 buildOverrides 在重建时兜底，
  // 避免一次拖拽就把整张图拆成「每站点一组」。
  function initializeManualGroups(): void {
    for (const key of Object.keys(manualGroups)) delete manualGroups[key]
    for (const group of groups.value) {
      for (const site of group.sites || []) {
        manualGroups[site.key] = group.label
      }
    }
  }

  function syncManualGroupsFromGroups(): void {
    for (const group of groups.value) {
      for (const site of group.sites || []) {
        manualGroups[site.key] = group.label
      }
    }
  }

  function buildOverrides(): CertGroupOverride[] {
    const buckets = new Map<string, string[]>()
    for (const key of selectedKeys.value) {
      if (!siteOf(key)) continue
      const label = (manualGroups[key] || fallbackLabel(key) || key).trim()
      const list = buckets.get(label) || []
      list.push(key)
      buckets.set(label, list)
    }
    return [...buckets.entries()].map(([label, keys]) => ({
      key: `custom:${label}`,
      label,
      sites: keys
    }))
  }

  function rebuildOverrides(): void {
    if (!isCustom.value) return
    config.value.group_overrides = buildOverrides()
  }

  // ---- 请求：preview 重新发现站点，replan 复用缓存站点做纯分组 ----

  let requestSeq = 0
  let controller: AbortController | null = null

  function requestBody(withSites: boolean): Record<string, unknown> {
    const selection = config.value.selection || { mode: 'all' }
    const policy = config.value.policy || { strategy: 'smart' }
    const mode: SiteSelectionMode = selection.mode || 'all'
    return {
      sources: (config.value.sources || []).map((source) => ({
        deploy_account_id: source.deploy_account_id,
        deploy_config: source.deploy_config || {}
      })),
      ...(withSites ? { sites: sites.value } : {}),
      selection: {
        mode,
        keys: mode === 'all' ? [] : [...selectedKeys.value],
        include_domains: [...(selection.include_domains || [])],
        exclude_domains: [...(selection.exclude_domains || [])]
      },
      policy: {
        strategy: policy.strategy || 'smart',
        max_domains_per_cert: policy.max_domains_per_cert || 100,
        extra_domains: { ...(policy.extra_domains || {}) }
      },
      site_domains: sortedSiteDomains(config.value.site_domains),
      group_overrides: isCustom.value ? buildOverrides() : [],
      flow_mode: options.flowMode(),
      challenge: effectiveChallenge(),
      public_ca: options.publicCa() === true,
      no_key_storage: options.noKeyStorage() === true
    }
  }

  function applyPreview(data: TargetFlowPreview): void {
    sites.value = data.sites || []
    groups.value = data.groups || []
    recommendation.value = data.recommendation || null
    warnings.value = data.warnings || []
    discoveredAt.value = data.discovered_at || ''

    // 服务端会按选择模式过滤并重建 selected，前端只信任响应里的 selected。
    selectedKeys.value = sites.value
      .filter((site) => site.selected && site.status !== 'invalid')
      .map((site) => site.key)

    const mode = config.value.selection?.mode || 'all'
    if (mode === 'all') {
      config.value.selection = { ...config.value.selection, keys: [] }
    } else if (mode === 'selected') {
      config.value.selection = { ...config.value.selection, keys: [...selectedKeys.value] }
    }

    if (isCustom.value) {
      syncManualGroupsFromGroups()
      config.value.group_overrides = buildOverrides()
    }
    baselineSignature.value = signature()
    lastSourceSignature = sourceSignature()
    manualDirty.value = false
  }

  // 没有目标来源时复用同一份空状态：中止在途请求，清空计划与错误，但不发请求。
  function clearPlan(): void {
    controller?.abort()
    controller = null
    requestSeq += 1
    loading.value = false
    sites.value = []
    groups.value = []
    recommendation.value = null
    warnings.value = []
    discoveredAt.value = ''
    error.value = ''
  }

  // 已读取站点但用户一个都没选：这是合法编辑态，不是接口错误。
  // 保留站点列表用于重新勾选，只把计划清空，避免 /preview 返回 400。
  function applyEmptySelection(): void {
    controller?.abort()
    controller = null
    requestSeq += 1
    loading.value = false
    groups.value = []
    recommendation.value = null
    warnings.value = []
    sites.value = sites.value.map((site) => ({
      ...site,
      selected: false,
      status: site.status === 'invalid' ? 'invalid' : 'skipped'
    }))
    selectedKeys.value = []
    error.value = ''
    baselineSignature.value = signature()
    manualDirty.value = false
  }

  async function run(discover: boolean): Promise<boolean> {
    if (!(config.value.sources || []).length) {
      clearPlan()
      return false
    }
    // 手动刷新/保存前校验优先于防抖任务，先取消待执行的定时器，避免它中止本次请求。
    if (timer) {
      clearTimeout(timer)
      timer = null
      pending = 'replan'
    }
    const mode = config.value.selection?.mode || 'all'
    if (sites.value.length > 0 && mode === 'selected' && selectedKeys.value.length === 0) {
      applyEmptySelection()
      return false
    }
    // 取消上一个请求并递增序号：即使旧请求已经返回，也不能覆盖最新结果。
    controller?.abort()
    const current = ++requestSeq
    const abort = new AbortController()
    controller = abort
    loading.value = true
    error.value = ''
    try {
      if (isCustom.value) {
        seedManualGroupsFromConfig()
        config.value.group_overrides = buildOverrides()
      }
      const url = discover ? '/tasks/target-flow/preview' : '/tasks/target-flow/plan'
      // /plan 只做纯分组，必须带上缓存站点快照；/preview 由服务端重新发现站点。
      const data = await api.post<TargetFlowPreview>(url, requestBody(!discover))
      if (abort.signal.aborted || current !== requestSeq) return false
      applyPreview(data)
      return true
    } catch (cause: unknown) {
      if (abort.signal.aborted || current !== requestSeq) return false
      error.value = errorText(cause)
      return false
    } finally {
      if (current === requestSeq) loading.value = false
    }
  }

  function preview(): Promise<boolean> {
    return run(true)
  }

  function replan(): Promise<boolean> {
    // 纯分组只复用缓存站点；没有来源时清空状态，没有缓存时不下发会访问插件的请求。
    if (!(config.value.sources || []).length) {
      clearPlan()
      return Promise.resolve(false)
    }
    if (!sites.value.length) return Promise.resolve(false)
    return run(false)
  }

  function refresh(): Promise<boolean> {
    return preview()
  }

  async function start(): Promise<boolean> {
    started = true
    if (!(config.value.sources || []).length) return false
    if (isCustom.value) seedManualGroupsFromConfig()
    return preview()
  }

  async function ensureFresh(): Promise<boolean> {
    if (!(config.value.sources || []).length) return false
    if (!dirty.value && !error.value && groups.value.length > 0) return true
    const ok = await preview()
    return ok && !error.value && groups.value.length > 0
  }

  // ---- 防抖：普通配置变化走 replan，来源变化升级为 preview ----

  let started = false
  let timer: ReturnType<typeof setTimeout> | null = null
  let pending: 'preview' | 'replan' = 'replan'
  let lastSourceSignature = sourceSignature()

  function schedule(kind: 'preview' | 'replan'): void {
    if (!started) return
    if (!timer) pending = kind
    else if (kind === 'preview') pending = 'preview'
    if (timer) clearTimeout(timer)
    timer = setTimeout(() => {
      const next = pending
      timer = null
      pending = 'replan'
      // 手动刷新可能已在防抖窗口内完成，配置不再过期时不再重复请求。
      if (!dirty.value) return
      if (next === 'preview') void preview()
      else void replan()
    }, PREVIEW_DEBOUNCE_MS)
  }

  function markDirty(discover = false): void {
    manualDirty.value = true
    schedule(discover ? 'preview' : 'replan')
  }

  watch(signature, () => {
    if (!started || !dirty.value) return
    const nextSources = sourceSignature()
    const sourcesChanged = nextSources !== lastSourceSignature
    lastSourceSignature = nextSources
    schedule(sourcesChanged ? 'preview' : 'replan')
  })

  // ---- 选择 ----

  function setSelectionMode(mode: SiteSelectionMode): void {
    config.value.selection = { ...config.value.selection, mode }
    if (mode === 'all') {
      selectedKeys.value = sites.value.filter((site) => site.status !== 'invalid').map((site) => site.key)
      config.value.selection.keys = []
    } else {
      config.value.selection.keys = [...selectedKeys.value]
    }
    rebuildOverrides()
    markDirty(false)
  }

  function toggleSite(site: TargetSite): void {
    if (site.status === 'invalid') return
    const key = site.key
    if (selectedKeys.value.includes(key)) {
      selectedKeys.value = selectedKeys.value.filter((item) => item !== key)
    } else {
      selectedKeys.value = [...selectedKeys.value, key]
      if (isCustom.value && !manualGroups[key]) manualGroups[key] = fallbackLabel(key)
    }
    config.value.selection = { ...config.value.selection, mode: 'selected', keys: [...selectedKeys.value] }
    rebuildOverrides()
    markDirty(false)
  }

  function selectAll(): void {
    selectedKeys.value = sites.value.filter((site) => site.status !== 'invalid').map((site) => site.key)
    config.value.selection = { ...config.value.selection, mode: 'all', keys: [] }
    rebuildOverrides()
    markDirty(false)
  }

  function clearSelection(): void {
    selectedKeys.value = []
    config.value.selection = { ...config.value.selection, mode: 'selected', keys: [] }
    rebuildOverrides()
    markDirty(false)
  }

  // 为没有绑定域名的站点手动补域名；空数组表示清除该站点的手动域名。
  function setSiteDomains(siteKey: string, domains: string[]): void {
    const key = String(siteKey || '').trim()
    if (!key) return
    const cleaned = cleanDomains(domains)
    const next = { ...(config.value.site_domains || {}) }
    if (cleaned.length) next[key] = cleaned
    else delete next[key]
    config.value.site_domains = next

    // 补了域名的站点应立即纳入证书组；mode=all 由服务端自动选中，不切换模式。
    const mode = config.value.selection?.mode || 'all'
    if (cleaned.length && mode !== 'all') {
      if (!selectedKeys.value.includes(key)) {
        selectedKeys.value = [...selectedKeys.value, key]
      }
      config.value.selection = {
        ...config.value.selection,
        keys: [...selectedKeys.value]
      }
      rebuildOverrides()
    }
    markDirty(false)
  }

  function setIncludeDomains(domains: string[]): void {
    config.value.selection = { ...config.value.selection, include_domains: cleanDomains(domains) }
    // 包含规则会裁剪站点域名；必须重新发现，才能在下一次放宽规则时恢复原始域名。
    markDirty(true)
  }

  function setExcludeDomains(domains: string[]): void {
    config.value.selection = { ...config.value.selection, exclude_domains: cleanDomains(domains) }
    markDirty(true)
  }

  // ---- 策略 ----

  function setMaxDomains(n: number): void {
    const value = Number.isFinite(n) ? Math.max(1, Math.min(500, Math.trunc(n))) : 100
    config.value.policy = { ...config.value.policy, max_domains_per_cert: value }
    markDirty(false)
  }

  function selectStrategy(strategy: CertStrategy): void {
    const previous = config.value.policy?.strategy
    config.value.policy = { ...config.value.policy, strategy }
    if (strategy === 'custom' && previous !== 'custom') {
      initializeManualGroups()
      config.value.group_overrides = buildOverrides()
    }
    markDirty(false)
  }

  function applyRecommendation(): void {
    if (!recommendation.value) return
    selectStrategy(recommendation.value.strategy)
  }

  // ---- 手动分组 ----

  function assignSiteToGroup(siteKey: string, groupLabel: string): void {
    const label = String(groupLabel || '').trim()
    if (!siteKey || !label || !siteOf(siteKey)) return
    // 拖拽目标是未选站点时直接加入选择，避免走 toggleSite 在再次点击时把它取消。
    if (!selectedKeys.value.includes(siteKey)) {
      selectedKeys.value = [...selectedKeys.value, siteKey]
      config.value.selection = { ...config.value.selection, keys: [...selectedKeys.value] }
    }
    // 从其他策略首次进入 custom：先按当前分组标签建立映射，再覆盖被拖动站点。
    if (config.value.policy?.strategy !== 'custom') {
      initializeManualGroups()
      config.value.policy = { ...config.value.policy, strategy: 'custom' }
    }
    manualGroups[siteKey] = label
    rebuildOverrides()
    markDirty(false)
  }

  function removeSiteFromGroup(siteKey: string): void {
    if (!siteKey) return
    delete manualGroups[siteKey]
    // 未分配站点回退到站点名单独成组，证书分组始终覆盖全部已选站点。
    manualGroups[siteKey] = fallbackLabel(siteKey)
    rebuildOverrides()
    markDirty(false)
  }

  function renameGroup(groupLabel: string, nextLabel: string): void {
    const current = String(groupLabel || '').trim()
    const next = String(nextLabel || '').trim()
    if (!current || !next || current === next) return
    for (const [key, label] of Object.entries(manualGroups)) {
      if (label === current) manualGroups[key] = next
    }
    const group = groups.value.find((item) => item.label === current)
    for (const site of group?.sites || []) manualGroups[site.key] = next

    // 额外域名按组 key 保存；重命名后同步迁移，避免已有域名丢失。
    const policy: CertPolicy = { ...(config.value.policy || { strategy: 'smart' }) }
    if (group?.key && policy.extra_domains?.[group.key]) {
      const extras = { ...policy.extra_domains }
      const domains = extras[group.key]
      delete extras[group.key]
      extras[`custom:${next}`] = domains
      policy.extra_domains = extras
      config.value.policy = policy
    }
    rebuildOverrides()
    markDirty(false)
  }

  function setGroupExtras(groupKey: string, domains: string[]): void {
    if (!groupKey) return
    const policy: CertPolicy = { ...(config.value.policy || { strategy: 'smart' }) }
    const extras = { ...(policy.extra_domains || {}) }
    const cleaned = cleanDomains(domains)
    if (cleaned.length) extras[groupKey] = cleaned
    else delete extras[groupKey]
    policy.extra_domains = extras
    config.value.policy = policy
    markDirty(false)
  }

  function extraDomainsOf(group: CertGroup): string[] {
    const siteDomains = new Set<string>()
    for (const site of group.sites || []) {
      for (const domain of site.domains || []) siteDomains.add(domain)
    }
    return (group.domains || []).filter((domain) => !siteDomains.has(domain))
  }

  if (getCurrentScope()) {
    onScopeDispose(() => {
      if (timer) clearTimeout(timer)
      timer = null
      controller?.abort()
      controller = null
    })
  }

  return {
    sites,
    groups,
    recommendation,
    warnings,
    loading,
    error,
    dirty,
    discoveredAt,
    selectedKeys,
    summary,
    isCustom,
    customGroups,
    start,
    preview,
    replan,
    ensureFresh,
    markDirty,
    refresh,
    toggleSite,
    setSelectionMode,
    selectAll,
    clearSelection,
    setSiteDomains,
    setIncludeDomains,
    setExcludeDomains,
    setMaxDomains,
    selectStrategy,
    applyRecommendation,
    assignSiteToGroup,
    removeSiteFromGroup,
    renameGroup,
    setGroupExtras,
    extraDomainsOf
  }
}
