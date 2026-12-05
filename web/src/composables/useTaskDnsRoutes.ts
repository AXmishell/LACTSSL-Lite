// 普通任务按域名绑定自动选择 DNS 账户。
// 该组合式函数维护防抖、请求序号与手动选择标记，避免异步结果覆盖用户操作。
import { computed, reactive, ref, watch, type Ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api'
import { apiErrorMessage, isValidDomain } from '../utils'
import type { DNSAccount, DNSResolveResult, DNSRoute, TaskFormState } from '../types'

export type DNSResolveStatus = 'idle' | 'resolving' | 'matched' | 'failed'

export interface DNSResolveState {
  status: DNSResolveStatus
  zone: string
  account: string
  message: string
  routes: DNSRoute[]
}

export interface TaskDnsRoutesOptions {
  form: TaskFormState
  dnsAccounts: Ref<DNSAccount[]>
  dialogVisible: Ref<boolean>
  isPrivateCA: Ref<boolean>
  // 域名输入框是否聚焦。输入过程中不提示单行匹配失败，避免尚未写完的域名被误报。
  domainsEditing?: Ref<boolean>
  // 仅用于真实的接口异常；未匹配到绑定属于正常业务结果，通过 dnsResolve.message 展示。
  onError?: (message: string, error: unknown) => void
}

const DNS_RESOLVE_DEBOUNCE_MS = 450

export function useTaskDnsRoutes(options: TaskDnsRoutesOptions) {
  const { form, dnsAccounts, dialogVisible, isPrivateCA, domainsEditing } = options
  const { t } = useI18n()

  const dnsResolve = reactive<DNSResolveState>({
    status: 'idle',
    zone: '',
    account: '',
    message: '',
    routes: []
  })
  // 自动解析结果中的去重账户，用于区分「多域名同账户」与真正的跨账户签发。
  const dnsResolvedAccounts = computed(() => [...new Set(dnsResolve.routes.map((route) => route.dns_account_id))])
  const dnsResolveEnabled = ref(false)
  // 只清理本功能自动选中的账户；默认值或用户手动选择在匹配失败时保留。
  const dnsAutoApplied = ref(false)
  // 手动选择后，保存时不再用自动匹配结果覆盖。
  const dnsManualSelected = ref(false)
  let dnsResolveTimer: ReturnType<typeof setTimeout> | null = null
  let dnsResolveSeq = 0

  function resetDNSResolve(): void {
    if (dnsResolveTimer) {
      clearTimeout(dnsResolveTimer)
      dnsResolveTimer = null
    }
    dnsResolveSeq += 1
    dnsResolve.status = 'idle'
    dnsResolve.zone = ''
    dnsResolve.account = ''
    dnsResolve.message = ''
    dnsResolve.routes = []
  }

  // 用户手动选择账户时取消在途匹配，避免异步结果把选择改回去。
  // 选择 0 表示自动按域名绑定解析，允许一张证书使用多个账户。
  function onDNSAccountChange(value: number | null): void {
    form.dns_routes = []
    dnsAutoApplied.value = false
    if (!value) {
      dnsManualSelected.value = false
      resetDNSResolve()
      scheduleDNSResolve()
      return
    }
    dnsManualSelected.value = true
    resetDNSResolve()
  }

  function dnsAccountName(id?: number): string {
    if (!id) return ''
    return dnsAccounts.value.find((item) => item.id === id)?.name || t('common.unknown')
  }

  // 编辑已有任务时恢复保存的路由快照，多账户场景标记为手动选择，
  // 避免打开弹窗后被当前绑定静默覆盖。
  function loadSavedRoutes(routes: DNSRoute[]): void {
    if (!routes.length) return
    dnsResolve.status = 'matched'
    dnsResolve.routes = routes
    dnsResolve.zone =
      routes
        .map((route) => route.zone)
        .filter(Boolean)
        .sort((a, b) => (b || '').length - (a || '').length)[0] || ''
    dnsResolve.account = routes.length === 1 ? dnsAccountName(routes[0].dns_account_id) : ''
    dnsManualSelected.value = routes.length > 1
  }

  function usesHTTP01Challenge(): boolean {
    return form.flow_mode === 'target_http01' || form.target_flow?.challenge === 'http01'
  }

  function scheduleDNSResolve(): void {
    if (
      !dialogVisible.value ||
      form.flow_mode !== 'standard' ||
      usesHTTP01Challenge() ||
      isPrivateCA.value ||
      !dnsAccounts.value.length
    ) {
      resetDNSResolve()
      return
    }
    if (dnsManualSelected.value) {
      // 保留编辑多账户任务时已有的路由快照；手动切换账户时状态已被清空。
      if (dnsResolve.status !== 'matched') resetDNSResolve()
      return
    }
    // 逐行拆分并只保留格式合法的域名，尚未写完的行不参与解析预览。
    const domains = String(form.domainsText || '')
      .split(/[\s,;]+/)
      .map((item) => item.trim())
      .filter((item) => item && isValidDomain(item))
    if (!domains.length || domains.length > 100) {
      resetDNSResolve()
      return
    }
    dnsResolveSeq += 1
    const seq = dnsResolveSeq
    if (dnsResolveTimer) clearTimeout(dnsResolveTimer)
    dnsResolve.status = 'resolving'
    dnsResolve.zone = ''
    dnsResolve.account = ''
    dnsResolve.message = ''
    dnsResolve.routes = []
    dnsResolveTimer = setTimeout(() => {
      dnsResolveTimer = null
      void resolveDNSAccount(domains, seq)
    }, DNS_RESOLVE_DEBOUNCE_MS)
  }

  // 与 CSR 创建共用同一套最长后缀匹配规则，只读预览不会发起出站请求。
  async function resolveDNSAccount(
    domains: string[],
    seq: number,
    opts?: { quietOnEdit?: boolean }
  ): Promise<void> {
    try {
      const result = await api.post<DNSResolveResult>('/dns-accounts/resolve', { domains })
      if (seq !== dnsResolveSeq || !result) return
      const routes = (result.routes || []).filter((route) => route.dns_account_id > 0)
      const accountIDs = result.account_ids?.length
        ? result.account_ids
        : [...new Set(routes.map((route) => route.dns_account_id))]
      const knownAccounts = new Set(dnsAccounts.value.map((item) => item.id))
      if (!accountIDs.length || accountIDs.some((id) => !knownAccounts.has(id))) {
        if (opts?.quietOnEdit !== false && domainsEditing?.value) {
          dnsResolve.status = 'resolving'
          dnsResolve.message = ''
          return
        }
        dnsResolve.status = 'failed'
        dnsResolve.message = t('tasks.dnsAutoFailed')
        return
      }
      form.dns_routes = routes
      form.dns_account_id = accountIDs.length === 1 ? accountIDs[0] : 0
      dnsAutoApplied.value = true
      dnsManualSelected.value = false
      dnsResolve.status = 'matched'
      dnsResolve.zone = result.zone || ''
      dnsResolve.account = result.account_name || ''
      dnsResolve.routes = routes
      dnsResolve.message = ''
    } catch (error: unknown) {
      if (seq !== dnsResolveSeq) return
      const data = error instanceof Error && 'data' in error ? (error as { data?: unknown }).data : undefined
      const code =
        data && typeof data === 'object' && 'code' in data ? String((data as { code?: unknown }).code || '') : ''
      if (opts?.quietOnEdit !== false && domainsEditing?.value) {
        // 输入过程中尚未写完的行可能暂时无法匹配，先保持加载态，等结束输入后再提示。
        dnsResolve.status = 'resolving'
        dnsResolve.message = ''
        return
      }
      dnsResolve.status = 'failed'
      dnsResolve.message = apiErrorMessage(error, t('tasks.dnsAutoFailed'))
      if (
        dnsAutoApplied.value &&
        (code === 'service.csr.dns_account_unresolved' || code === 'service.csr.dns_account_ambiguous')
      ) {
        form.dns_account_id = null
        form.dns_routes = []
        dnsAutoApplied.value = false
      }
      options.onError?.(dnsResolve.message, error)
    }
  }

  // 保存前把尚未完成的匹配立即跑完，避免用户在防抖窗口内直接提交时用到默认账户。
  async function ensureDNSAccountForSave(domains: string[]): Promise<void> {
    if (form.flow_mode !== 'standard' || usesHTTP01Challenge() || isPrivateCA.value) return
    if (!domains.length || !dnsAccounts.value.length || dnsManualSelected.value) return
    if (dnsResolve.status === 'matched' || dnsResolve.status === 'failed') return
    if (dnsResolveTimer) {
      clearTimeout(dnsResolveTimer)
      dnsResolveTimer = null
    }
    dnsResolveSeq += 1
    const seq = dnsResolveSeq
    dnsResolve.status = 'resolving'
    dnsResolve.zone = ''
    dnsResolve.account = ''
    dnsResolve.message = ''
    await resolveDNSAccount(domains, seq, { quietOnEdit: false })
  }

  watch(
    () => [form.domainsText, form.flow_mode, isPrivateCA.value] as const,
    () => {
      if (dnsResolveEnabled.value) scheduleDNSResolve()
    }
  )

  watch(dialogVisible, (open) => {
    if (!open) {
      dnsResolveEnabled.value = false
      resetDNSResolve()
    }
  })

  // 输入结束时补一次校验：输入期间被静默的失败结果在这里重新提示。
  if (domainsEditing) {
    watch(domainsEditing, (editing) => {
      if (!editing && dnsResolveEnabled.value && dnsResolve.status === 'resolving') scheduleDNSResolve()
    })
  }

  return {
    dnsResolve,
    dnsResolvedAccounts,
    dnsResolveEnabled,
    dnsAutoApplied,
    dnsManualSelected,
    resetDNSResolve,
    onDNSAccountChange,
    dnsAccountName,
    loadSavedRoutes,
    scheduleDNSResolve,
    ensureDNSAccountForSave
  }
}
