<template>
  <div class="page table-page">
    <div class="page-head">
      <div>
        <h1>{{ t('logs.title') }}</h1>
      </div>
      <el-tabs v-model="tab" class="logs-tabs" @tab-change="onTabChange">
        <el-tab-pane :label="t('logs.tabOperation')" name="operation" />
        <el-tab-pane :label="t('logs.tabSystem')" name="system" />
        <el-tab-pane :label="t('logs.tabNotify')" name="notify" />
      </el-tabs>
    </div>

    <div class="page-actions logs-actions">
      <template v-if="tab === 'operation'">
        <el-select v-model="source" :placeholder="t('logs.allSources')" style="width: 140px" @change="reload">
          <el-option v-for="item in sources" :key="item.value" :label="t(item.label)" :value="item.value" />
        </el-select>
        <el-select v-model="level" :placeholder="t('logs.allLevels')" style="width: 140px" @change="reload">
          <el-option v-for="item in levels" :key="item.value" :label="t(item.label)" :value="item.value" />
        </el-select>
        <!-- 系统日志页签多出一个类型筛选，此处保留等宽空位，切换页签时其余控件不横移。 -->
        <div class="logs-actions-placeholder" aria-hidden="true" />
      </template>
      <template v-else-if="tab === 'system'">
        <el-select v-model="systemLevel" :placeholder="t('systemLogs.allLevels')" style="width: 140px" @change="reload">
          <el-option v-for="item in systemLevels" :key="item.value" :label="t(item.label)" :value="item.value" />
        </el-select>
        <el-select v-model="systemKind" :placeholder="t('systemLogs.allKinds')" style="width: 140px" @change="reload">
          <el-option v-for="item in systemKinds" :key="item.value" :label="t(item.label)" :value="item.value" />
        </el-select>
        <el-select v-model="component" clearable :placeholder="t('systemLogs.allComponents')" style="width: 140px" @change="reload">
          <el-option v-for="item in components" :key="item" :label="componentLabel(item)" :value="item" />
        </el-select>
      </template>
      <template v-else-if="tab === 'notify'">
        <el-select v-model="notifyLevel" :placeholder="t('logs.allLevels')" style="width: 140px" @change="reload">
          <el-option v-for="item in levels" :key="item.value" :label="t(item.label)" :value="item.value" />
        </el-select>
        <!-- 通知日志没有组件与类型筛选，保留等宽空位，使搜索框等控件与其它页签保持同一位置。 -->
        <div class="logs-actions-placeholder" aria-hidden="true" />
        <div class="logs-actions-placeholder" aria-hidden="true" />
      </template>
      <el-input
        v-model="activeQuery"
        clearable
        maxlength="100"
        :placeholder="searchPlaceholder"
        style="width: 210px"
        @keyup.enter="reload"
        @clear="reload"
      >
        <template #suffix>
          <el-icon class="log-search" @click="reload"><Search /></el-icon>
        </template>
      </el-input>
      <el-switch v-model="autoRefresh" :active-text="t('logs.autoRefresh')" />
      <el-date-picker
        v-model="activeRange"
        type="daterange"
        unlink-panels
        range-separator="-"
        style="width: 240px"
        @change="reload"
      />
      <el-dropdown trigger="click" @command="exportLogs">
        <el-button :icon="Download" :loading="exporting" :title="t('logs.exportHint')">
          {{ exporting ? t('logs.exporting') : t('logs.export') }}
          <el-icon class="el-icon--right"><ArrowDown /></el-icon>
        </el-button>
        <template #dropdown>
          <el-dropdown-menu>
            <el-dropdown-item command="csv">{{ t('logs.exportCsv') }}</el-dropdown-item>
            <el-dropdown-item command="json">{{ t('logs.exportJson') }}</el-dropdown-item>
          </el-dropdown-menu>
        </template>
      </el-dropdown>
      <el-button :icon="Refresh" circle @click="load()" />
      <el-button
        v-if="tab !== 'notify'"
        type="danger"
        plain
        :icon="Delete"
        :loading="clearing"
        @click="clearAll"
      >
        {{ t(tab === 'operation' ? 'logs.clear' : 'systemLogs.clear') }}
      </el-button>
      <!-- 通知日志不支持清空，用隐藏按钮占位，避免切换页签时刷新按钮等横移。 -->
      <el-button v-else class="logs-actions-placeholder-btn" type="danger" plain :icon="Delete" disabled aria-hidden="true">
        {{ t('logs.clear') }}
      </el-button>
    </div>

    <el-alert
      v-if="tab === 'system' && !enabled"
      :title="t('systemLogs.disabled')"
      type="warning"
      :closable="false"
      show-icon
      style="margin-bottom: 12px"
    />

    <div class="k-card table-fill" style="padding: 0; overflow: hidden">
      <div class="table-scroll">
        <el-table :data="items" v-loading="loading" row-key="id" height="100%" style="width: 100%">
          <el-table-column v-if="tab === 'system'" type="expand" width="48">
            <template #default="{ row }">
              <div class="system-log-fields">
                <template v-if="fieldEntries(row).length">
                  <div v-for="[key, value] in fieldEntries(row)" :key="key" class="system-log-field">
                    <span class="system-log-key mono">{{ key }}</span>
                    <pre class="system-log-value">{{ formatValue(value) }}</pre>
                  </div>
                </template>
                <span v-else class="muted">{{ t('systemLogs.noDetails') }}</span>
              </div>
            </template>
          </el-table-column>
          <!-- 操作日志没有展开列，占位 48px 保证切换页签时其余列不横移。 -->
          <el-table-column v-else width="48" />
          <el-table-column width="110" :label="t('logs.level')">
            <template #default="{ row }">
              <span class="tag-soft" :class="levelClass(row.level)">{{ t(levelKey(row.level)) }}</span>
            </template>
          </el-table-column>
          <el-table-column v-if="tab === 'operation'" width="130" :label="t('logs.source')">
            <template #default="{ row }">
              <span class="muted">{{ sourceLabel(row.source) }}</span>
            </template>
          </el-table-column>
          <el-table-column v-else-if="tab === 'system'" width="130" :label="t('systemLogs.component')">
            <template #default="{ row }">
              <span class="muted">{{ componentLabel(row.component) }}</span>
            </template>
          </el-table-column>
          <!-- 通知日志来源固定为 notify，不重复显示来源列，保留等宽占位避免列横移。 -->
          <el-table-column v-else width="130" />
          <!-- 系统日志显示记录类型，操作日志显示操作者，通知日志保留等宽占位避免列横移。 -->
          <el-table-column v-if="tab === 'system'" width="110" :label="t('systemLogs.kind')">
            <template #default="{ row }">
              <span v-if="row.kind" class="tag-soft" :class="kindClass(row.kind)">{{ t(kindKey(row.kind)) }}</span>
              <span v-else class="muted">-</span>
            </template>
          </el-table-column>
          <el-table-column v-else-if="tab === 'operation'" width="110" :label="t('logs.actor')">
            <template #default="{ row }">
              <span class="muted mono">{{ actorLabel(row.actor_id) }}</span>
            </template>
          </el-table-column>
          <el-table-column v-else width="110" />
          <el-table-column
            v-if="tab === 'operation'"
            width="150"
            show-overflow-tooltip
            :label="t('logs.ip')"
          >
            <template #default="{ row }">
              <span class="muted mono">{{ row.ip || '-' }}</span>
            </template>
          </el-table-column>
          <!-- 通知日志属于服务端投递记录，系统日志没有客户端 IP，保留等宽占位避免列横移。 -->
          <el-table-column v-else width="150" />
          <el-table-column v-if="tab === 'operation'" width="100" :label="t('logs.result')">
            <template #default="{ row }">
              <span v-if="row.result" class="tag-soft" :class="resultClass(row.result)">{{ resultLabel(row.result) }}</span>
              <span v-else class="muted">-</span>
            </template>
          </el-table-column>
          <!-- 系统日志与通知日志没有执行结果，保留等宽占位避免列横移。 -->
          <el-table-column v-else width="100" />
          <el-table-column
            min-width="380"
            :label="tab === 'system' ? t('systemLogs.message') : t('logs.content')"
          >
            <template #default="{ row }">
              <span class="log-message">{{ row.message }}</span>
            </template>
          </el-table-column>
          <el-table-column width="150" align="right" show-overflow-tooltip :label="t('logs.time')">
            <template #default="{ row }">
              <span class="muted">{{ formatDate(row.created_at) }}</span>
            </template>
          </el-table-column>
          <template #empty>
            <div style="padding: 40px 0; color: #94a3b8">
              {{
                tab === 'operation'
                  ? t('logs.empty')
                  : tab === 'system'
                    ? t('systemLogs.empty')
                    : t('logs.notifyEmpty')
              }}
            </div>
          </template>
        </el-table>
      </div>
      <div class="flex-between logs-foot">
        <span class="muted">
          {{ t('logs.total', { total }) }}
        </span>
        <div class="logs-foot-actions">
          <el-pagination
            v-model:current-page="page"
            :page-size="size"
            :total="total"
            layout="prev, pager, next"
            background
            @current-change="load()"
          />
          <PageSizeSelect v-model="size" @change="onSizeChange" />
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { ArrowDown, Delete, Download, Refresh, Search } from '@element-plus/icons-vue'
import { api, downloadFile } from '../api'
import PageSizeSelect from '../components/PageSizeSelect.vue'
import { usePageSize } from '../pageSize'
import { apiErrorMessage, formatDate } from '../utils'
import type { LogPage, SystemLogPage } from '../types'

interface LogRow {
  id: number
  level: string
  message: string
  created_at: string
  source?: string
  component?: string
  ip?: string
  fields?: Record<string, unknown> | null
  category?: string
  kind?: string
  actor_type?: string
  actor_id?: number
  action?: string
  result?: string
  trace_id?: string
  ref_type?: string
  ref_id?: number
}

const route = useRoute()
const { t } = useI18n()
const tab = ref(route.meta.logTab === 'system' ? 'system' : route.meta.logTab === 'notify' ? 'notify' : 'operation')
const loading = ref(false)
const clearing = ref(false)
const exporting = ref(false)
const items = ref<LogRow[]>([])
const total = ref(0)
const page = ref(1)
const size = usePageSize('logs', 50)

// 操作日志筛选
const source = ref('')
const level = ref('')
const operationQuery = ref('')
const operationRange = ref<[Date, Date] | null>(null)

// 系统日志筛选
const systemLevel = ref('')
const systemKind = ref('')
const component = ref('')
const systemQuery = ref('')
const systemRange = ref<[Date, Date] | null>(null)
const components = ref<string[]>([])
const enabled = ref(true)
const autoRefresh = ref(true)

// 通知日志复用操作日志中 source=notify 的记录，独立保存筛选状态。
const notifyLevel = ref('')
const notifyQuery = ref('')
const notifyRange = ref<[Date, Date] | null>(null)

let timer: ReturnType<typeof setInterval> | null = null
let loadSeq = 0

const sources = [
  { value: '', label: 'logs.allSources' },
  { value: 'task', label: 'logs.sourceTask' },
  { value: 'deploy', label: 'logs.sourceDeploy' },
  { value: 'monitor', label: 'logs.sourceMonitor' },
  { value: 'auth', label: 'logs.sourceAuth' },
  { value: 'dns', label: 'logs.sourceDns' },
  { value: 'ca', label: 'logs.sourceCA' },
  { value: 'settings', label: 'logs.sourceSettings' },
  { value: 'notify', label: 'logs.sourceNotify' },
  { value: 'system', label: 'logs.sourceSystem' },
  { value: 'cert', label: 'logs.sourceCert' },
  { value: 'csr', label: 'logs.sourceCSR' }
]

const levels = [
  { value: '', label: 'logs.allLevels' },
  { value: 'info', label: 'logs.info' },
  { value: 'success', label: 'logs.success' },
  { value: 'warning', label: 'logs.warning' },
  { value: 'error', label: 'logs.error' }
]

const systemLevels = [
  { value: '', label: 'systemLogs.allLevels' },
  { value: 'debug', label: 'systemLogs.levelDebug' },
  { value: 'info', label: 'systemLogs.levelInfo' },
  { value: 'success', label: 'logs.success' },
  { value: 'warn', label: 'systemLogs.levelWarn' },
  { value: 'error', label: 'systemLogs.levelError' }
]

// 系统日志的 kind 区分执行记录与进程日志，空值表示不筛选。
const systemKinds = [
  { value: '', label: 'systemLogs.allKinds' },
  { value: 'execution', label: 'systemLogs.kindExecution' },
  { value: 'process', label: 'systemLogs.kindProcess' }
]

const kindKeys: Record<string, string> = {
  execution: 'systemLogs.kindExecution',
  process: 'systemLogs.kindProcess'
}

const componentKeys: Record<string, string> = {
  app: 'systemLogs.componentApp',
  main: 'systemLogs.componentMain',
  http: 'systemLogs.componentHTTP',
  service: 'systemLogs.componentService',
  acme: 'systemLogs.componentACME',
  acmeclient: 'systemLogs.componentACMEClient',
  task: 'logs.sourceTask',
  deploy: 'logs.sourceDeploy',
  monitor: 'logs.sourceMonitor',
  notify: 'logs.sourceNotify'
}

const activeRange = computed({
  get: () => {
    if (tab.value === 'operation') return operationRange.value
    if (tab.value === 'notify') return notifyRange.value
    return systemRange.value
  },
  set: (value: [Date, Date] | null) => {
    if (tab.value === 'operation') {
      operationRange.value = value
    } else if (tab.value === 'notify') {
      notifyRange.value = value
    } else {
      systemRange.value = value
    }
  }
})

// 关键字搜索各页签共用控件，但各自保留筛选状态。
const activeQuery = computed({
  get: () => {
    if (tab.value === 'operation') return operationQuery.value
    if (tab.value === 'notify') return notifyQuery.value
    return systemQuery.value
  },
  set: (value: string) => {
    if (tab.value === 'operation') {
      operationQuery.value = value
    } else if (tab.value === 'notify') {
      notifyQuery.value = value
    } else {
      systemQuery.value = value
    }
  }
})

const searchPlaceholder = computed(() => {
  if (tab.value === 'operation') return t('logs.searchPlaceholder')
  if (tab.value === 'notify') return t('logs.notifySearchPlaceholder')
  return t('systemLogs.searchPlaceholder')
})

function sourceLabel(value?: string): string {
  if (!value) return ''
  const item = sources.find((entry) => entry.value === value)
  return item ? t(item.label) : value
}

function componentLabel(value?: string): string {
  if (!value) return ''
  const key = componentKeys[value]
  return key ? t(key) : value
}

function levelKey(value: string): string {
  const map: Record<string, string> = {
    debug: 'systemLogs.levelDebug',
    info: 'logs.info',
    success: 'logs.success',
    warning: 'logs.warning',
    warn: 'logs.warning',
    error: 'logs.error'
  }
  return map[value] || 'logs.info'
}

function levelClass(value: string): string {
  const map: Record<string, string> = {
    debug: 'tag-gray',
    info: 'tag-blue',
    success: 'tag-green',
    warning: 'tag-amber',
    warn: 'tag-amber',
    error: 'tag-red'
  }
  return map[value] || 'tag-gray'
}

function kindKey(value: string): string {
  return kindKeys[value] || value
}

function kindClass(value: string): string {
  const map: Record<string, string> = {
    execution: 'tag-blue',
    process: 'tag-gray'
  }
  return map[value] || 'tag-gray'
}

function actorLabel(actorId?: number): string {
  if (!actorId || actorId <= 0) return '-'
  return `#${actorId}`
}

function resultLabel(value: string): string {
  const map: Record<string, string> = {
    success: 'logs.resultSuccess',
    failure: 'logs.resultFailure'
  }
  const key = map[value]
  return key ? t(key) : value
}

function resultClass(value: string): string {
  const map: Record<string, string> = {
    success: 'tag-green',
    failure: 'tag-red'
  }
  return map[value] || 'tag-gray'
}

// 列表与导出共用同一组筛选条件，避免“看到的”和“导出的”不一致。
function filterParams(): Record<string, string> {
  const params: Record<string, string> = {}
  const range = activeRange.value
  if (range && range.length === 2) {
    const [start, end] = range
    params.from = start.toISOString()
    // 结束日期按本地整天处理，to 为次日零点，后端使用左闭右开区间。
    const next = new Date(end.getFullYear(), end.getMonth(), end.getDate() + 1)
    params.to = next.toISOString()
  }
  if (tab.value === 'operation') {
    if (source.value) params.source = source.value
    if (level.value) params.level = level.value
  } else if (tab.value === 'notify') {
    // 通知投递属于系统执行记录，通知日志是 component=notify 的固定视图。
    params.component = 'notify'
    params.kind = 'execution'
    if (notifyLevel.value) params.level = notifyLevel.value
  } else {
    if (systemLevel.value) params.level = systemLevel.value
    if (systemKind.value) params.kind = systemKind.value
    if (component.value) params.component = component.value
  }
  if (activeQuery.value.trim()) params.q = activeQuery.value.trim()
  return params
}

async function load(silent = false): Promise<void> {
  const seq = ++loadSeq
  if (!silent) loading.value = true
  try {
    if (tab.value === 'operation') {
      const data = await api.get<LogPage>('/logs', { page: page.value, size: size.value, ...filterParams() })
      if (seq !== loadSeq) return
      items.value = data.items || []
      total.value = data.total || 0
    } else {
      const data = await api.get<SystemLogPage>('/system-logs', {
        page: page.value,
        size: size.value,
        ...filterParams()
      })
      if (seq !== loadSeq) return
      items.value = data.items || []
      total.value = data.total || 0
      components.value = data.components || []
      enabled.value = data.enabled !== false
    }
  } catch (error: unknown) {
    if (seq === loadSeq && !silent) ElMessage.error(apiErrorMessage(error))
  } finally {
    if (seq === loadSeq && !silent) loading.value = false
  }
}

function reload(): void {
  page.value = 1
  load()
}

// 切换每页条数后回到第一页，避免停留在超出新页数的位置。
function onSizeChange(): void {
  page.value = 1
  load()
}

function onTabChange(): void {
  void switchTab()
}

// 切页签时只重新拉取数据，加载动画交给表格的 v-loading，不做位移/淡出动画。
async function switchTab(): Promise<void> {
  page.value = 1
  await load()
}

function fileStamp(): string {
  const now = new Date()
  const pad = (value: number) => String(value).padStart(2, '0')
  return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`
}

async function exportLogs(format: string): Promise<void> {
  if (exporting.value) return
  if (total.value === 0) {
    ElMessage.warning(
      tab.value === 'operation'
        ? t('logs.exportEmpty')
        : tab.value === 'notify'
          ? t('logs.notifyExportEmpty')
          : t('systemLogs.exportEmpty')
    )
    return
  }
  exporting.value = true
  try {
    const params = new URLSearchParams(filterParams())
    params.set('format', format)
    const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone
    if (timezone) params.set('tz', timezone)
    const isSystem = tab.value !== 'operation'
    const endpoint = isSystem ? '/system-logs/export' : '/logs/export'
    const prefix = isSystem
      ? 'lactssl-system-logs'
      : tab.value === 'notify'
        ? 'lactssl-notify-logs'
        : 'lactssl-logs'
    await downloadFile(`${endpoint}?${params.toString()}`, `${prefix}-${fileStamp()}.${format}`)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    exporting.value = false
  }
}

function fieldEntries(row: LogRow): Array<[string, unknown]> {
  return Object.entries(row.fields || {}).sort(([left], [right]) => left.localeCompare(right))
}

function formatValue(value: unknown): string {
  if (value === null || value === undefined) return '-'
  if (typeof value === 'object') return JSON.stringify(value, null, 2)
  return String(value)
}

async function clearAll(): Promise<void> {
  const isOperation = tab.value === 'operation'
  try {
    await ElMessageBox.confirm(
      t(isOperation ? 'logs.clearConfirm' : 'systemLogs.clearConfirm'),
      t(isOperation ? 'logs.clearTitle' : 'systemLogs.clearTitle'),
      {
        confirmButtonText: t(isOperation ? 'logs.clear' : 'systemLogs.clear'),
        cancelButtonText: t('common.cancel'),
        type: 'warning'
      }
    )
  } catch (_) {
    return
  }
  clearing.value = true
  try {
    const data = await api.delete<{ deleted: number }>(isOperation ? '/logs' : '/system-logs')
    ElMessage.success(
      t(isOperation ? 'logs.cleared' : 'systemLogs.cleared', { count: data?.deleted || 0 })
    )
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    clearing.value = false
  }
}

function setupTimer(): void {
  if (timer) clearInterval(timer)
  timer = null
  if (!autoRefresh.value) return
  const interval = tab.value === 'system' ? 15000 : 30000
  timer = setInterval(() => {
    // 页面不可见时暂停刷新，避免后台标签页持续请求。
    if (document.visibilityState === 'visible') load(true)
  }, interval)
}

watch([autoRefresh, tab], setupTimer)

onMounted(() => {
  load()
  setupTimer()
})

onUnmounted(() => {
  if (timer) clearInterval(timer)
})
</script>

<style scoped>
.logs-tabs {
  margin-top: 0;
}

.logs-tabs :deep(.el-tabs__header) {
  margin: 0;
}

/* 页签与其它页面 .page-actions 的按钮保持同一高度和基线，避免切换页面时纵向错位。 */
.logs-tabs :deep(.el-tabs__item) {
  height: 32px;
  line-height: 32px;
}

.logs-actions {
  justify-content: flex-end;
  margin-bottom: 14px;
}

/* 页签间控件数量不同时用空位补齐，切换页签时工具栏不横移。 */
.logs-actions-placeholder {
  width: 140px;
  height: 32px;
  flex: 0 0 auto;
  pointer-events: none;
}

.logs-actions-placeholder-btn {
  visibility: hidden;
  pointer-events: none;
}

.logs-foot-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.log-message {
  line-height: 1.7;
  word-break: break-word;
}

.system-log-fields {
  padding: 4px 16px 12px 48px;
}

.system-log-field {
  display: grid;
  grid-template-columns: 180px minmax(0, 1fr);
  gap: 12px;
  padding: 6px 0;
  border-bottom: 1px dashed #e2e8f0;
}

.system-log-field:last-child {
  border-bottom: none;
}

.system-log-key {
  color: #64748b;
  font-size: 12px;
  word-break: break-all;
}

.system-log-value {
  margin: 0;
  color: #334155;
  font-size: 12px;
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-word;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}

.log-search {
  cursor: pointer;
  color: #94a3b8;
}

.log-search:hover {
  color: #2563eb;
}

/* 卡片内边距已取消，表格贴边显示，底部统计与分页单独补回留白 */
.logs-foot {
  flex-wrap: wrap;
  gap: 8px 12px;
  padding: 12px 16px 16px;
}

@media (max-width: 720px) {
  .system-log-fields {
    padding-left: 16px;
  }

  .system-log-field {
    grid-template-columns: 1fr;
    gap: 2px;
  }
}
</style>
