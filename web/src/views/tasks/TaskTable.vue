<template>
  <div class="k-card task-list table-fill" style="padding: 0; overflow: hidden">
    <div class="filter-row">
      <el-radio-group v-model="flowFilter" size="default">
        <el-radio-button value="all">{{ t('tasks.flowAll', { count: tasks.length }) }}</el-radio-button>
        <el-radio-button value="standard">{{ t('tasks.flowStandardCount', { count: flowCounts.standard }) }}</el-radio-button>
        <el-radio-button value="target_beta">{{ t('tasks.flowBetaCount', { count: flowCounts.beta }) }}</el-radio-button>
        <el-radio-button value="target_http01">{{ t('tasks.flowHTTP01Count', { count: flowCounts.http01 }) }}</el-radio-button>
      </el-radio-group>
    </div>
    <div class="table-scroll">
      <el-table
        ref="tableRef"
        :data="filteredTasks"
        row-key="id"
        v-loading="loading"
        height="100%"
        style="width: 100%"
        @selection-change="onSelectionChange"
      >
        <el-table-column type="selection" width="48" fixed="left" :reserve-selection="true" />
        <el-table-column min-width="230" :label="t('tasks.task')">
          <template #default="{ row }">
            <div class="domain-cell">
              <span class="domain-main">{{ row.name }}</span>
              <span class="domain-sub">
                <el-tag v-if="isTargetFlow(row)" size="small" type="primary" effect="plain">{{ flowLabel(row) }}</el-tag>
                <span v-else class="muted">{{ shortDomains(row.domains, 3) }}</span>
              </span>
            </div>
          </template>
        </el-table-column>
        <el-table-column width="140" :label="t('tasks.challenge')">
          <template #default="{ row }">
            <span class="tag-soft" :class="isHTTP01Row(row) ? 'tag-green' : 'tag-blue'">{{ isHTTP01Row(row) ? 'HTTP-01' : 'DNS-01' }}</span>
          </template>
        </el-table-column>
        <el-table-column width="140" :label="t('tasks.ca')">
          <template #default="{ row }">
            <span class="tag-soft tag-gray">{{ taskCALabel(row) }}</span>
          </template>
        </el-table-column>
        <el-table-column width="190" :label="t('tasks.pipeline')">
          <template #default="{ row }">
            <div class="pipeline-summary">
              <span class="pipeline-summary-text">{{ pipelineSummary(row) }}</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column width="120" :label="t('tasks.status')">
          <template #default="{ row }">
            <el-tooltip :content="row.message || t('tasks.noExecutionInfo')" placement="top" :disabled="!row.message">
              <el-tag :type="taskState(row.status).type" effect="light" round size="small">{{ taskState(row.status).label }}</el-tag>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column width="190" :label="t('tasks.execTime')">
          <template #default="{ row }">
            <div class="domain-cell">
              <span class="domain-sub">{{ t('tasks.lastRun', { value: row.last_run_at ? fromNow(row.last_run_at) : t('tasks.neverRun') }) }}</span>
              <span class="domain-sub">{{ t('tasks.nextRun', { value: row.next_run_at ? formatDate(row.next_run_at) : t('tasks.notScheduled') }) }}</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column width="240" :label="t('common.actions')" fixed="right">
          <template #default="{ row }">
            <el-button text type="primary" size="small" :loading="row.status === 'running'" @click="emit('run', row)">{{ t('tasks.run') }}</el-button>
            <el-button v-if="row.status === 'running' || row.status === 'rate_limited'" text type="danger" size="small" @click="emit('stop', row)">{{ t('tasks.stop') }}</el-button>
            <el-button v-if="row.status === 'waiting_dns'" text type="warning" size="small" @click="emit('logs', row)">{{ t('tasks.zotrusOpen') }}</el-button>
            <el-button text size="small" @click="emit('logs', row)">{{ t('tasks.logs') }}</el-button>
            <el-dropdown trigger="click" @command="(cmd: string) => emit('more', cmd, row)">
              <el-button text size="small">{{ t('tasks.more') }}<el-icon class="el-icon--right"><ArrowDown /></el-icon></el-button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item command="edit">{{ t('tasks.editTask') }}</el-dropdown-item>
                  <el-dropdown-item command="forceRun">{{ t('tasks.forceRun') }}</el-dropdown-item>
                  <el-dropdown-item v-if="row.status === 'running' || row.status === 'rate_limited'" command="stop">{{ t('tasks.stop') }}</el-dropdown-item>
                  <el-dropdown-item command="toggle">{{ row.enabled ? t('tasks.pauseAutoRenew') : t('tasks.enableAutoRenew') }}</el-dropdown-item>
                  <el-dropdown-item command="delete" divided>{{ t('tasks.deleteTask') }}</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
          </template>
        </el-table-column>
        <template #empty>
          <div style="padding: 40px 0; color: #94a3b8">
            <el-icon size="30"><Promotion /></el-icon>
            <p>{{ t('tasks.empty') }}</p>
          </div>
        </template>
      </el-table>
    </div>
    <div class="batch-foot" :class="{ 'is-selecting': showBatchBar && selectedTasks.length }">
      <div v-if="showBatchBar && selectedTasks.length" class="batch-bar">
        <div class="batch-actions">
          <el-button
            size="small"
            type="primary"
            plain
            :icon="VideoPlay"
            :loading="batchRunning"
            :title="t('tasks.batchRun')"
            @click="emit('batch-run', selectedIds)"
          >
            <span class="task-batch-label">{{ t('tasks.batchRun') }}</span>
          </el-button>
          <el-button
            size="small"
            type="danger"
            plain
            :icon="CircleClose"
            :loading="batchStopping"
            :title="t('tasks.batchStop')"
            @click="emit('batch-stop', selectedIds)"
          >
            <span class="task-batch-label">{{ t('tasks.batchStop') }}</span>
          </el-button>
          <el-button
            size="small"
            :icon="VideoPause"
            :loading="batchToggling"
            :title="t('tasks.batchPause')"
            @click="emit('batch-enabled', selectedIds, false)"
          >
            <span class="task-batch-label">{{ t('tasks.batchPause') }}</span>
          </el-button>
          <el-button
            size="small"
            :icon="VideoPlay"
            :loading="batchToggling"
            :title="t('tasks.batchEnable')"
            @click="emit('batch-enabled', selectedIds, true)"
          >
            <span class="task-batch-label">{{ t('tasks.batchEnable') }}</span>
          </el-button>
          <el-button size="small" text :icon="Close" :title="t('tasks.clearSelection')" @click="clearSelection">
            <span class="task-batch-label">{{ t('tasks.clearSelection') }}</span>
          </el-button>
        </div>
        <span class="batch-count">{{ t('tasks.selectedCount', { count: selectedTasks.length }) }}</span>
      </div>
      <span v-else class="muted">{{ t('tasks.flowFiltered', { count: filteredTasks.length }) }}</span>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ArrowDown, CircleClose, Close, Promotion, VideoPause, VideoPlay } from '@element-plus/icons-vue'
import { formatDate, fromNow, shortDomains, taskState } from '../../utils'
import type { Meta, Task } from '../../types'

const props = defineProps<{
  tasks: Task[]
  loading: boolean
  meta: Meta | null
  batchRunning: boolean
  batchToggling: boolean
  batchStopping: boolean
}>()

const emit = defineEmits<{
  run: [task: Task]
  stop: [task: Task]
  logs: [task: Task]
  more: [command: string, task: Task]
  'batch-run': [ids: number[]]
  'batch-stop': [ids: number[]]
  'batch-enabled': [ids: number[], enabled: boolean]
}>()

const { t } = useI18n()
const tableRef = ref<{ clearSelection: () => void } | null>(null)
const selectedTasks = ref<Task[]>([])
const flowFilter = ref<'all' | 'standard' | 'target_beta' | 'target_http01'>('all')
const showBatchBar = computed(() => selectedTasks.value.length > 0)
const selectedIds = computed(() => selectedTasks.value.map((task) => task.id))

function isTargetFlow(row: Task): boolean {
  return !!row.flow_mode && row.flow_mode !== 'standard'
}

function isHTTP01Row(row: Task): boolean {
  return row.challenge === 'http01' || row.flow_mode === 'target_http01'
}

function flowLabel(row: Task): string {
  return row.flow_mode === 'target_http01' ? t('tasks.flowTargetHTTP01') : t('tasks.flowTargetBeta')
}

const filteredTasks = computed(() => {
  if (flowFilter.value === 'all') return props.tasks
  return props.tasks.filter((task) => (task.flow_mode || 'standard') === flowFilter.value)
})

const flowCounts = computed(() => {
  let standard = 0
  let beta = 0
  let http01 = 0
  for (const task of props.tasks) {
    if (task.flow_mode === 'target_http01') http01 += 1
    else if (task.flow_mode === 'target_beta') beta += 1
    else standard += 1
  }
  return { standard, beta, http01 }
})

function caPoolLabel(id?: number | null): string {
  if (!id) return ''
  return (props.meta?.ca_pools || []).find((pool) => pool.id === id)?.name || String(id)
}

function caLabel(value?: string): string {
  if (!value) return ''
  const publicCA = (props.meta?.cas || []).find((item) => item.value === value)
  if (publicCA) return publicCA.label
  return (props.meta?.private_cas || []).find((item) => item.value === value)?.label || value
}

function taskCALabel(row: Task): string {
  return row.ca_pool_id ? caPoolLabel(row.ca_pool_id) : caLabel(row.ca)
}

function pipelineSummary(row: Task): string {
  if (isTargetFlow(row)) {
    const summary = row.target_flow_summary
    if (summary && summary.site_count > 0) {
      return t('tasks.betaSummary', { sites: summary.site_count, groups: summary.group_count, certs: summary.cert_count })
    }
    return row.flow_mode === 'target_http01' ? t('tasks.http01SummaryEmpty') : t('tasks.betaSummaryEmpty')
  }
  // 旧任务没有 pipeline 时按顶层字段还原：每个 deploy_id 一个部署节点，
  // 并始终带一个通知节点，与 taskPipelineForRow 的默认结构保持一致。
  const hasPipeline = !!row.pipeline?.length
  const deployCount = hasPipeline
    ? (row.pipeline || []).filter((node) => node.type === 'deploy' && node.enabled).length
    : (row.deploy_ids || []).length
  const notifyCount = hasPipeline
    ? (row.pipeline || []).filter((node) => node.type === 'notify' && node.enabled).length
    : 1
  const parts = [t('tasks.summaryApply')]
  if (deployCount) parts.push(t('tasks.summaryDeploy', { count: deployCount }))
  if (notifyCount) parts.push(t('tasks.summaryNotify'))
  return parts.join(' → ')
}

function onSelectionChange(rows: Task[]): void {
  selectedTasks.value = rows
}

function clearSelection(): void {
  tableRef.value?.clearSelection()
  selectedTasks.value = []
}

watch(flowFilter, () => {
  clearSelection()
})

defineExpose({ clearSelection })
</script>

<style scoped>
/* 表格自带的底边和最后一行边线会与卡片底边形成双线，这里清除 */
.task-list :deep(.el-table__inner-wrapper::before) {
  display: none;
}
.task-list :deep(.el-table__body tr:last-child > td.el-table__cell) {
  border-bottom: 0;
}
/* 操作列按钮保持单行，避免换行导致行高不一致 */
.task-list :deep(.el-table__cell:last-child .cell) {
  white-space: nowrap;
}
.pipeline-summary {
  min-width: 0;
  overflow: hidden;
}
.pipeline-summary-text {
  display: inline-block;
  max-width: 100%;
  font-size: 12px;
  color: #475569;
  background: #f4f7fc;
  border: 1px solid #e8eef7;
  border-radius: 8px;
  padding: 4px 8px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  vertical-align: middle;
}
.filter-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--kp-border);
}
/* 批量操作较多：窄屏隐藏文字只留图标，避免底部操作行换行。 */
@media (max-width: 1360px) {
  .task-batch-label {
    display: none;
  }
}
</style>
