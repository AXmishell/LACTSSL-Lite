<template>
  <div class="page table-page">
    <div class="page-head">
      <div>
        <h1>{{ t('tasks.title') }}</h1>
      </div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle @click="loadAll" />
        <el-button type="primary" :icon="Plus" @click="openCreate">{{ t('tasks.newTask') }}</el-button>
      </div>
    </div>

    <TaskTable
      ref="tableRef"
      :tasks="tasks"
      :loading="loading"
      :meta="meta"
      :batch-running="batchRunning"
      :batch-toggling="batchToggling"
      :batch-stopping="batchStopping"
      @run="runTask"
      @stop="stopTask"
      @logs="openLogs"
      @more="handleMore"
      @batch-run="batchRun"
      @batch-stop="batchStop"
      @batch-enabled="batchSetEnabled"
    />

    <!-- 新建/编辑：任务流程编辑器 -->
    <TaskEditor
      ref="editorRef"
      :meta="meta"
      :dns-accounts="dnsAccounts"
      :deploy-accounts="deployAccounts"
      @saved="onTaskSaved"
    />

    <!-- 任务日志与零信验证 -->
    <ZotrusPanel ref="panelRef" :tasks="tasks" @changed="onPanelChanged" />
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Refresh } from '@element-plus/icons-vue'
import { api } from '../api'
import { loadMeta } from '../store'
import { apiErrorMessage } from '../utils'
import { buildTaskRowPayload } from '../composables/useTaskPayload'
import { useTaskPolling, hasRunningTasks } from '../composables/useTaskPolling'
import TaskTable from './tasks/TaskTable.vue'
import TaskEditor from './tasks/TaskEditor.vue'
import ZotrusPanel from './tasks/ZotrusPanel.vue'
import type {
  DNSAccount,
  DeployAccount,
  MessageResult,
  Meta,
  Task,
  TaskBatchResult
} from '../types'

const { t } = useI18n()
const loading = ref(false)
const tasks = ref<Task[]>([])
const dnsAccounts = ref<DNSAccount[]>([])
const deployAccounts = ref<DeployAccount[]>([])
const meta = ref<Meta | null>(null)
const batchRunning = ref(false)
const batchToggling = ref(false)
const batchStopping = ref(false)
const tableRef = ref<{ clearSelection: () => void } | null>(null)
const editorRef = ref<{ openCreate: () => Promise<void>; openEdit: (row: Task) => Promise<void> } | null>(null)
const panelRef = ref<{ open: (row: Task) => Promise<void> } | null>(null)

const { start: startTaskPolling } = useTaskPolling({ tasks })

async function loadAll(): Promise<void> {
  loading.value = true
  try {
    const [taskList, dnsList, deployList, metaData] = await Promise.all([
      api.get<Task[]>('/tasks'),
      api.get<DNSAccount[]>('/dns-accounts'),
      api.get<DeployAccount[]>('/deploy-accounts'),
      loadMeta(true)
    ])
    tasks.value = taskList || []
    dnsAccounts.value = dnsList || []
    deployAccounts.value = deployList || []
    meta.value = metaData
    if (hasRunningTasks(tasks.value)) startTaskPolling()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
    console.warn('failed to load tasks', error)
  } finally {
    loading.value = false
  }
}

function openCreate(): void {
  void editorRef.value?.openCreate()
}

function openLogs(row: Task): void {
  void panelRef.value?.open(row)
}

async function onTaskSaved(enabled: boolean): Promise<void> {
  await loadAll()
  // 新建或首次签发的任务会在后台立即执行，持续刷新直到拿到最终状态。
  if (enabled) startTaskPolling()
}

async function onPanelChanged(): Promise<void> {
  await loadAll()
  startTaskPolling()
}

async function runTask(row: Task): Promise<void> {
  try {
    await ElMessageBox.confirm(t('tasks.runConfirm', { name: row.name }), t('tasks.runTitle'), {
      confirmButtonText: t('tasks.run'),
      cancelButtonText: t('common.cancel')
    })
  } catch {
    return
  }
  try {
    const data = await api.post<MessageResult>(`/tasks/${row.id}/run`)
    ElMessage.success(data.message || t('tasks.runStarted'))
    startTaskPolling()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  }
}

async function stopTask(row: Task): Promise<void> {
  if (row.status !== 'running' && row.status !== 'rate_limited') return
  try {
    const data = await api.post<MessageResult>(`/tasks/${row.id}/stop`)
    ElMessage.success(data.message || t('tasks.stopDone'))
    startTaskPolling()
    await loadAll()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  }
}

async function batchRun(ids: number[]): Promise<void> {
  if (!ids.length) return
  const running = tasks.value.filter((task) => ids.includes(task.id) && task.status === 'running').length
  try {
    await ElMessageBox.confirm(
      running
        ? t('tasks.batchRunConfirmSkipped', { count: ids.length, running })
        : t('tasks.batchRunConfirm', { count: ids.length }),
      t('tasks.batchRunTitle'),
      { confirmButtonText: t('tasks.batchRun'), cancelButtonText: t('common.cancel') }
    )
  } catch {
    return
  }
  batchRunning.value = true
  try {
    const data = await api.post<TaskBatchResult>('/tasks/batch/run', { ids })
    ElMessage.success(data.message || t('tasks.batchRunDone', { started: data.started || 0, skipped: data.skipped || 0 }))
    await loadAll()
    startTaskPolling()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    batchRunning.value = false
  }
}

async function batchStop(ids: number[]): Promise<void> {
  if (!ids.length) return
  batchStopping.value = true
  try {
    const data = await api.post<TaskBatchResult>('/tasks/batch/stop', { ids })
    ElMessage.success(
      data.message ||
        t('tasks.batchStopDone', { stopped: data.stopped || 0, skipped: data.skipped || 0 })
    )
    await loadAll()
    startTaskPolling()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    batchStopping.value = false
  }
}

async function batchSetEnabled(ids: number[], enabled: boolean): Promise<void> {
  if (!ids.length) return
  try {
    await ElMessageBox.confirm(
      t(enabled ? 'tasks.batchEnableConfirm' : 'tasks.batchPauseConfirm', { count: ids.length }),
      t(enabled ? 'tasks.batchEnableTitle' : 'tasks.batchPauseTitle'),
      { confirmButtonText: t(enabled ? 'tasks.batchEnable' : 'tasks.batchPause'), cancelButtonText: t('common.cancel') }
    )
  } catch {
    return
  }
  batchToggling.value = true
  try {
    const data = await api.post<TaskBatchResult>('/tasks/batch/enabled', { ids, enabled })
    ElMessage.success(data.message || t('tasks.batchUpdated', { count: data.updated || 0 }))
    await loadAll()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    batchToggling.value = false
  }
}

async function handleMore(command: string, row: Task): Promise<void> {
  if (command === 'edit') {
    await editorRef.value?.openEdit(row)
    return
  }
  if (command === 'forceRun') {
    try {
      await ElMessageBox.confirm(t('tasks.forceRunConfirm', { name: row.name }), t('tasks.forceRunTitle'), {
        confirmButtonText: t('tasks.forceRun'),
        cancelButtonText: t('common.cancel'),
        type: 'warning'
      })
    } catch {
      return
    }
    try {
      const data = await api.post<MessageResult>(`/tasks/${row.id}/run`, { force: true })
      ElMessage.success(data.message || t('tasks.runStarted'))
      startTaskPolling()
    } catch (error: unknown) {
      ElMessage.error(apiErrorMessage(error))
    }
    return
  }
  if (command === 'stop') {
    await stopTask(row)
    return
  }
  if (command === 'delete') {
    try {
      await ElMessageBox.confirm(t('tasks.deleteConfirm', { name: row.name }), t('tasks.deleteTitle'), {
        confirmButtonText: t('common.delete'),
        cancelButtonText: t('common.cancel'),
        type: 'warning'
      })
    } catch {
      return
    }
    try {
      const deleted = await api.delete(`/tasks/${row.id}`)
      if (deleted === null) return
      ElMessage.success(t('tasks.deleted'))
      await loadAll()
      tableRef.value?.clearSelection()
    } catch (error: unknown) {
      ElMessage.error(apiErrorMessage(error))
    }
    return
  }
  if (command === 'toggle') {
    try {
      const saved = await api.put(`/tasks/${row.id}`, buildTaskRowPayload(row, deployAccounts.value, !row.enabled))
      if (saved === null) return
      ElMessage.success(!row.enabled ? t('tasks.enabledMsg') : t('tasks.pausedMsg'))
      void loadAll()
    } catch (error: unknown) {
      ElMessage.error(apiErrorMessage(error))
    }
  }
}

onMounted(() => {
  void loadAll()
})
</script>
