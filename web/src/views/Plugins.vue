<template>
  <div class="page table-page plugin-page" :class="{ 'plugin-page-fill': useFillLayout }">
    <div class="page-head">
      <div>
        <h1>{{ t('plugins.title') }}</h1>
      </div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="loading" @click="load" />
        <el-dropdown trigger="click" @command="openUploadFromMenu">
          <el-button :icon="UploadFilled">{{ t('plugins.upload') }}</el-button>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item command="dns" :disabled="!plugins?.enabled">{{ t('plugins.dnsTitle') }}</el-dropdown-item>
              <el-dropdown-item command="deploy" :disabled="!plugins?.deploy?.enabled">{{ t('plugins.deployTitle') }}</el-dropdown-item>
              <el-dropdown-item command="notify" :disabled="!plugins?.notify?.enabled">{{ t('plugins.notifyTitle') }}</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
        <el-button
          type="primary"
          plain
          :loading="rescanning"
          :disabled="!plugins || (!plugins.enabled && !plugins.deploy?.enabled && !plugins.notify?.enabled)"
          @click="rescan"
        >
          {{ t('plugins.rescan') }}
        </el-button>
      </div>
    </div>

    <div class="k-card plugin-card" v-loading="loading">
      <div v-if="loadError" class="plugin-load-error">
        <el-alert :title="loadError" type="error" :closable="false" show-icon />
      </div>
      <div class="filter-row">
        <el-radio-group v-model="activeTab" size="default">
          <el-radio-button value="dns">{{ t('plugins.dnsTab', { count: providers.length }) }}</el-radio-button>
          <el-radio-button value="deploy">{{ t('plugins.deployTab', { count: deployers.length }) }}</el-radio-button>
          <el-radio-button value="notify">{{ t('plugins.notifyTab', { count: notifyChannels.length }) }}</el-radio-button>
        </el-radio-group>
        <div v-if="activeHasItems" class="filter-actions">
          <el-input
            v-model="activeFilter"
            :placeholder="activeFilterPlaceholder"
            :prefix-icon="Search"
            clearable
            class="plugin-search"
          />
          <div class="plugin-bulk">
            <el-button size="small" :loading="activeBulkLoading" :disabled="!activeBulkEnabled" @click="bulkActive(true)">{{ t('plugins.enableAll') }}</el-button>
            <el-button size="small" :loading="activeBulkLoading" :disabled="!activeBulkEnabled" @click="bulkActive(false)">{{ t('plugins.disableAll') }}</el-button>
          </div>
        </div>
      </div>

      <div v-if="activeTab === 'dns'" class="plugin-pane">
        <div v-if="activePluginStatus" class="plugin-status" :title="activePluginStatus.text">
          <el-alert
            :title="activePluginStatus.text"
            :type="activePluginStatus.type"
            :closable="false"
            show-icon
          />
        </div>
        <div class="plugin-scroll">
          <PluginGroupTable
            v-if="providers.length || dnsFiles.length"
            :fill="useFillLayout"
            kind="dns"
            :items="providers"
            :files="dnsFiles"
            :keyword="providerFilter"
            :toggling="toggling"
            :deleting="deletingFiles"
            :file-toggling="fileToggling"
            :empty-text="t('plugins.noMatched')"
            :batch-action="batchAction"
            @toggle-items="(items, enabled) => togglePluginItems('dns', items, enabled)"
            @toggle-file="(file, enabled) => togglePluginFile('dns', file, enabled)"
            @delete="deletePluginFile"
            @batch-toggle="batchToggleDnsGroups"
            @batch-delete="batchDeletePluginFiles"
          />
          <div v-else class="plugin-scroll-empty sub">{{ t('plugins.noProviders') }}</div>
        </div>
      </div>

      <div v-if="activeTab === 'deploy'" class="plugin-pane">
        <div v-if="activePluginStatus" class="plugin-status" :title="activePluginStatus.text">
          <el-alert
            :title="activePluginStatus.text"
            :type="activePluginStatus.type"
            :closable="false"
            show-icon
          />
        </div>
        <div class="plugin-scroll">
          <PluginGroupTable
            v-if="deployers.length || deployFiles.length"
            :fill="useFillLayout"
            kind="deploy"
            :items="deployers"
            :files="deployFiles"
            :keyword="deployerFilter"
            :toggling="togglingDeployers"
            :deleting="deletingFiles"
            :file-toggling="fileToggling"
            :empty-text="t('plugins.noMatched')"
            :batch-action="batchAction"
            @toggle-items="(items, enabled) => togglePluginItems('deploy', items, enabled)"
            @toggle-file="(file, enabled) => togglePluginFile('deploy', file, enabled)"
            @delete="deletePluginFile"
            @batch-toggle="batchToggleDeployGroups"
            @batch-delete="batchDeletePluginFiles"
          />
          <div v-else class="plugin-scroll-empty sub">{{ t('plugins.noDeployers') }}</div>
        </div>
      </div>

      <div v-if="activeTab === 'notify'" class="plugin-pane">
        <div v-if="activePluginStatus" class="plugin-status" :title="activePluginStatus.text">
          <el-alert
            :title="activePluginStatus.text"
            :type="activePluginStatus.type"
            :closable="false"
            show-icon
          />
        </div>
        <div class="plugin-scroll">
          <PluginGroupTable
            v-if="notifyChannels.length || notifyFiles.length"
            :fill="useFillLayout"
            kind="notify"
            :items="notifyChannels"
            :files="notifyFiles"
            :keyword="notifyFilter"
            :toggling="togglingNotify"
            :deleting="deletingFiles"
            :file-toggling="fileToggling"
            :empty-text="t('plugins.noMatched')"
            :batch-action="batchAction"
            @toggle-items="(items, enabled) => togglePluginItems('notify', items, enabled)"
            @toggle-file="(file, enabled) => togglePluginFile('notify', file, enabled)"
            @delete="deletePluginFile"
            @batch-toggle="batchToggleNotifyGroups"
            @batch-delete="batchDeletePluginFiles"
          />
          <div v-else class="plugin-scroll-empty sub">{{ t('plugins.noNotifyChannels') }}</div>
        </div>
      </div>
    </div>

    <el-dialog v-model="uploadVisible" :title="uploadTitle" width="560px" @closed="resetUpload">
      <el-alert
        v-if="uploadKind === 'deploy'"
        :title="t('plugins.uploadDeployWarning')"
        type="warning"
        show-icon
        :closable="false"
        style="margin-bottom: 16px"
      />
      <el-alert
        v-else-if="uploadKind === 'notify'"
        :title="t('plugins.uploadNotifyWarning')"
        type="warning"
        show-icon
        :closable="false"
        style="margin-bottom: 16px"
      />
      <el-upload
        ref="uploadRef"
        drag
        accept=".lua"
        :auto-upload="false"
        :show-file-list="false"
        :on-change="onPluginFileChange"
      >
        <el-icon class="el-icon--upload"><UploadFilled /></el-icon>
        <div class="el-upload__text">{{ t('plugins.uploadDrop') }}</div>
        <template #tip>
          <div class="el-upload__tip">{{ t('plugins.uploadTip') }}</div>
        </template>
      </el-upload>
      <div v-if="uploadFile" class="plugin-upload-file">
        <el-icon><Document /></el-icon>
        <span class="mono">{{ uploadFile.name }}</span>
        <span class="sub">{{ formatSize(uploadFile.size) }}</span>
      </div>
      <el-form label-position="top" style="margin-top: 16px">
        <el-form-item :label="t('plugins.uploadName')">
          <el-input
            v-model="uploadName"
            maxlength="128"
            :placeholder="t('plugins.uploadNamePlaceholder')"
          />
          <div class="form-help">{{ t('plugins.uploadNameHelp') }}</div>
        </el-form-item>
        <el-form-item>
          <el-checkbox v-model="uploadOverwrite">{{ t('plugins.uploadOverwrite') }}</el-checkbox>
          <div class="form-help">{{ t('plugins.uploadOverwriteHelp') }}</div>
        </el-form-item>
      </el-form>
      <el-alert :title="t('plugins.uploadSecurityHint')" type="warning" show-icon :closable="false" />
      <template #footer>
        <el-button @click="uploadVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="uploading" @click="submitUpload">
          {{ t('plugins.uploadSubmit') }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import type { UploadFile, UploadInstance } from 'element-plus'
import { Document, Refresh, Search, UploadFilled } from '@element-plus/icons-vue'
import { api, errorText } from '../api'
import { apiErrorMessage, formatSize } from '../utils'
import PluginGroupTable from '../components/PluginGroupTable.vue'
import type { PluginFile, PluginGroup, PluginStatus, PluginUploadResult } from '../types'

const { t } = useI18n()
// 视口足够高时才启用一屏布局；1366×768 等短屏回退为整页滚动 + 表格内滚动。
const FILL_MEDIA = '(min-width: 861px) and (min-height: 800px)'
const fillLayout = ref(window.matchMedia(FILL_MEDIA).matches)
const useFillLayout = fillLayout
let fillMedia: MediaQueryList | null = null
const plugins = ref<PluginStatus | null>(null)
const loadError = ref('')
const loading = ref(false)
const rescanning = ref(false)
const providerFilter = ref('')
const activeTab = ref<'dns' | 'deploy' | 'notify'>('dns')
const bulkLoading = ref(false)
const toggling = ref<Record<string, boolean>>({})
const deployerFilter = ref('')
const bulkDeployLoading = ref(false)
const togglingDeployers = ref<Record<string, boolean>>({})
const uploadVisible = ref(false)
const uploadKind = ref<'dns' | 'deploy' | 'notify'>('dns')
const uploadRef = ref<UploadInstance>()
const uploadFile = ref<File | null>(null)
const uploadName = ref('')
const uploadOverwrite = ref(false)
const uploading = ref(false)
const notifyFilter = ref('')
const bulkNotifyLoading = ref(false)
const togglingNotify = ref<Record<string, boolean>>({})
const fileToggling = ref<Record<string, boolean>>({})
const batchAction = ref<'' | 'enable' | 'disable' | 'delete'>('')
const deletingFiles = ref<Record<string, boolean>>({})
// 乐观更新：点击开关时先改本地状态，让界面立即响应；请求失败再回滚。
// 服务端返回后仍以返回值覆盖，避免本地与真实状态不一致。
interface EnabledSnapshot {
  target: { enabled: boolean }
  enabled: boolean
}

function snapshotEnabled(targets: Array<{ enabled: boolean }>): EnabledSnapshot[] {
  return targets.map((target) => ({ target, enabled: target.enabled }))
}

function restoreEnabled(snapshot: EnabledSnapshot[]): void {
  for (const entry of snapshot) entry.target.enabled = entry.enabled
}

const uploadTitle = computed(() => {
  if (uploadKind.value === 'dns') return t('plugins.uploadDnsTitle')
  if (uploadKind.value === 'deploy') return t('plugins.uploadDeployTitle')
  return t('plugins.uploadNotifyTitle')
})

const providers = computed(() => plugins.value?.providers || [])
const dnsFiles = computed(() => plugins.value?.files || [])

const deployers = computed(() => plugins.value?.deploy?.deployers || [])
const deployFiles = computed(() => plugins.value?.deploy?.files || [])

const notifyChannels = computed(() => plugins.value?.notify?.channels || [])
const notifyFiles = computed(() => plugins.value?.notify?.files || [])

// 顶部分类标签与搜索、批量操作共用一行，按当前分类读写各自的状态。
const activeHasItems = computed(() => {
  if (activeTab.value === 'dns') return providers.value.length > 0
  if (activeTab.value === 'deploy') return deployers.value.length > 0
  return notifyChannels.value.length > 0
})

const activeFilter = computed({
  get: () => activeTab.value === 'dns'
    ? providerFilter.value
    : activeTab.value === 'deploy'
      ? deployerFilter.value
      : notifyFilter.value,
  set: (value: string) => {
    if (activeTab.value === 'dns') providerFilter.value = value
    else if (activeTab.value === 'deploy') deployerFilter.value = value
    else notifyFilter.value = value
  }
})

const activeFilterPlaceholder = computed(() => activeTab.value === 'dns'
  ? t('plugins.searchProvider')
  : activeTab.value === 'deploy'
    ? t('plugins.searchDeployer')
    : t('plugins.searchNotifyChannel'))

const activeBulkLoading = computed(() => activeTab.value === 'dns'
  ? bulkLoading.value
  : activeTab.value === 'deploy'
    ? bulkDeployLoading.value
    : bulkNotifyLoading.value)

const activeBulkEnabled = computed(() => activeTab.value === 'dns'
  ? !!plugins.value?.enabled
  : activeTab.value === 'deploy'
    ? !!plugins.value?.deploy?.enabled
    : !!plugins.value?.notify?.enabled)

interface PluginTabStatus {
  type: 'info' | 'warning' | 'error'
  text: string
}

// 表格上方的单行状态摘要：错误 > 跳过 > 未启用，避免多条 alert 把表头推走。
const activePluginStatus = computed<PluginTabStatus | null>(() => {
  const status = plugins.value
  if (!status) return null
  const current = activeTab.value === 'dns'
    ? {
        enabled: !!status.enabled,
        errors: status.errors || [],
        skipped: status.skipped || [],
        disabledHint: t('plugins.dnsDisabledHint')
      }
    : activeTab.value === 'deploy'
      ? {
          enabled: !!status.deploy?.enabled,
          errors: status.deploy?.errors || [],
          skipped: status.deploy?.skipped || [],
          disabledHint: t('plugins.disabledHint')
        }
      : {
          enabled: !!status.notify?.enabled,
          errors: status.notify?.errors || [],
          skipped: status.notify?.skipped || [],
          disabledHint: t('plugins.notifyDisabledHint')
        }
  if (current.errors.length) {
    return { type: 'error', text: `${t('plugins.loadErrors')}: ${current.errors.join('; ')}` }
  }
  if (current.skipped.length) {
    return { type: 'warning', text: `${t('plugins.skipped')}: ${current.skipped.join(', ')}` }
  }
  if (!current.enabled) {
    return { type: 'info', text: current.disabledHint }
  }
  return null
})

async function load(): Promise<void> {
  loading.value = true
  try {
    plugins.value = await api.get<PluginStatus>('/plugins')
    loadError.value = ''
  } catch (error: unknown) {
    plugins.value = null
    loadError.value = apiErrorMessage(error, t('common.loadFailed'))
    ElMessage.error(loadError.value)
    console.warn('failed to load plugins', error)
  } finally {
    loading.value = false
  }
}

type PluginKind = 'dns' | 'deploy' | 'notify'

const pluginGroupEndpoints: Record<PluginKind, string> = {
  dns: '/plugins/providers',
  deploy: '/plugins/deployers',
  notify: '/plugins/notify-channels'
}

const pluginGroupUpdatedKeys: Record<PluginKind, string> = {
  dns: 'plugins.providersUpdated',
  deploy: 'plugins.deployersUpdated',
  notify: 'plugins.notifyChannelsUpdated'
}

function scriptName(script?: string): string {
  return (script || '').split(/[\\/]/).pop() || ''
}

// 条目属于某个插件文件时由文件级开关统一控制，未关联文件的条目才单独启停。
function isProvidedByFile(item: { id: string; script?: string }, files: PluginFile[]): boolean {
  const name = scriptName(item.script)
  if (name && files.some((file) => file.file === name)) return true
  return files.some((file) => file.items.includes(item.id))
}

function pluginBulkTargets(kind: PluginKind): { files: PluginFile[]; orphanItems: PluginGroup['items'] } {
  if (kind === 'dns') {
    const files = dnsFiles.value
    return { files, orphanItems: providers.value.filter((item) => !isProvidedByFile(item, files)) }
  }
  if (kind === 'deploy') {
    const files = deployFiles.value
    return { files, orphanItems: deployers.value.filter((item) => !isProvidedByFile(item, files)) }
  }
  const files = notifyFiles.value
  return { files, orphanItems: notifyChannels.value.filter((item) => !isProvidedByFile(item, files)) }
}

function bulkLoadingFor(kind: PluginKind) {
  if (kind === 'dns') return bulkLoading
  if (kind === 'deploy') return bulkDeployLoading
  return bulkNotifyLoading
}

async function confirmBulkEnable(count: number): Promise<boolean> {
  if (count <= 10) return true
  try {
    await ElMessageBox.confirm(
      t('plugins.enableAllConfirm', { count }),
      t('plugins.enableAllConfirmTitle'),
      { type: 'warning', confirmButtonText: t('plugins.enableAll'), cancelButtonText: t('common.cancel') }
    )
    return true
  } catch {
    return false
  }
}

// 批量启停：文件行统一切换文件级开关，未关联文件的条目才走条目级接口。
async function applyPluginToggle(
  kind: PluginKind,
  files: PluginFile[],
  orphanItems: PluginGroup['items'],
  enabled: boolean
): Promise<void> {
  const snapshot = snapshotEnabled([...files, ...orphanItems])
  for (const file of files) file.enabled = enabled
  for (const item of orphanItems) item.enabled = enabled
  const warnings: string[] = []
  try {
    for (const file of files) {
      const result = await api.put<{ enabled: boolean; errors?: string[] }>(
        `/plugins/files/${encodeURIComponent(kind)}/${encodeURIComponent(file.file)}`,
        { enabled }
      )
      if (result?.errors?.length) warnings.push(...result.errors)
    }
    if (orphanItems.length) {
      const result = await api.put<{ updated: number; errors?: string[] }>(pluginGroupEndpoints[kind], {
        enabled,
        ids: orphanItems.map((item) => item.id)
      })
      if (result?.errors?.length) warnings.push(...result.errors)
    }
    await load()
    if (files.length) ElMessage.success(t('plugins.filesUpdated', { count: files.length }))
    if (orphanItems.length) {
      ElMessage.success(t(pluginGroupUpdatedKeys[kind], { count: orphanItems.length }))
    }
    if (warnings.length) ElMessage.warning(warnings.join('；'))
  } catch (error) {
    restoreEnabled(snapshot)
    ElMessage.error(errorText(error))
    await load()
  }
}

// 顶部「全部启用/停用」按分组处理，避免只改条目勾选而文件仍保持停用。
async function bulkActive(enabled: boolean): Promise<void> {
  const kind = activeTab.value
  const { files, orphanItems } = pluginBulkTargets(kind)
  const fileTargets = files.filter((file) => file.enabled !== enabled)
  const itemTargets = orphanItems.filter((item) => item.enabled !== enabled)
  if (!fileTargets.length && !itemTargets.length) return
  if (enabled && !(await confirmBulkEnable(fileTargets.length + itemTargets.length))) return
  const loading = bulkLoadingFor(kind)
  loading.value = true
  try {
    await applyPluginToggle(kind, fileTargets, itemTargets, enabled)
  } finally {
    loading.value = false
  }
}

// 文件级启用/停用：这是插件的主开关，启用后加载脚本提供的全部条目，
// 停用后立即从运行时移除，并在再次启用时重新在沙箱中执行脚本。
async function togglePluginFile(kind: PluginKind, file: PluginFile, enabled: boolean): Promise<void> {
  if (file.enabled === enabled) return
  const key = file.file
  const snapshot = snapshotEnabled([file])
  // 文件开关立即翻转；具体条目是否可用要等重扫结果，因此随后仍刷新一次。
  file.enabled = enabled
  fileToggling.value[key] = true
  try {
    const path = `/plugins/files/${encodeURIComponent(kind)}/${encodeURIComponent(file.file)}`
    const result = await api.put<{ enabled: boolean; errors?: string[] }>(path, { enabled })
    if (!result) {
      restoreEnabled(snapshot)
      return
    }
    file.enabled = result.enabled
    ElMessage.success(
      t(enabled ? 'plugins.fileEnabled' : 'plugins.fileDisabled', { file: file.name || file.file })
    )
    if (result.errors?.length) ElMessage.warning(result.errors.join('；'))
    await load()
  } catch (error) {
    restoreEnabled(snapshot)
    ElMessage.error(errorText(error))
    await load()
  } finally {
    delete fileToggling.value[key]
  }
}

// 未关联插件文件的条目（例如内置条目）仍保留条目级开关。
async function togglePluginItems(kind: PluginKind, items: PluginGroup['items'], enabled: boolean): Promise<void> {
  const targets = items.filter((item) => item.enabled !== enabled)
  if (!targets.length) return
  const ids = targets.map((item) => item.id)
  const snapshot = snapshotEnabled(targets)
  const togglingState = kind === 'dns' ? toggling : kind === 'deploy' ? togglingDeployers : togglingNotify
  for (const item of targets) {
    item.enabled = enabled
    togglingState.value[item.id] = true
  }
  try {
    const result = await api.put<{ updated: number; errors?: string[] }>(pluginGroupEndpoints[kind], {
      enabled,
      ids
    })
    await load()
    ElMessage.success(t(pluginGroupUpdatedKeys[kind], { count: result.updated }))
    if (result.errors?.length) ElMessage.warning(result.errors.join('；'))
  } catch (error) {
    restoreEnabled(snapshot)
    ElMessage.error(errorText(error))
    await load()
  } finally {
    for (const item of targets) delete togglingState.value[item.id]
  }
}

// 批量启用/停用选中的插件：文件行切换文件级开关，未关联文件的条目走条目级接口。
async function batchTogglePluginGroups(kind: PluginKind, groups: PluginGroup[], enabled: boolean): Promise<void> {
  const files = groups.flatMap((group) =>
    group.file && group.file.enabled !== enabled ? [group.file] : []
  )
  const orphanItems = groups
    .filter((group) => !group.file)
    .flatMap((group) => group.items)
    .filter((item) => item.enabled !== enabled)
  if (!files.length && !orphanItems.length) return
  batchAction.value = enabled ? 'enable' : 'disable'
  try {
    await applyPluginToggle(kind, files, orphanItems, enabled)
  } finally {
    batchAction.value = ''
  }
}

function batchToggleDnsGroups(groups: PluginGroup[], enabled: boolean): Promise<void> {
  return batchTogglePluginGroups('dns', groups, enabled)
}

function batchToggleDeployGroups(groups: PluginGroup[], enabled: boolean): Promise<void> {
  return batchTogglePluginGroups('deploy', groups, enabled)
}

function batchToggleNotifyGroups(groups: PluginGroup[], enabled: boolean): Promise<void> {
  return batchTogglePluginGroups('notify', groups, enabled)
}

// 批量删除只做一次确认，然后逐个删除选中的 Lua 插件脚本文件。
async function batchDeletePluginFiles(files: PluginFile[]): Promise<void> {
  if (!files.length) return
  try {
    await ElMessageBox.confirm(
      t('plugins.fileBatchDeleteConfirm', { count: files.length }),
      t('plugins.fileBatchDeleteTitle'),
      {
        type: 'warning',
        confirmButtonText: t('plugins.fileDelete'),
        cancelButtonText: t('common.cancel')
      }
    )
  } catch {
    return
  }
  batchAction.value = 'delete'
  let failed = 0
  const warnings: string[] = []
  try {
    for (const file of files) {
      deletingFiles.value[file.file] = true
      try {
        const result = await api.delete<{ errors?: string[] }>(
          `/plugins/files/${encodeURIComponent(file.kind)}/${encodeURIComponent(file.file)}`
        )
        if (result?.errors?.length) warnings.push(...result.errors)
      } catch (error) {
        failed++
        ElMessage.error(`${file.file}: ${errorText(error)}`)
      } finally {
        delete deletingFiles.value[file.file]
      }
    }
    if (failed) ElMessage.warning(t('plugins.fileBatchDeleteFailed', { count: failed }))
    else ElMessage.success(t('plugins.fileBatchDeleted', { count: files.length }))
    if (warnings.length) ElMessage.warning(warnings.join('；'))
    await load()
  } finally {
    batchAction.value = ''
  }
}

async function deletePluginFile(item: PluginFile): Promise<void> {
  const count = item.items.length
  const message = count
    ? t('plugins.fileDeleteConfirm', { file: item.file, items: count })
    : t('plugins.fileDeleteConfirmEmpty', { file: item.file })
  try {
    await ElMessageBox.confirm(message, t('plugins.fileDeleteTitle'), {
      type: 'warning',
      confirmButtonText: t('plugins.fileDelete'),
      cancelButtonText: t('common.cancel')
    })
  } catch {
    return
  }
  deletingFiles.value[item.file] = true
  try {
    const result = await api.delete<{ deleted?: string; items?: string[]; errors?: string[] }>(
        `/plugins/files/${encodeURIComponent(item.kind)}/${encodeURIComponent(item.file)}`
      )
    if (!result) return
    ElMessage.success(t('plugins.fileDeleted', { file: item.file }))
    if (result.errors?.length) ElMessage.warning(result.errors.join('；'))
    await load()
  } catch (error) {
    ElMessage.error(errorText(error))
  } finally {
    delete deletingFiles.value[item.file]
  }
}

async function rescan(): Promise<void> {
  rescanning.value = true
  try {
    const result = await api.post<{ providers: number; deploy?: { deployers: number }; notify?: { channels: number } }>('/plugins/rescan')
    await load()
    ElMessage.success(
      t('plugins.rescanned', {
        providers: result.providers,
        deployers: result.deploy?.deployers ?? 0,
        channels: result.notify?.channels ?? 0
      })
    )
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    rescanning.value = false
  }
}

function openUpload(kind: 'dns' | 'deploy' | 'notify'): void {
  uploadKind.value = kind
  uploadVisible.value = true
}

function openUploadFromMenu(command: string | number | object): void {
  if (command === 'dns' || command === 'deploy' || command === 'notify') {
    openUpload(command)
  }
}

function resetUpload(): void {
  uploadFile.value = null
  uploadName.value = ''
  uploadOverwrite.value = false
  uploadRef.value?.clearFiles()
}

function onPluginFileChange(file: UploadFile): void {
  const raw = file.raw
  if (!raw) return
  if (!raw.name.toLowerCase().endsWith('.lua')) {
    ElMessage.warning(t('plugins.uploadLuaOnly'))
    uploadRef.value?.clearFiles()
    uploadFile.value = null
    uploadName.value = ''
    return
  }
  if (raw.size > 2 * 1024 * 1024) {
    ElMessage.warning(t('plugins.uploadTooLarge'))
    uploadRef.value?.clearFiles()
    uploadFile.value = null
    uploadName.value = ''
    return
  }
  uploadFile.value = raw
  uploadName.value = raw.name
}

async function submitUpload(): Promise<void> {
  if (!uploadFile.value) {
    ElMessage.warning(t('plugins.uploadFileRequired'))
    return
  }
  const form = new FormData()
  form.append('kind', uploadKind.value)
  form.append('file', uploadFile.value, uploadFile.value.name)
  const name = uploadName.value.trim()
  if (name && !name.toLowerCase().endsWith('.lua')) {
    ElMessage.warning(t('plugins.uploadLuaOnly'))
    return
  }
  if (name) form.append('name', name)
  form.append('overwrite', uploadOverwrite.value ? 'true' : 'false')
  uploading.value = true
  try {
    const result = await api.post<PluginUploadResult>('/plugins/upload', form)
    // 保持上传对话框打开，避免丢失已选文件。
    if (!result) return
    uploadVisible.value = false
    await load()
    ElMessage.success(result.message || t('plugins.uploaded', { file: result.file }))
    if (result.errors?.length) ElMessage.warning(result.errors.join('；'))
  } catch (error) {
    ElMessage.error(errorText(error))
  } finally {
    uploading.value = false
  }
}

function syncFillLayout(event?: MediaQueryListEvent): void {
  fillLayout.value = event ? event.matches : !!fillMedia?.matches
}

onMounted(() => {
  fillMedia = window.matchMedia(FILL_MEDIA)
  fillMedia.addEventListener('change', syncFillLayout)
  syncFillLayout()
  load()
})

onUnmounted(() => {
  fillMedia?.removeEventListener('change', syncFillLayout)
  fillMedia = null
})
</script>

<style scoped>
/* 分类标签、搜索与批量操作合成卡片顶部的一行，下方表格占满剩余高度。 */
.filter-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex: none;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--kp-border);
}
.filter-row :deep(.el-radio-group) {
  display: flex;
  flex-wrap: wrap;
  min-width: 0;
}
.filter-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-left: auto;
}
.plugin-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 10px;
}
.plugin-upload-file {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 10px;
  padding: 8px 12px;
  border-radius: 8px;
  background: var(--el-fill-color-light);
  word-break: break-all;
}
.form-help {
  margin-top: 4px;
  font-size: 12px;
  line-height: 1.5;
  opacity: 0.65;
}
.plugin-status {
  flex: none;
  padding: 12px 16px 0;
}
.plugin-load-error {
  flex: none;
  padding: 12px 16px 0;
}
/* 标签栏、工具栏与表格共用同一张卡片：内容铺满宽度，仅表格保持整行。 */
.plugin-card {
  display: flex;
  flex: 1 1 auto;
  flex-direction: column;
  min-height: 0;
  padding: 0;
  border: 1px solid var(--kp-border);
  box-shadow: none;
  overflow: hidden;
}
.plugin-pane {
  display: flex;
  flex: 1 1 auto;
  flex-direction: column;
  min-height: 0;
}
.plugin-status :deep(.el-alert) {
  padding: 5px 12px;
}
.plugin-status :deep(.el-alert__content) {
  min-width: 0;
  width: 100%;
  overflow: hidden;
}
.plugin-status :deep(.el-alert__title) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.plugin-scroll {
  flex: 1 1 auto;
  min-height: 0;
}
.plugin-scroll-empty {
  padding: 18px 16px;
}
.plugin-search {
  flex: 0 1 260px;
  width: 260px;
  max-width: 100%;
}
.plugin-bulk {
  display: flex;
  flex: none;
  gap: 8px;
}
@media (min-width: 861px) {
  /* 短屏回退：取消整页固定高度，表格恢复 420px 内滚动并允许页面滚动。 */
  .plugin-page:not(.plugin-page-fill) {
    display: block;
    height: auto;
    min-height: 0;
  }
  .plugin-page-fill > .page-head {
    flex: none;
  }
  .plugin-page-fill .plugin-card {
    display: flex;
    flex: 1 1 auto;
    flex-direction: column;
    min-height: 0;
  }
  .plugin-page-fill .plugin-pane {
    flex: 1 1 auto;
    min-height: 0;
  }
  .plugin-page-fill .plugin-pane > .plugin-scroll {
    flex: 1 1 auto;
    min-height: 0;
    overflow: hidden;
  }
  .plugin-page-fill .plugin-scroll > .plugin-group {
    height: 100%;
    min-height: 0;
  }
  /* 一屏布局下文件说明会挤占表体高度，改由删除确认框提示。 */
  .plugin-page-fill .plugin-scroll :deep(.plugin-file-hint) {
    display: none;
  }
}
@media (max-width: 860px) {
  .plugin-scroll :deep(.plugin-group-fill) {
    height: auto;
  }
}
@media (max-width: 640px) {
  .plugin-search {
    flex: 1 1 100%;
    width: 100%;
  }
  .plugin-bulk {
    width: 100%;
    justify-content: flex-end;
  }
}
</style>
