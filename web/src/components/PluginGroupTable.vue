<template>
  <div class="plugin-group" :class="{ 'plugin-group-fill': fill }">
    <div class="table-scroll">
      <el-table
        ref="tableRef"
        :data="pagedGroups"
        row-key="key"
        size="small"
        :height="fill ? '100%' : undefined"
        :max-height="fill ? undefined : 420"
        class="plugin-table"
        :empty-text="resolvedEmptyText"
        @selection-change="onSelectionChange"
      >
        <el-table-column
          type="selection"
          width="26"
          fixed="left"
          :reserve-selection="true"
          class-name="plugin-select-cell"
        />

        <el-table-column :label="t('plugins.pluginColumn')" min-width="260">
          <template #default="{ row }">
            <div class="plugin-name">{{ groupTitle(row) }}</div>
            <div class="plugin-meta">
              <el-tag
                v-if="row.file && row.file.source === 'repo'"
                size="small"
                :type="fileSourceType(row.file.source)"
                style="margin-right: 6px"
              >{{ fileSourceLabel(row.file.source) }}</el-tag>
              <el-tag v-else-if="!row.file && row.items[0]?.source === 'builtin'" size="small" type="success" style="margin-right: 6px">
                {{ t('plugins.sourceBuiltin') }}
              </el-tag>
              <el-tag v-else-if="!row.file" size="small" type="warning" style="margin-right: 6px">
                {{ t('plugins.fileUnmanaged') }}
              </el-tag>
              <el-tooltip
                v-if="row.file && row.file.source === 'repo' && (row.file.index_revision || row.file.index_digest)"
                :content="fileAuditText(row.file)"
                placement="top"
              >
                <el-tag size="small" type="info" effect="plain" style="margin-right: 6px">
                  {{ t('plugins.fileAuditTag') }}
                </el-tag>
              </el-tooltip>
              <el-tag
                v-if="row.file && !row.file.enabled"
                size="small"
                type="info"
                style="margin-right: 6px"
              >{{ t('plugins.fileDisabledTag') }}</el-tag>
              <span v-if="row.items.length > 1">{{ t('plugins.providedItems', { count: row.items.length }) }}</span>
              <span v-else-if="row.items.length === 1" class="mono">{{ fileLabel(row) }}</span>
              <span v-if="groupVersion(row)"> · {{ formatVersion(groupVersion(row)) }}</span>
            </div>
            <div v-if="!row.items.length" class="plugin-meta">{{ t('plugins.fileNoItems') }}</div>
          </template>
        </el-table-column>

        <el-table-column :label="t('plugins.fileSize')" width="80" align="center" class-name="plugin-size-cell">
          <template #default="{ row }">
            <span class="mono">{{ row.file ? formatSize(row.file.size) : '-' }}</span>
          </template>
        </el-table-column>

        <el-table-column :label="t('plugins.providerStatus')" width="64" align="center" class-name="plugin-status-cell">
          <template #default="{ row }">
            <div v-if="row.file" class="plugin-group-status" :title="fileToggleHint(row)">
              <el-switch
                :model-value="row.file.enabled"
                :loading="!!fileToggling[row.file.file]"
                @change="(value: unknown) => emit('toggle-file', row.file!, !!value)"
              />
            </div>
            <div v-else-if="row.items.length" class="plugin-group-status" :title="t('plugins.groupToggleHint')">
              <el-switch
                :model-value="allEnabled(row)"
                :loading="groupToggling(row)"
                @change="(value: unknown) => emit('toggle-items', row.items, !!value)"
              />
            </div>
            <span v-else class="sub">-</span>
          </template>
        </el-table-column>

        <el-table-column :label="t('common.actions')" width="64" align="center" class-name="plugin-action-cell">
          <template #default="{ row }">
            <el-button
              v-if="row.file"
              link
              type="danger"
              size="small"
              :loading="!!deleting[row.file.file]"
              @click="emit('delete', row.file)"
            >{{ t('plugins.fileDelete') }}</el-button>
            <span v-else class="sub">-</span>
          </template>
        </el-table-column>
      </el-table>
    </div>
    <div v-if="files.length" class="sub plugin-file-hint">{{ t('plugins.fileHint') }}</div>
    <div class="plugin-table-foot flex-between" :class="{ 'is-selecting': showBatchBar && selectedGroups.length }">
      <div v-if="showBatchBar && selectedGroups.length" class="plugin-batch-bar">
        <div class="plugin-batch-actions">
          <el-button
            size="small"
            type="primary"
            plain
            :loading="batchAction === 'enable'"
            @click="emit('batch-toggle', selectedGroups, true)"
          >{{ t('plugins.batchEnable') }}</el-button>
          <el-button
            size="small"
            :loading="batchAction === 'disable'"
            @click="emit('batch-toggle', selectedGroups, false)"
          >{{ t('plugins.batchDisable') }}</el-button>
          <el-button
            size="small"
            type="danger"
            plain
            :disabled="!selectedFiles.length"
            :loading="batchAction === 'delete'"
            @click="emit('batch-delete', selectedFiles)"
          >{{ t('plugins.batchDelete') }}</el-button>
          <el-button size="small" text @click="clearSelection">{{ t('plugins.clearSelection') }}</el-button>
        </div>
        <span class="plugin-batch-count">{{ t('plugins.selectedCount', { count: selectedGroups.length }) }}</span>
      </div>
      <template v-else>
        <span class="muted">{{ t('plugins.totalRecords', { count: visibleGroups.length }) }}</span>
        <div class="plugin-table-pager">
          <el-pagination
            v-if="visibleGroups.length > pageSize"
            v-model:current-page="page"
            :page-size="pageSize"
            :total="visibleGroups.length"
            layout="prev, pager, next"
            background
          />
          <PageSizeSelect v-if="visibleGroups.length" v-model="pageSize" :max="500" />
        </div>
      </template>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { notifyChannelLabelKey } from '../notifyChannels'
import PageSizeSelect from './PageSizeSelect.vue'
import { usePageSize } from '../pageSize'
import { formatSize, formatVersion } from '../utils'
import type { PluginFile, PluginGroup, PluginItem } from '../types'

const props = withDefaults(defineProps<{
  kind: 'dns' | 'deploy' | 'notify'
  items: PluginItem[]
  files: PluginFile[]
  keyword?: string
  toggling?: Record<string, boolean>
  deleting?: Record<string, boolean>
  fileToggling?: Record<string, boolean>
  emptyText?: string
  batchAction?: '' | 'enable' | 'disable' | 'delete'
  fill?: boolean
}>(), {
  keyword: '',
  toggling: () => ({}),
  deleting: () => ({}),
  fileToggling: () => ({}),
  emptyText: undefined,
  batchAction: '',
  fill: false
})

const emit = defineEmits<{
  'toggle-file': [file: PluginFile, enabled: boolean]
  'toggle-items': [items: PluginItem[], enabled: boolean]
  delete: [file: PluginFile]
  'batch-toggle': [groups: PluginGroup[], enabled: boolean]
  'batch-delete': [files: PluginFile[]]
}>()

const { t } = useI18n()

function scriptName(script?: string): string {
  return (script || '').split(/[\\/]/).pop() || ''
}

// groups 把 Lua 插件脚本文件与它提供的条目合成一行。
// script 是完整路径，文件表里只有文件名；同时用 manifest 的 items 兜底，
// 避免路径分隔符或大小写差异导致条目落到「未关联文件」分组。
const groups = computed<PluginGroup[]>(() => {
  const fileGroups: PluginGroup[] = props.files.map((file) => ({
    key: file.file,
    file,
    items: []
  }))
  const byFile = new Map(fileGroups.map((group) => [group.key, group]))
  const byItem = new Map<string, PluginGroup>()
  for (const group of fileGroups) {
    for (const id of group.file?.items || []) byItem.set(id, group)
  }
  const orphans = new Map<string, PluginGroup>()
  for (const item of props.items) {
    const name = scriptName(item.script)
    const group = (name && byFile.get(name)) || byItem.get(item.id)
    if (group) {
      group.items.push(item)
      continue
    }
    const key = name || item.id
    let orphan = orphans.get(key)
    if (!orphan) {
      orphan = { key, items: [] }
      orphans.set(key, orphan)
    }
    orphan.items.push(item)
  }
  return [...fileGroups, ...orphans.values()]
})

const visibleGroups = computed<PluginGroup[]>(() => {
  const keyword = props.keyword.trim().toLowerCase()
  if (!keyword) return groups.value
  return groups.value.filter((group) => {
    if (group.key.toLowerCase().includes(keyword)) return true
    if ((group.file?.id || '').toLowerCase().includes(keyword)) return true
    if ((group.file?.items || []).some((id) => id.toLowerCase().includes(keyword))) return true
    return group.items.some(
      (item) => item.id.toLowerCase().includes(keyword) || (item.name || '').toLowerCase().includes(keyword)
    )
  })
})

const resolvedEmptyText = computed(() => props.emptyText ?? t('plugins.noMatched'))

// 客户端分页：分组数量可能上百，分页只截取当前页，筛选条件变化时回到第一页。
const page = ref(1)
// 插件行包含两行元信息；三个标签共用同一分页与偏好。
const pageSize = usePageSize('plugins.groups', 25, 1, 500)
const pagedGroups = computed<PluginGroup[]>(() => {
  const start = (page.value - 1) * pageSize.value
  return visibleGroups.value.slice(start, start + pageSize.value)
})
watch(() => props.keyword, () => {
  page.value = 1
})
watch(pageSize, () => {
  page.value = 1
})
watch(visibleGroups, (rows) => {
  const maxPage = Math.max(1, Math.ceil(rows.length / pageSize.value))
  if (page.value > maxPage) page.value = maxPage
})

// 选择状态只保存 row key，数据刷新后自动映射到最新分组，避免批量操作引用过期对象。
const tableRef = ref<{ clearSelection: () => void } | null>(null)
const selectedKeys = ref<string[]>([])
const selectedGroups = computed(() => groups.value.filter((group) => selectedKeys.value.includes(group.key)))
const selectedFiles = computed(() =>
  selectedGroups.value.flatMap((group) => (group.file ? [group.file] : []))
)

function onSelectionChange(rows: PluginGroup[]): void {
  selectedKeys.value = rows.map((row) => row.key)
}

function clearSelection(): void {
  tableRef.value?.clearSelection()
  selectedKeys.value = []
}

// 底部为固定高度行，勾选后无需防抖延迟，立即切换到批量操作。
const showBatchBar = computed(() => selectedKeys.value.length > 0)

function itemLabel(item: PluginItem): string {
  if (props.kind === 'notify') {
    const key = notifyChannelLabelKey(item.id)
    if (key) return t(key)
  }
  return item.name || item.id
}

function groupTitle(group: PluginGroup): string {
  if (group.items.length === 1) return itemLabel(group.items[0])
  return group.file?.file || group.key
}

function fileLabel(group: PluginGroup): string {
  return group.file?.file || group.key
}

function groupVersion(group: PluginGroup): string {
  return group.file?.version || group.items[0]?.version || ''
}

function allEnabled(group: PluginGroup): boolean {
  return group.items.length > 0 && group.items.every((item) => item.enabled)
}

function groupToggling(group: PluginGroup): boolean {
  return group.items.some((item) => !!props.toggling[item.id])
}

function fileToggleHint(group: PluginGroup): string {
  return group.file && !group.file.enabled
    ? t('plugins.fileToggleHintDisabled')
    : t('plugins.fileToggleHint')
}

function fileSourceLabel(source: PluginFile['source']): string {
  if (source === 'repo') return t('plugins.fileSourceRepo')
  return t('plugins.fileSourceManual')
}

function fileSourceType(source: PluginFile['source']): 'success' | 'info' {
  if (source === 'repo') return 'success'
  return 'info'
}

function shortDigest(value?: string): string {
  if (!value) return '-'
  return value.length > 12 ? `${value.slice(0, 12)}…` : value
}

// 文件行只显示简短来源，完整审计身份放在 tooltip 里，避免挤占名称列。
function fileAuditText(file: PluginFile): string {
  const parts: string[] = []
  if (file.index_revision) {
    parts.push(t('plugins.fileAuditRevision', { revision: file.index_revision }))
  }
  if (file.index_digest) {
    parts.push(t('plugins.fileAuditIndex', { digest: shortDigest(file.index_digest) }))
  }
  if (file.entry_digest) {
    parts.push(t('plugins.fileAuditEntry', { digest: shortDigest(file.entry_digest) }))
  }
  return parts.join(' · ')
}
</script>

<style scoped>
/* 一屏布局：表格填满卡片剩余高度，底部统计/批量条共用固定行。 */
.plugin-group-fill {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 0;
}
.plugin-group-fill > .table-scroll {
  flex: 1 1 auto;
  min-height: 0;
}
.plugin-group-fill > .plugin-file-hint,
.plugin-group-fill > .plugin-table-foot {
  flex: none;
}
.plugin-group-fill .plugin-table {
  margin-top: 0;
}
.plugin-table {
  margin-top: 0;
}
.plugin-name {
  font-weight: 500;
}
.plugin-meta {
  margin-top: 2px;
  font-size: 12px;
  opacity: 0.65;
  word-break: break-all;
}
.plugin-group-status {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  white-space: nowrap;
}
/* 状态列 64px：取消内边距，让开关能放进窄列。 */
.plugin-table :deep(.plugin-status-cell .cell) {
  padding: 0;
}
.plugin-file-hint {
  margin: 0;
  padding: 8px 16px 10px;
  border-top: 1px solid var(--el-border-color-lighter);
  font-size: 12px;
  line-height: 1.5;
}
/* 底部统计、分页与批量操作共用固定高度的一行：切换选中状态时不改变表格高度。 */
.plugin-table-foot {
  box-sizing: border-box;
  flex: none;
  flex-wrap: wrap;
  gap: 8px 12px;
  height: 46px;
  padding: 0 16px;
  border-top: 1px solid var(--kp-border);
}
.plugin-table-foot.is-selecting {
  background: #f5f9ff;
  border-top-color: #dbe7fb;
}
.plugin-table-foot .muted {
  font-size: 12px;
}
.plugin-table-pager {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}
/* 多选列：复选框 12px，左右各保留 16px 外边距；取消单元格内边距。 */
.plugin-table :deep(.plugin-select-cell .cell) {
  padding: 0;
  justify-content: center;
}
.plugin-table :deep(.plugin-select-cell .el-checkbox) {
  margin: 0 16px;
}
/* 操作列取消单元格左右内边距，让窄列下的删除按钮不被挤压。 */
.plugin-table :deep(.plugin-action-cell .cell) {
  padding: 0;
}
/* 大小列同样取消内边距并保持单行，避免 9.1 MB 在 50px 列宽里换行。 */
.plugin-table :deep(.plugin-size-cell .cell) {
  padding: 0;
  white-space: nowrap;
}
.plugin-batch-bar {
  display: flex;
  flex: 1 1 auto;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  min-width: 0;
}
.plugin-batch-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.plugin-batch-actions .el-button + .el-button {
  margin-left: 0;
}
.plugin-batch-count {
  flex: none;
  font-size: 13px;
  font-weight: 600;
  color: var(--el-color-primary);
  white-space: nowrap;
}
@media (max-width: 860px) {
  .plugin-table-foot {
    height: auto;
    min-height: 46px;
    padding: 8px 16px;
  }
}
</style>
