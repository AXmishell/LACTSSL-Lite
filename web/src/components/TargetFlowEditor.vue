<template>
  <div class="target-flow-editor" :class="{ 'is-fullscreen': fullscreen }">
    <div class="tf-graph-body">
      <TargetFlowCanvas
        class="tf-graph-canvas"
        :sources="sources"
        :accounts="deployAccounts"
        :sites="sites"
        :groups="groups"
        :selected-keys="selectedKeys"
        :strategy="strategy"
        :max-domains="maxDomains"
        :loading="loading"
        :dirty="dirty"
        :selection="selectedNode"
        :focus-source-id="focusSourceId"
        :available-accounts="availableTargetAccounts"
        :recommendation="recommendation"
        :error="error"
        :selection-mode="selectionMode"
        :include-text="includeText"
        :exclude-text="excludeText"
        :summary="summary"
        @add-source="addSource"
        @read-sites="readSites"
        @refresh="readSites"
        @update:selectionMode="setSelectionMode"
        @select-all="selectAll"
        @clear-selection="clearSelection"
        @update:include="applyInclude"
        @update:exclude="applyExclude"
        @update:strategy="onStrategyChange"
        @update:maxDomains="setMaxDomains"
        @apply-recommendation="applyRecommendation"
        @select-node="onSelectNode"
        @toggle-site="toggleSite"
        @move-site-to-group="onMoveSite"
        @focus-source="onFocusSource"
      >
        <template #hud-actions>
          <button
            v-if="inspectorCollapsed"
            type="button"
            class="tf-inspector-open"
            :aria-label="t('tasks.betaGraphDetail')"
            :title="t('tasks.betaGraphDetail')"
            @click="expandInspector"
          >
            <el-badge
              :value="summary.riskCount"
              :hidden="summary.riskCount === 0"
              type="danger"
              class="tf-inspector-open-badge"
            >
              <el-icon><Expand /></el-icon>
            </el-badge>
            <span>{{ t('tasks.betaGraphDetail') }}</span>
          </button>
        </template>
      </TargetFlowCanvas>

      <TargetFlowInspector
        v-if="!inspectorCollapsed"
        class="tf-graph-inspector"
        :selection="selectedNode"
        :sources="sources"
        :accounts="deployAccounts"
        :sites="sites"
        :groups="groups"
        :selected-keys="selectedKeys"
        :max-domains="maxDomains"
        :summary="summary"
        :recommendation="recommendation"
        :warnings="warnings"
        :dirty="dirty"
        :loading="loading"
        :strategy="strategy"
        :extra-domains="extraDomains"
        :site-domains="siteDomains"
        :key-type="keyType"
        @update-source="updateSource"
        @remove-source="removeSource"
        @toggle-site="toggleSite"
        @assign-site="assignSite"
        @remove-site-from-group="removeSiteFromGroup"
        @rename-group="renameGroup"
        @set-group-extras="setGroupExtras"
        @set-site-domains="setSiteDomains"
        @apply-recommendation="applyRecommendation"
        @refresh="readSites"
        @close="collapseInspector"
      />
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Expand } from '@element-plus/icons-vue'
import TargetFlowCanvas from './TargetFlowCanvas.vue'
import TargetFlowInspector from './TargetFlowInspector.vue'
import { useTargetFlowPlan } from '../composables/useTargetFlowPlan'
import { isTargetFlowSource, normalizeDeployConfig, siteFieldOf } from '../deployConfig'
import { readStorage, writeStorage } from '../storage'
import type {
  CertStrategy,
  ChallengeType,
  DeployAccount,
  FlowMode,
  SiteSelectionMode,
  TargetFlowConfig,
  TargetFlowNodeSelection
} from '../types'

const config = defineModel<TargetFlowConfig>({ required: true })
const props = defineProps<{
  deployAccounts: DeployAccount[]
  publicCa: boolean
  noKeyStorage?: boolean
  keyType?: string
  flowMode?: FlowMode
  challenge?: ChallengeType
  fullscreen?: boolean
}>()

const deployAccounts = computed(() => props.deployAccounts)
const supportedTargetAccounts = computed(() => props.deployAccounts.filter(isTargetFlowSource))
const availableTargetAccounts = computed(() => {
  const used = new Set((config.value.sources || []).map((source) => source.deploy_account_id))
  return supportedTargetAccounts.value.filter((account) => !used.has(account.id))
})

const plan = useTargetFlowPlan({
  config,
  publicCa: () => props.publicCa,
  noKeyStorage: () => !!props.noKeyStorage,
  flowMode: () => props.flowMode,
  challenge: () => props.challenge
})

const {
  sites,
  groups,
  recommendation,
  warnings,
  loading,
  error,
  dirty,
  summary,
  selectedKeys,
  start,
  preview,
  replan,
  ensureFresh,
  markDirty,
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
  setGroupExtras
} = plan

const sources = computed(() => config.value.sources || [])
const strategy = computed<CertStrategy>(() => config.value.policy?.strategy || 'smart')
const maxDomains = computed(() => config.value.policy?.max_domains_per_cert || 100)
const extraDomains = computed(() => config.value.policy?.extra_domains || {})
const siteDomains = computed(() => config.value.site_domains || {})
const selectionMode = computed<SiteSelectionMode>(() =>
  config.value.selection?.mode === 'selected' ? 'selected' : 'all'
)

const { t } = useI18n()

const selectedNode = ref<TargetFlowNodeSelection | null>({ kind: 'plan', id: 'plan' })
const focusSourceId = ref<number | null>(null)
const INSPECTOR_COLLAPSED_KEY = 'lactssl.targetFlow.inspectorCollapsed'
// 详情改为浮层抽屉后，首次进入默认收起，把完整宽度还给画布；点击节点会自动展开。
const storedInspectorCollapsed = readStorage(INSPECTOR_COLLAPSED_KEY)
const inspectorCollapsed = ref(
  storedInspectorCollapsed === null ? true : storedInspectorCollapsed === '1'
)
const includeText = ref((config.value.selection?.include_domains || []).join('\n'))
const excludeText = ref((config.value.selection?.exclude_domains || []).join('\n'))

function splitDomains(text: string): string[] {
  return text
    .split(/[\n,;]/)
    .map((item) => item.trim())
    .filter(Boolean)
}

function applyInclude(text: string): void {
  includeText.value = text
  setIncludeDomains(splitDomains(text))
}

function applyExclude(text: string): void {
  excludeText.value = text
  setExcludeDomains(splitDomains(text))
}

function onSelectNode(selection: TargetFlowNodeSelection): void {
  selectedNode.value = selection
  inspectorCollapsed.value = false
  if (selection.kind !== 'source') focusSourceId.value = null
}

function onFocusSource(id: number | null): void {
  focusSourceId.value = id
}

function addSource(accountID: number): void {
  const account = supportedTargetAccounts.value.find((item) => item.id === accountID)
  if (!account) return
  const deployConfig = normalizeDeployConfig(account.type, account.config)
  const field = siteFieldOf(account, deployConfig)
  if (field) delete deployConfig[field]
  config.value.sources = [
    ...(config.value.sources || []),
    { deploy_account_id: account.id, deploy_config: deployConfig }
  ]
  selectedNode.value = { kind: 'source', id: String(account.id) }
  focusSourceId.value = account.id
  // 新增目标后交给防抖触发一次 discover，省去用户再点「读取网站」。
  markDirty(true)
}

function removeSource(index: number): void {
  const next = (config.value.sources || []).filter((_, itemIndex) => itemIndex !== index)
  config.value.sources = next
  if (selectedNode.value?.kind === 'source') {
    selectedNode.value = { kind: 'plan', id: 'plan' }
  }
  focusSourceId.value = null
  if (!next.length) {
    collapseInspector()
    // 没有来源时 preview() 会清空站点/分组并停掉在途请求。
    void preview()
    return
  }
  markDirty(true)
}

function updateSource(index: number, source: { deploy_account_id: number; deploy_config: Record<string, string> }): void {
  const previous = config.value.sources?.[index]
  if (!previous) return
  const accountChanged = previous.deploy_account_id !== source.deploy_account_id
  const next = [...(config.value.sources || [])]
  next[index] = source
  config.value.sources = next
  // 部署参数变化只需用缓存站点重算分组；切换账号必须重新读取站点。
  markDirty(accountChanged)
}

function onMoveSite(siteKey: string, groupKey: string): void {
  const group = groups.value.find((item) => item.key === groupKey)
  if (!group) return
  if (!selectedKeys.value.includes(siteKey)) {
    const site = sites.value.find((item) => item.key === siteKey)
    if (site) toggleSite(site)
  }
  assignSiteToGroup(siteKey, group.label)
  selectedNode.value = { kind: 'group', id: `custom:${group.label}` }
  inspectorCollapsed.value = false
}

function assignSite(siteKey: string, groupLabel: string): void {
  if (!selectedKeys.value.includes(siteKey)) {
    const site = sites.value.find((item) => item.key === siteKey)
    if (site) toggleSite(site)
  }
  assignSiteToGroup(siteKey, groupLabel)
  inspectorCollapsed.value = false
}

function collapseInspector(): void {
  inspectorCollapsed.value = true
  // 折叠时回到执行计划概览，重新展开不会停留在已消失的节点上。
  selectedNode.value = { kind: 'plan', id: 'plan' }
}

function expandInspector(): void {
  inspectorCollapsed.value = false
}

function readSites(): void {
  if (!sources.value.length) return
  void preview()
}

// 切换证书分配策略后立即用已读取的站点重算预览，不必再手动点刷新按钮；
// 这里不重新访问目标（discover），避免目标临时不可达时误报“没有可部署的网站”。
function onStrategyChange(strategy: CertStrategy): void {
  selectStrategy(strategy)
  if (!sources.value.length || !sites.value.length) return
  void replan()
}

watch(
  () => props.noKeyStorage,
  () => markDirty()
)
watch(
  () => props.publicCa,
  () => markDirty(true)
)
watch(
  () => [props.flowMode, props.challenge],
  () => markDirty(true)
)
watch(
  () => (config.value.selection?.include_domains || []).join('\n'),
  (value) => {
    includeText.value = value
  }
)
watch(
  () => (config.value.selection?.exclude_domains || []).join('\n'),
  (value) => {
    excludeText.value = value
  }
)
watch(inspectorCollapsed, (collapsed) => {
  writeStorage(INSPECTOR_COLLAPSED_KEY, collapsed ? '1' : '0')
})

onMounted(() => {
  void start()
})

defineExpose({
  ensureFresh: () => ensureFresh(),
  refresh: () => preview()
})
</script>

<style scoped>
.target-flow-editor {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}
.tf-graph-body {
  position: relative;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  align-items: stretch;
  min-height: 560px;
}
.tf-graph-canvas {
  min-width: 0;
  height: calc(100vh - 250px);
  min-height: 560px;
}
/* 检查器改为浮层抽屉：不再占用栅格宽度，收起后画布获得整行宽度。 */
.tf-graph-inspector {
  position: absolute;
  top: 0;
  right: 0;
  bottom: 0;
  z-index: 8;
  width: min(340px, calc(100% - 72px));
  height: auto;
  min-height: 0;
  border-radius: 12px 0 0 12px;
  box-shadow: -12px 0 30px rgba(15, 23, 42, 0.14);
}
.tf-inspector-open-badge {
  display: inline-flex;
}
.tf-inspector-open-badge :deep(.el-badge__content) {
  transform: translateY(-2px);
}
/* 折叠后的恢复入口：放在画布 HUD 刷新按钮右侧。 */
.tf-inspector-open {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 24px;
  padding: 0 10px;
  border: 1px solid var(--kp-border);
  border-radius: 12px;
  background: #fff;
  color: #2563eb;
  font-size: 12px;
  cursor: pointer;
  transition: background-color 0.15s ease, color 0.15s ease, border-color 0.15s ease;
}
.tf-inspector-open:hover {
  background: #eff5ff;
  border-color: #bfdbfe;
  color: #1d4ed8;
}
.tf-inspector-open span {
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
}
/* 全屏弹窗在宽屏下已有确定高度：画布直接填满可用工作区，不再用 100vh 估算。 */
@media (min-width: 1441px) {
  .target-flow-editor.is-fullscreen {
    height: 100%;
  }
  .target-flow-editor.is-fullscreen .tf-graph-body {
    flex: 1 1 auto;
    min-height: 560px;
  }
  .target-flow-editor.is-fullscreen .tf-graph-canvas,
  .target-flow-editor.is-fullscreen .tf-graph-inspector {
    height: 100%;
    min-height: 0;
  }
}
</style>
