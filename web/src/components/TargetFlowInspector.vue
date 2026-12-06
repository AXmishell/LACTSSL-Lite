<template>
  <aside class="tf-inspector">
    <header class="tf-inspector-head">
      <div class="tf-inspector-heading">
        <span class="tf-inspector-kind">{{ headerKind }}</span>
        <strong class="tf-inspector-title" :title="headerTitle">{{ headerTitle }}</strong>
      </div>
      <el-button
        text
        circle
        size="small"
        :icon="Fold"
        :aria-label="t('tasks.betaGraphCollapse')"
        :title="t('tasks.betaGraphCollapse')"
        @click="emit('close')"
      />
    </header>

    <div class="tf-inspector-body">
      <template v-if="view === 'overview'">
        <section class="tf-section">
          <div class="tf-section-head">
            <span>{{ t('tasks.betaGraphPlan') }}</span>
            <el-tag v-if="dirty" size="small" type="warning" effect="plain">
              {{ t('tasks.betaGraphStale') }}
            </el-tag>
            <el-tag v-else size="small" type="success" effect="plain">
              {{ t('tasks.betaGraphFresh') }}
            </el-tag>
          </div>
          <p class="tf-hint">{{ t('tasks.betaGraphHint') }}</p>
        </section>

        <section class="tf-section">
          <div class="tf-section-head">
            <span>{{ t('tasks.betaStrategy') }}</span>
            <el-tag size="small" effect="plain">{{ strategyLabel(strategy) }}</el-tag>
          </div>
          <template v-if="showRecommendation">
            <p class="tf-recommendation">{{ recommendationTitle }}</p>
            <ul v-if="recommendationReasons.length" class="tf-reasons">
              <li v-for="reason in recommendationReasons" :key="reason">{{ reason }}</li>
            </ul>
            <el-button
              v-if="showApplyRecommendation"
              size="small"
              type="primary"
              plain
              @click="emit('apply-recommendation')"
            >
              {{ t('tasks.betaApplyRecommendation') }}
            </el-button>
          </template>
        </section>

        <section class="tf-section">
          <div class="tf-section-head">
            <span>{{ t('tasks.betaGraphRisks') }}</span>
            <el-tag v-if="riskItems.length" size="small" type="warning" effect="plain">
              {{ t('tasks.betaGraphRiskCount', { count: riskItems.length }) }}
            </el-tag>
          </div>
          <div v-if="!riskItems.length" class="tf-muted">{{ t('tasks.betaGraphNoWarnings') }}</div>
          <ul v-else class="tf-risk-list">
            <li v-for="item in riskItems" :key="item">
              <el-icon class="tf-risk-icon"><Warning /></el-icon>
              <span>{{ item }}</span>
            </li>
          </ul>
          <el-button size="small" :icon="Refresh" :loading="loading" @click="emit('refresh')">
            {{ t('tasks.betaRefreshPreview') }}
          </el-button>
        </section>

        <p class="tf-hint">{{ t('tasks.betaGraphSelectNode') }}</p>
      </template>

      <template v-else-if="view === 'source'">
        <template v-if="selectedSource">
          <section class="tf-section">
            <div class="tf-section-head">
              <span>{{ t('tasks.betaGraphSource') }}</span>
              <el-tag v-if="sourceAccount" size="small" effect="plain">
                {{ deployLabel(sourceAccount.type) }}
              </el-tag>
            </div>
            <label class="tf-label">{{ t('tasks.betaTargetPlaceholder') }}</label>
            <el-select
              :model-value="selectedSource.deploy_account_id || undefined"
              :placeholder="t('tasks.betaTargetPlaceholder')"
              filterable
              style="width: 100%"
              @change="changeSourceAccount"
            >
              <el-option
                v-for="account in accountOptions"
                :key="account.id"
                :label="sourceAccountLabel(account)"
                :value="account.id"
              />
              <el-option
                v-if="sourceAccountMissing"
                :key="`missing-${selectedSource.deploy_account_id}`"
                :label="`#${selectedSource.deploy_account_id} · ${t('common.unknown')}`"
                :value="selectedSource.deploy_account_id"
              />
            </el-select>
            <div v-if="sourceAccount && sourceSiteField" class="tf-muted">
              {{ sourceSiteField }}
            </div>
            <div v-if="sourceAccount && !isTargetFlowSource(sourceAccount)" class="tf-warning-row">
              {{ t('tasks.betaUnsupportedTarget') }}
            </div>
            <div v-else-if="sourceAccount && !sourceSiteField" class="tf-warning-row">
              {{ t('tasks.betaTargetNotSite') }}
            </div>
          </section>

          <section v-if="sourceAccount" class="tf-section">
            <el-form label-position="top" class="tf-deploy-form">
              <DeployConfigFields
                :account-type="sourceAccount.type"
                :account-id="sourceAccount.id"
                :model-value="selectedSource.deploy_config || {}"
                :exclude-keys="sourceSiteField ? [sourceSiteField] : []"
                @update:model-value="updateSourceConfig"
              />
            </el-form>
            <div v-if="keyType === 'sm2'" class="tf-warning-row">
              {{ t('tasks.keyTypeSM2DeployHint') }}
            </div>
          </section>

          <section class="tf-section">
            <el-button text type="danger" size="small" :icon="Delete" @click="removeSelectedSource">
              {{ t('common.delete') }}
            </el-button>
          </section>
        </template>
      </template>

      <template v-else-if="view === 'site'">
        <template v-if="selectedSite">
          <section class="tf-section">
            <div class="tf-section-head">
              <span>{{ t('tasks.betaGraphSite') }}</span>
              <el-tag :type="siteStatusType(selectedSite.status)" size="small" effect="light">
                {{ siteStatusLabel(selectedSite.status) }}
              </el-tag>
            </div>
            <dl class="tf-kv">
              <dt>{{ t('common.name') }}</dt>
              <dd>{{ selectedSite.name || t('common.none') }}</dd>
              <dt>{{ t('tasks.betaSiteSource') }}</dt>
              <dd>{{ selectedSite.account_name || t('common.unknown') }}</dd>
            </dl>
            <div class="tf-site-value tf-mono">{{ selectedSite.value }}</div>
            <div class="tf-toggle-row">
              <span class="tf-label">{{ t('tasks.betaSelectionSelected') }}</span>
              <el-switch
                :model-value="isSiteSelected(selectedSite)"
                :disabled="selectedSite.status === 'invalid'"
                @change="emit('toggle-site', selectedSite)"
              />
            </div>
          </section>

          <section class="tf-section">
            <div class="tf-section-head">{{ t('tasks.betaSiteDomains') }}</div>
            <div v-if="selectedSite.domains && selectedSite.domains.length" class="tf-tags">
              <el-tag v-for="domain in selectedSite.domains" :key="domain" size="small" effect="plain">
                {{ domain }}
              </el-tag>
            </div>
            <div v-else class="tf-muted">{{ t('common.none') }}</div>
          </section>

          <section v-if="excludedSiteDomains.length" class="tf-section tf-section-excluded">
            <div class="tf-section-head">
              <span>{{ t('tasks.betaSiteExcludedDomains') }}</span>
              <el-tag size="small" type="info" effect="plain">{{ t('tasks.betaDomainExcluded') }}</el-tag>
            </div>
            <div class="tf-tags">
              <el-tag
                v-for="domain in excludedSiteDomains"
                :key="domain"
                size="small"
                type="info"
                effect="plain"
                class="tf-excluded-tag"
              >
                {{ domain }}
              </el-tag>
            </div>
          </section>

          <section class="tf-section">
            <div class="tf-section-head">{{ t('tasks.betaSiteManualDomains') }}</div>
            <el-input
              v-model="siteDomainsDraft"
              type="textarea"
              :rows="2"
              :placeholder="t('tasks.betaSiteManualDomainsPlaceholder')"
            />
            <p class="tf-hint">{{ t('tasks.betaSiteManualDomainsHint') }}</p>
            <div class="tf-actions">
              <el-button size="small" type="primary" plain @click="applySiteDomains">
                {{ t('tasks.betaGraphApplyFilter') }}
              </el-button>
              <el-button size="small" text @click="clearSiteDomains">
                {{ t('tasks.betaSiteManualDomainsClear') }}
              </el-button>
            </div>
          </section>

          <section class="tf-section">
            <div class="tf-section-head">{{ t('tasks.betaGraphRisks') }}</div>
            <div v-if="!selectedSite.warnings || !selectedSite.warnings.length" class="tf-muted">
              {{ t('tasks.betaGraphNoWarnings') }}
            </div>
            <ul v-else class="tf-risk-list">
              <li v-for="warning in selectedSite.warnings" :key="warning">
                <el-icon class="tf-risk-icon"><Warning /></el-icon>
                <span>{{ warning }}</span>
              </li>
            </ul>
          </section>

          <section v-if="strategy === 'custom'" class="tf-section">
            <label class="tf-label">{{ t('tasks.betaGraphAssignGroup') }}</label>
            <el-select
              :model-value="siteGroupLabel || undefined"
              :placeholder="t('tasks.betaGraphAssignGroup')"
              filterable
              style="width: 100%"
              @change="assignSite"
            >
              <el-option v-for="label in groupLabels" :key="label" :label="label" :value="label" />
            </el-select>
          </section>
        </template>
      </template>

      <template v-else-if="view === 'group'">
        <template v-if="selectedGroup">
          <section class="tf-section">
            <div class="tf-section-head">
              <span>{{ t('tasks.betaGraphGroup') }}</span>
              <el-tag v-if="selectedGroup.reuse_cert_id" type="success" size="small" effect="light">
                {{ t('tasks.betaReuseCert') }}
              </el-tag>
            </div>
            <label class="tf-label">{{ t('tasks.betaGraphGroupName') }}</label>
            <el-input
              v-if="strategy === 'custom'"
              v-model="groupNameDraft"
              size="small"
              @change="commitGroupName"
            />
            <div v-else class="tf-group-name">{{ selectedGroup.label }}</div>

            <div class="tf-cap-head">
              <span>{{ t('tasks.betaGraphCap') }}</span>
              <span class="tf-cap-count" :class="capTone">{{ capCount }} / {{ capLimit }}</span>
            </div>
            <div class="tf-progress" :class="capTone">
              <span :style="{ width: `${capPercent}%` }"></span>
            </div>
          </section>

          <section class="tf-section">
            <div class="tf-section-head">{{ t('tasks.betaSiteDomains') }}</div>
            <div v-if="selectedGroup.domains && selectedGroup.domains.length" class="tf-tags">
              <el-tag v-for="domain in selectedGroup.domains" :key="domain" size="small" effect="plain">
                {{ domain }}
              </el-tag>
            </div>
            <div v-else class="tf-muted">{{ t('common.none') }}</div>
          </section>

          <section class="tf-section">
            <div class="tf-section-head">
              <span>{{ t('tasks.betaGroupSites') }}</span>
              <span class="tf-muted">
                {{ t('tasks.betaGroupSiteCount', { count: selectedGroup.sites ? selectedGroup.sites.length : 0 }) }}
              </span>
            </div>
            <div v-if="!selectedGroup.sites || !selectedGroup.sites.length" class="tf-muted">
              {{ t('tasks.betaGraphEmptySites') }}
            </div>
            <div v-for="site in selectedGroup.sites || []" :key="site.key" class="tf-group-site">
              <div class="tf-group-site-main">
                <span class="tf-group-site-name">{{ site.name || site.value }}</span>
                <span class="tf-mono">{{ site.value }}</span>
              </div>
              <el-button
                v-if="strategy === 'custom'"
                text
                type="danger"
                size="small"
                @click="emit('remove-site-from-group', site.key)"
              >
                {{ t('tasks.betaGraphRemoveFromGroup') }}
              </el-button>
            </div>
          </section>

          <section class="tf-section">
            <label class="tf-label">{{ t('tasks.betaExtraDomains') }}</label>
            <el-input
              v-model="extrasDraft"
              type="textarea"
              :rows="2"
              :placeholder="t('tasks.betaExtraDomainsPlaceholder')"
              @change="commitExtras"
            />
            <div v-if="selectedGroup.reuse_cert_id" class="tf-reuse">
              {{ t('tasks.betaReuseCert') }} #{{ selectedGroup.reuse_cert_id }}
            </div>
            <div v-if="selectedGroup.warnings && selectedGroup.warnings.length" class="tf-subhead">
              {{ t('tasks.betaGraphRisks') }}
            </div>
            <ul v-if="selectedGroup.warnings && selectedGroup.warnings.length" class="tf-risk-list">
              <li v-for="warning in selectedGroup.warnings" :key="warning">
                <el-icon class="tf-risk-icon"><Warning /></el-icon>
                <span>{{ warning }}</span>
              </li>
            </ul>
          </section>
        </template>
      </template>
    </div>
  </aside>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Delete, Fold, Refresh, Warning } from '@element-plus/icons-vue'
import DeployConfigFields from './DeployConfigFields.vue'
import { deployLabel, isTargetFlowSource, normalizeDeployConfig, siteFieldOf } from '../deployConfig'
import type {
  CertGroup,
  CertStrategy,
  DeployAccount,
  StrategyRecommendation,
  TargetFlowGraphSummary,
  TargetFlowNodeSelection,
  TargetSite,
  TargetSource
} from '../types'

const props = defineProps<{
  selection: TargetFlowNodeSelection | null
  sources: TargetSource[]
  accounts: DeployAccount[]
  sites: TargetSite[]
  groups: CertGroup[]
  selectedKeys: string[]
  maxDomains: number
  summary: TargetFlowGraphSummary
  recommendation: StrategyRecommendation | null
  warnings: string[]
  dirty: boolean
  loading: boolean
  strategy: CertStrategy
  extraDomains: Record<string, string[]>
  siteDomains: Record<string, string[]>
  keyType?: string
}>()

const emit = defineEmits<{
  (event: 'update-source', index: number, source: TargetSource): void
  (event: 'remove-source', index: number): void
  (event: 'toggle-site', site: TargetSite): void
  (event: 'assign-site', siteKey: string, groupLabel: string): void
  (event: 'remove-site-from-group', siteKey: string): void
  (event: 'rename-group', groupLabel: string, nextLabel: string): void
  (event: 'set-group-extras', groupKey: string, domains: string[]): void
  (event: 'set-site-domains', siteKey: string, domains: string[]): void
  (event: 'apply-recommendation'): void
  (event: 'refresh'): void
  (event: 'close'): void
}>()

const { t } = useI18n()

const strategyLabels: Record<CertStrategy, string> = {
  smart: 'tasks.betaStrategySmart',
  per_site: 'tasks.betaStrategyPerSite',
  per_base_domain: 'tasks.betaStrategyPerBaseDomain',
  wildcard: 'tasks.betaStrategyWildcard',
  single: 'tasks.betaStrategySingle',
  per_source: 'tasks.betaStrategyPerSource',
  custom: 'tasks.betaStrategyCustom'
}

const selectedSourceIndex = computed<number>(() => {
  if (!props.selection || props.selection.kind !== 'source') return -1
  return findSourceIndex(props.selection.id)
})

const selectedSource = computed<TargetSource | null>(() => {
  if (selectedSourceIndex.value < 0) return null
  return props.sources[selectedSourceIndex.value] || null
})

const sourceAccount = computed<DeployAccount | undefined>(() => {
  if (!selectedSource.value) return undefined
  return props.accounts.find((account) => account.id === selectedSource.value?.deploy_account_id)
})

const sourceAccountMissing = computed(() => {
  if (!selectedSource.value || !selectedSource.value.deploy_account_id) return false
  return !props.accounts.some((account) => account.id === selectedSource.value?.deploy_account_id)
})

// 历史任务可能保存了当前插件不再支持的目标；保留当前项可查看和改选，但不再展示其它不支持项。
const accountOptions = computed(() => {
  const currentId = selectedSource.value?.deploy_account_id
  return props.accounts.filter((account) => isTargetFlowSource(account) || account.id === currentId)
})

const sourceSiteField = computed(() => {
  if (!selectedSource.value) return ''
  return siteFieldOf(sourceAccount.value, selectedSource.value.deploy_config || {})
})

const selectedSite = computed<TargetSite | null>(() => {
  if (!props.selection || props.selection.kind !== 'site') return null
  return findSite(props.selection.id) || null
})

const excludedSiteDomains = computed(() => selectedSite.value?.excluded_domains || [])

const selectedGroup = computed<CertGroup | null>(() => {
  if (!props.selection || props.selection.kind !== 'group') return null
  return findGroup(props.selection.id) || null
})

const view = computed<'overview' | 'source' | 'site' | 'group'>(() => {
  if (!props.selection || props.selection.kind === 'plan') return 'overview'
  if (props.selection.kind === 'source' && selectedSource.value) return 'source'
  if (props.selection.kind === 'site' && selectedSite.value) return 'site'
  if (props.selection.kind === 'group' && selectedGroup.value) return 'group'
  return 'overview'
})

const headerKind = computed(() => {
  if (view.value === 'source') return t('tasks.betaGraphSource')
  if (view.value === 'site') return t('tasks.betaGraphSite')
  if (view.value === 'group') return t('tasks.betaGraphGroup')
  return t('tasks.betaGraphDetail')
})

const headerTitle = computed(() => {
  if (view.value === 'source') {
    return sourceAccount.value?.name || t('tasks.betaGraphSource')
  }
  if (view.value === 'site') {
    return selectedSite.value?.name || selectedSite.value?.value || t('tasks.betaGraphSite')
  }
  if (view.value === 'group') {
    return selectedGroup.value?.label || t('tasks.betaGraphGroup')
  }
  return t('tasks.betaGraphPlan')
})

const recommendationTitle = computed(() => {
  if (!props.recommendation) return ''
  return t('tasks.betaRecommendation', { strategy: strategyLabel(props.recommendation.strategy) })
})

const recommendationReasons = computed(() => props.recommendation?.reasons || [])

// 推荐策略与当前策略一致时不再展示推荐块，避免与当前策略标签重复。
const showRecommendation = computed(() => {
  return !!props.recommendation && props.recommendation.strategy !== props.strategy
})

const showApplyRecommendation = computed(() => {
  return !!props.recommendation && props.recommendation.strategy !== props.strategy
})

const riskItems = computed(() => {
  const items: string[] = []
  const add = (values?: string[]) => {
    for (const value of values || []) {
      const text = String(value || '').trim()
      if (text && !items.includes(text)) items.push(text)
    }
  }
  add(props.warnings)
  add(props.recommendation?.warnings)
  for (const site of props.sites) add(site.warnings)
  for (const group of props.groups) add(group.warnings)
  return items
})

const groupLabels = computed(() => {
  const labels: string[] = []
  for (const group of props.groups) {
    const label = (group.label || '').trim()
    if (label && !labels.includes(label)) labels.push(label)
  }
  return labels
})

const siteGroupLabel = computed(() => {
  if (!selectedSite.value) return ''
  const group = props.groups.find((item) => (item.sites || []).some((site) => site.key === selectedSite.value?.key))
  return group?.label || ''
})

const groupNameDraft = ref('')
const extrasDraft = ref('')
const siteDomainsDraft = ref('')

watch(
  () => selectedGroup.value?.label || '',
  (label) => {
    groupNameDraft.value = label
  },
  { immediate: true }
)

watch(
  () => {
    if (!selectedGroup.value) return ''
    return (props.extraDomains?.[selectedGroup.value.key] || []).join('\n')
  },
  (text) => {
    extrasDraft.value = text
  },
  { immediate: true }
)

// 手动域名草稿同时跟随站点切换与配置回填，避免在不同站点间串值。
watch(
  () => {
    const key = selectedSite.value?.key || ''
    return [key, (props.siteDomains?.[key] || []).join('\n')] as [string, string]
  },
  ([, text]) => {
    siteDomainsDraft.value = text
  },
  { immediate: true }
)

const capLimit = computed(() => (props.maxDomains > 0 ? props.maxDomains : 100))
const capCount = computed(() => (selectedGroup.value?.domains || []).length)
const capPercent = computed(() => Math.min(100, Math.round((capCount.value / capLimit.value) * 100)))
const capTone = computed(() => {
  if (capCount.value > capLimit.value) return 'is-over'
  if (capPercent.value >= 80) return 'is-warn'
  return 'is-ok'
})

function strategyLabel(value: CertStrategy): string {
  return t(strategyLabels[value] || value)
}

function findSite(id: string): TargetSite | undefined {
  return (
    props.sites.find((site) => site.key === id) ||
    props.sites.find((site) => id === `site:${site.key}` || id === `site-${site.key}`) ||
    props.sites.find((site) => id.endsWith(`:${site.key}`) || id.endsWith(`-${site.key}`))
  )
}

function findGroup(id: string): CertGroup | undefined {
  return (
    props.groups.find((group) => group.key === id) ||
    props.groups.find((group) => group.label === id) ||
    props.groups.find((group) => id === `group:${group.key}` || id === `group-${group.key}`) ||
    props.groups.find((group) => id.endsWith(`:${group.key}`) || id.endsWith(`-${group.key}`))
  )
}

function findSourceIndex(id: string): number {
  const prefixed = id.match(/^(?:source|target)[:\-_]?/i)
  const bare = prefixed ? id.slice(prefixed[0].length) : id
  const candidates = [id, bare]
  // 画布用 deploy_account_id 作为目标节点 id；先按账号匹配，再兼容以序号标识的调用方。
  for (const candidate of candidates) {
    const index = props.sources.findIndex((source) => String(source.deploy_account_id) === candidate)
    if (index >= 0) return index
  }
  for (const candidate of candidates) {
    const index = props.sources.findIndex((_, itemIndex) => String(itemIndex) === candidate)
    if (index >= 0) return index
  }
  return -1
}

function isSiteSelected(site: TargetSite): boolean {
  return props.selectedKeys.includes(site.key)
}

function sourceAccountLabel(account: DeployAccount): string {
  const label = `${account.name} · ${deployLabel(account.type)}`
  return isTargetFlowSource(account) ? label : `${label} · ${t('tasks.betaUnsupportedTarget')}`
}

function changeSourceAccount(value: unknown): void {
  const index = selectedSourceIndex.value
  if (index < 0) return
  const account = props.accounts.find((item) => item.id === Number(value))
  if (!account) return
  const config = normalizeDeployConfig(account.type, account.config)
  const field = siteFieldOf(account, config)
  if (field) delete config[field]
  emit('update-source', index, {
    deploy_account_id: account.id,
    deploy_config: config
  })
}

function updateSourceConfig(value: Record<string, string>): void {
  const index = selectedSourceIndex.value
  if (index < 0 || !selectedSource.value) return
  emit('update-source', index, {
    ...selectedSource.value,
    deploy_config: value
  })
}

function removeSelectedSource(): void {
  if (selectedSourceIndex.value < 0) return
  emit('remove-source', selectedSourceIndex.value)
}

function assignSite(value: unknown): void {
  if (!selectedSite.value) return
  const label = String(value || '').trim()
  if (!label) return
  emit('assign-site', selectedSite.value.key, label)
}

function commitGroupName(): void {
  const group = selectedGroup.value
  if (!group) return
  const next = groupNameDraft.value.trim()
  if (!next || next === group.label) {
    groupNameDraft.value = group.label || ''
    return
  }
  emit('rename-group', group.label, next)
}

function commitExtras(): void {
  const group = selectedGroup.value
  if (!group) return
  emit('set-group-extras', group.key, splitDomains(extrasDraft.value))
}

function applySiteDomains(): void {
  const site = selectedSite.value
  if (!site) return
  emit('set-site-domains', site.key, splitDomains(siteDomainsDraft.value))
}

function clearSiteDomains(): void {
  const site = selectedSite.value
  if (!site) return
  siteDomainsDraft.value = ''
  emit('set-site-domains', site.key, [])
}

function splitDomains(text: string): string[] {
  const out: string[] = []
  for (const part of String(text || '').split(/[\n,;]/)) {
    const domain = part.trim()
    if (domain && !out.includes(domain)) out.push(domain)
  }
  return out
}

function siteStatusType(status: string): 'success' | 'warning' | 'info' | 'danger' {
  if (status === 'ready') return 'success'
  if (status === 'covered') return 'success'
  if (status === 'duplicate') return 'warning'
  if (status === 'invalid') return 'danger'
  return 'info'
}

function siteStatusLabel(status: string): string {
  const map: Record<string, string> = {
    ready: 'tasks.betaStatusReady',
    covered: 'tasks.betaStatusCovered',
    duplicate: 'tasks.betaStatusDuplicate',
    invalid: 'tasks.betaStatusInvalid',
    skipped: 'tasks.betaStatusSkipped'
  }
  return t(map[status] || status)
}
</script>

<style scoped>
.tf-inspector {
  display: flex;
  flex-direction: column;
  width: 100%;
  height: 100%;
  min-height: 0;
  border: 1px solid var(--kp-border);
  border-radius: 12px;
  background: var(--kp-card);
  overflow: hidden;
}

.tf-inspector-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex: none;
  padding: 10px 12px;
  border-bottom: 1px solid var(--kp-border);
  background: #fbfdff;
}

.tf-inspector-heading {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}

.tf-inspector-kind {
  font-size: 10px;
  font-weight: 700;
  color: var(--kp-muted);
  letter-spacing: 0.04em;
  text-transform: uppercase;
}

.tf-inspector-title {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 14px;
  color: var(--kp-text);
}

.tf-inspector-body {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.tf-section {
  display: flex;
  flex-direction: column;
  gap: 7px;
  min-width: 0;
}

.tf-section + .tf-section {
  padding-top: 11px;
  border-top: 1px dashed var(--kp-border);
}

.tf-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 12px;
  font-weight: 700;
  color: var(--kp-text);
}

.tf-metrics {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 6px;
}

.tf-metric {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 9px;
  border: 1px solid var(--kp-border);
  border-radius: 8px;
  background: #f8fafc;
  font-size: 11px;
  color: var(--kp-muted);
}

.tf-metric strong {
  font-size: 13px;
  color: var(--kp-text);
}

.tf-metric em {
  margin-left: 1px;
  font-size: 10px;
  font-style: normal;
  color: #94a3b8;
}

.tf-metric.is-risk {
  border-color: #fecaca;
  background: #fef2f2;
  color: #b91c1c;
}

.tf-metric.is-risk strong {
  color: #b91c1c;
}

.tf-hint {
  margin: 0;
  font-size: 11px;
  line-height: 1.55;
  color: var(--kp-muted);
}

.tf-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.tf-actions :deep(.el-button + .el-button) {
  margin-left: 0;
}

.tf-muted {
  font-size: 12px;
  color: var(--kp-muted);
  overflow-wrap: anywhere;
}

.tf-mono {
  overflow-wrap: anywhere;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11px;
  color: #64748b;
}

.tf-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--kp-text);
}

.tf-recommendation {
  margin: 0;
  font-size: 12px;
  line-height: 1.55;
  color: var(--kp-primary);
}

.tf-reasons {
  margin: 0;
  padding-left: 16px;
  font-size: 12px;
  line-height: 1.6;
  color: var(--kp-muted);
}

.tf-risk-list {
  display: flex;
  flex-direction: column;
  gap: 5px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.tf-risk-list li {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  font-size: 12px;
  line-height: 1.5;
  color: #b45309;
  overflow-wrap: anywhere;
}

.tf-risk-icon {
  flex: none;
  margin-top: 1px;
  color: var(--kp-amber);
}

.tf-warning-row {
  padding: 6px 8px;
  border: 1px solid #fde68a;
  border-radius: 7px;
  background: #fffbeb;
  font-size: 11px;
  line-height: 1.5;
  color: #b45309;
}

.tf-kv {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  gap: 5px 12px;
  margin: 0;
  font-size: 12px;
}

.tf-kv dt {
  color: var(--kp-muted);
}

.tf-kv dd {
  margin: 0;
  min-width: 0;
  color: var(--kp-text);
  overflow-wrap: anywhere;
}

.tf-site-value {
  padding: 6px 8px;
  border: 1px solid var(--kp-border);
  border-radius: 7px;
  background: #f8fafc;
}

.tf-toggle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 7px 9px;
  border: 1px solid var(--kp-border);
  border-radius: 8px;
  background: #fbfdff;
}

.tf-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}

/* 公共 CA 排除的域名（如 IP）：保留展示，弱化表示不参与证书申请。 */
.tf-section-excluded .tf-excluded-tag {
  border-style: dashed;
  background: transparent;
  color: #94a3b8;
}

.tf-deploy-form {
  display: flex;
  flex-direction: column;
}

.tf-deploy-form :deep(.el-form-item) {
  margin-bottom: 10px;
}

.tf-deploy-form :deep(.el-form-item:last-child) {
  margin-bottom: 0;
}

.tf-deploy-form :deep(.el-form-item__label) {
  padding-bottom: 3px;
  font-size: 12px;
  font-weight: 600;
  line-height: 1.4;
  color: var(--kp-text);
}

.tf-group-name {
  padding: 5px 8px;
  border: 1px solid var(--kp-border);
  border-radius: 7px;
  background: #f8fafc;
  font-size: 13px;
  font-weight: 600;
  color: var(--kp-text);
  overflow-wrap: anywhere;
}

.tf-cap-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11px;
  color: var(--kp-muted);
}

.tf-cap-count {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11px;
  font-weight: 600;
  color: var(--kp-text);
}

.tf-cap-count.is-warn {
  color: #b45309;
}

.tf-cap-count.is-over {
  color: #b91c1c;
}

.tf-progress {
  position: relative;
  height: 6px;
  overflow: hidden;
  border-radius: 999px;
  background: #eef2f7;
}

.tf-progress > span {
  display: block;
  height: 100%;
  border-radius: inherit;
  background: var(--kp-green);
  transition: width 0.2s ease;
}

.tf-progress.is-warn > span {
  background: var(--kp-amber);
}

.tf-progress.is-over > span {
  background: var(--kp-red);
}

.tf-group-site {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 8px;
  border: 1px solid var(--kp-border);
  border-radius: 8px;
  background: #fbfdff;
}

.tf-group-site-main {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.tf-group-site-name {
  font-size: 12px;
  font-weight: 600;
  color: var(--kp-text);
  overflow-wrap: anywhere;
}

.tf-reuse {
  font-size: 11px;
  color: var(--kp-green);
}

.tf-subhead {
  margin-top: 2px;
  font-size: 11px;
  font-weight: 700;
  color: var(--kp-muted);
}
</style>
