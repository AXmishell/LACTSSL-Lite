<template>
  <div class="tf-canvas" :class="{ 'is-dragging': dragActive, 'is-panning': panning }">
    <!-- HUD：固定顶栏，不随画布缩放，也不覆盖泳道 -->
    <div class="tf-hud">
      <span class="tf-hud-title">{{ t('tasks.betaGraphPlan') }}</span>
      <div class="tf-hud-pills">
        <span class="tf-hud-pill">
          <span class="tf-hud-pill-label">{{ t('tasks.betaGraphOrders') }}</span>
          <strong>{{ summary.orderCount }}</strong>
        </span>
        <span class="tf-hud-pill">
          <span class="tf-hud-pill-label">{{ t('tasks.betaGraphReuse') }}</span>
          <strong>{{ summary.reuseCount }}</strong>
        </span>
        <span class="tf-hud-pill" :class="{ 'is-risk': summary.riskCount > 0 }">
          <span class="tf-hud-pill-label">{{ t('tasks.betaGraphRisks') }}</span>
          <strong>{{ summary.riskCount }}</strong>
        </span>
      </div>
      <span class="tf-hud-spacer" aria-hidden="true"></span>

      <el-tooltip v-if="freshness === 'error'" :content="error || t('tasks.betaGraphRetry')" placement="bottom">
        <span class="tf-hud-state is-error">
          <el-icon><WarningFilled /></el-icon>
          <span class="tf-error-text">{{ error || t('tasks.betaGraphRetry') }}</span>
        </span>
      </el-tooltip>
      <span v-else-if="freshness === 'loading'" class="tf-hud-state is-loading">
        <el-icon class="is-loading"><Loading /></el-icon>
        <span>{{ t('tasks.betaGraphLoading') }}</span>
      </span>
      <span v-else-if="freshness === 'pending'" class="tf-hud-state">
        {{ t('tasks.betaStepPending') }}
      </span>
      <span v-else class="tf-hud-state" :class="freshness === 'stale' ? 'is-stale' : 'is-fresh'">
        {{ freshness === 'stale' ? t('tasks.betaGraphStale') : t('tasks.betaGraphFresh') }}
      </span>

      <el-tooltip :content="t('tasks.betaRefreshPreview')" placement="bottom">
        <span class="tf-hud-action">
          <el-button
            size="small"
            circle
            :icon="RefreshRight"
            :loading="loading"
            :disabled="!hasSources || loading"
            :aria-label="t('tasks.betaRefreshPreview')"
            @click="emit('refresh')"
          />
        </span>
      </el-tooltip>
    </div>

    <div ref="viewport" class="tf-viewport" @pointerdown="onBackgroundPointerDown">
      <div class="tf-stage" :style="stageStyle">
        <div ref="plane" class="tf-plane" :style="planeStyle">
          <div class="tf-lanes">
            <!-- 泳道 1：目标来源 -->
            <section class="tf-lane tf-lane-source" aria-labelledby="tf-lane-source-title">
              <header class="tf-lane-head">
                <div class="tf-lane-title-row">
                  <span id="tf-lane-source-title" class="tf-lane-title">{{ t('tasks.betaGraphTargets') }}</span>
                  <span class="tf-lane-count">{{ sources.length }}</span>
                </div>
                <div class="tf-lane-controls">
                  <el-tooltip
                    :disabled="availableAccounts.length > 0"
                    :content="t('tasks.betaNoSupportedTargets')"
                    placement="top"
                  >
                    <span class="tf-inline">
                      <el-dropdown trigger="click" :disabled="!availableAccounts.length" @command="addSource">
                        <el-button size="small" :icon="Plus" :disabled="!availableAccounts.length">
                          {{ t('tasks.betaAddTarget') }}
                        </el-button>
                        <template #dropdown>
                          <el-dropdown-menu>
                            <el-dropdown-item
                              v-for="account in availableAccounts"
                              :key="account.id"
                              :command="account.id"
                            >
                              <span class="tf-account-option">
                                <span class="tf-account-name">{{ account.name }}</span>
                                <span class="tf-account-type">{{ deployLabel(account.type) }}</span>
                              </span>
                            </el-dropdown-item>
                            <el-dropdown-item v-if="!availableAccounts.length" disabled>
                              {{ t('tasks.betaNoSupportedTargets') }}
                            </el-dropdown-item>
                          </el-dropdown-menu>
                        </template>
                      </el-dropdown>
                    </span>
                  </el-tooltip>
                </div>
              </header>
              <div v-if="!sources.length" class="tf-lane-empty">
                <el-tooltip
                  :disabled="availableAccounts.length > 0"
                  :content="t('tasks.betaNoSupportedTargets')"
                  placement="top"
                >
                  <span class="tf-ghost-wrap">
                    <el-dropdown trigger="click" :disabled="!availableAccounts.length" @command="addSource">
                      <button type="button" class="tf-ghost-node" :disabled="!availableAccounts.length">
                        <el-icon><Plus /></el-icon>
                        <span>{{ t('tasks.betaAddTarget') }}</span>
                      </button>
                      <template #dropdown>
                        <el-dropdown-menu>
                          <el-dropdown-item
                            v-for="account in availableAccounts"
                            :key="account.id"
                            :command="account.id"
                          >
                            <span class="tf-account-option">
                              <span class="tf-account-name">{{ account.name }}</span>
                              <span class="tf-account-type">{{ deployLabel(account.type) }}</span>
                            </span>
                          </el-dropdown-item>
                          <el-dropdown-item v-if="!availableAccounts.length" disabled>
                            {{ t('tasks.betaNoSupportedTargets') }}
                          </el-dropdown-item>
                        </el-dropdown-menu>
                      </template>
                    </el-dropdown>
                  </span>
                </el-tooltip>
              </div>
              <div
                v-for="(source, index) in sources"
                :key="sourceKey(source, index)"
                class="tf-card tf-source-card"
                :class="{ 'is-selected': isNodeSelected('source', String(source.deploy_account_id)), 'is-focused': isFocusedSource(source) }"
                data-node-kind="source"
                :data-node-id="String(source.deploy_account_id)"
                role="button"
                tabindex="0"
                @click="onSourceClick(source)"
                @keydown="onSourceKeydown($event, source)"
              >
                <div class="tf-source-top">
                  <span class="tf-kind-badge">{{ t('tasks.betaGraphSource') }}</span>
                  <span class="tf-source-index">#{{ index + 1 }}</span>
                </div>
                <div class="tf-source-name" :title="accountName(source)">{{ accountName(source) }}</div>
                <div class="tf-source-type">{{ sourceType(source) }}</div>
                <div class="tf-source-field">
                  <span class="tf-muted">{{ t('tasks.betaGraphSite') }}</span>
                  <span class="tf-source-field-value" :title="sourceField(source)">{{ sourceField(source) || '—' }}</span>
                </div>
                <div class="tf-source-foot">
                  <span class="tf-muted">{{ sourceSiteCount(source.deploy_account_id) }} {{ t('tasks.betaGraphSites') }}</span>
                </div>
                <div v-if="!sourceField(source)" class="tf-source-warn">{{ t('tasks.betaTargetNotSite') }}</div>
              </div>
            </section>

            <!-- 泳道 2：网站 -->
            <section
              class="tf-lane tf-lane-site"
              :class="{ 'is-compact': compactSites, 'is-collapsed': sitesCollapsed }"
              aria-labelledby="tf-lane-site-title"
            >
              <header class="tf-lane-head">
                <div class="tf-lane-title-row">
                  <span id="tf-lane-site-title" class="tf-lane-title">{{ t('tasks.betaGraphSites') }}</span>
                  <div class="tf-lane-title-actions">
                    <span class="tf-lane-count">{{ selectedKeys.length }} / {{ sites.length }}</span>
                    <el-tooltip
                      :content="sitesCollapsed ? t('tasks.betaGraphExpandSites') : t('tasks.betaGraphCollapseSites')"
                      placement="top"
                    >
                      <button
                        type="button"
                        class="tf-lane-toggle"
                        :aria-expanded="!sitesCollapsed"
                        aria-controls="tf-lane-site-body"
                        :aria-label="sitesCollapsed ? t('tasks.betaGraphExpandSites') : t('tasks.betaGraphCollapseSites')"
                        :disabled="dragActive"
                        @click="toggleSitesCollapsed"
                      >
                        <el-icon>
                          <ArrowDown v-if="sitesCollapsed" />
                          <ArrowUp v-else />
                        </el-icon>
                      </button>
                    </el-tooltip>
                  </div>
                </div>
                <div class="tf-lane-controls">
                  <el-popover
                    v-model:visible="selectionOpen"
                    placement="bottom-start"
                    :width="220"
                    trigger="click"
                  >
                    <template #reference>
                      <el-button size="small">
                        {{ t('tasks.betaGraphSelectionMode', { mode: selectionModeLabel }) }}
                      </el-button>
                    </template>
                    <div class="tf-menu-panel">
                      <el-radio-group :model-value="selectionMode" size="small" @change="changeSelectionMode">
                        <el-radio-button value="all">{{ t('tasks.betaGraphModeAll') }}</el-radio-button>
                        <el-radio-button value="selected">{{ t('tasks.betaGraphModeSelected') }}</el-radio-button>
                      </el-radio-group>
                      <div class="tf-menu-actions">
                        <el-button size="small" text @click="onSelectAll">{{ t('tasks.betaSelectAll') }}</el-button>
                        <el-button size="small" text @click="onClearSelection">
                          {{ t('tasks.betaClearSelection') }}
                        </el-button>
                      </div>
                    </div>
                  </el-popover>

                  <el-popover
                    v-model:visible="filterOpen"
                    placement="bottom-start"
                    :width="320"
                    trigger="click"
                  >
                    <template #reference>
                      <span class="tf-filter-trigger">
                        <el-badge :is-dot="hasFilterText" :offset="[-2, 2]">
                          <el-button size="small" :icon="Filter">{{ t('tasks.betaGraphFilter') }}</el-button>
                        </el-badge>
                      </span>
                    </template>
                    <div class="tf-filter-panel">
                      <label class="tf-filter-label">{{ t('tasks.betaInclude') }}</label>
                      <el-input
                        v-model="includeDraft"
                        type="textarea"
                        :rows="3"
                        :placeholder="t('tasks.betaIncludeDomains')"
                      />
                      <label class="tf-filter-label">{{ t('tasks.betaExclude') }}</label>
                      <el-input
                        v-model="excludeDraft"
                        type="textarea"
                        :rows="3"
                        :placeholder="t('tasks.betaExcludeDomains')"
                      />
                      <div class="tf-filter-actions">
                        <el-button size="small" type="primary" @click="applyFilters">
                          {{ t('tasks.betaGraphApplyFilter') }}
                        </el-button>
                      </div>
                    </div>
                  </el-popover>

                  <el-tooltip
                    :content="compactSites ? t('tasks.betaGraphComfortableSites') : t('tasks.betaGraphCompactSites')"
                    placement="top"
                  >
                    <span class="tf-inline">
                      <el-button
                        size="small"
                        circle
                        :icon="compactSites ? Expand : Fold"
                        :aria-label="compactSites ? t('tasks.betaGraphComfortableSites') : t('tasks.betaGraphCompactSites')"
                        :aria-pressed="compactSites ? 'true' : 'false'"
                        @click="toggleCompactSites"
                      />
                    </span>
                  </el-tooltip>
                </div>
              </header>
              <div v-if="!sitesCollapsed" id="tf-lane-site-body" class="tf-lane-body">
                <div v-if="!sites.length" class="tf-lane-empty">
                  <div v-if="!sources.length" class="tf-empty">{{ t('tasks.betaNoTargets') }}</div>
                  <el-tooltip v-else :disabled="!loading" :content="t('tasks.betaReading')" placement="top">
                    <button type="button" class="tf-ghost-node" :disabled="loading" @click="emit('read-sites')">
                      <el-icon :class="{ 'is-loading': loading }"><Refresh /></el-icon>
                      <span>{{ loading ? t('tasks.betaGraphLoading') : t('tasks.betaReadSites') }}</span>
                    </button>
                  </el-tooltip>
                </div>
                <div
                  v-for="site in sites"
                  :key="site.key"
                  class="tf-card tf-site-card"
                  :class="{
                    'is-selected': isSiteSelected(site),
                    'is-invalid': site.status === 'invalid',
                    'is-ghosted': dragActive && dragSiteKey === site.key
                  }"
                  data-node-kind="site"
                  :data-node-id="site.key"
                  role="button"
                  tabindex="0"
                  :aria-pressed="isSiteSelected(site) ? 'true' : 'false'"
                  :title="compactSites ? siteCompactTitle(site) : undefined"
                  @click="onSiteClick(site)"
                  @keydown="onSiteKeydown($event, site)"
                  @pointerdown="onSitePointerDown($event, site)"
                >
                  <div class="tf-site-row">
                    <span
                      class="tf-check"
                      :class="{ 'is-on': isSiteSelected(site), 'is-disabled': site.status === 'invalid' }"
                      aria-hidden="true"
                    >
                      <el-icon v-if="isSiteSelected(site)"><Check /></el-icon>
                    </span>
                    <div class="tf-site-main">
                      <div
                        class="tf-site-name"
                        :title="compactSites ? siteCompactTitle(site) : siteTitle(site)"
                      >{{ site.name || site.value }}</div>
                      <div v-if="site.name && site.name !== site.value" class="tf-site-value" :title="site.value">{{ site.value }}</div>
                    </div>
                    <span
                      class="tf-status-dot"
                      :class="'status-' + site.status"
                      :title="siteStatusLabel(site.status)"
                    ></span>
                    <el-icon
                      v-if="(site.warnings || []).length"
                      class="tf-warn-icon"
                      :title="warningsText(site.warnings)"
                    ><WarningFilled /></el-icon>
                    <button
                      v-if="compactSites && site.status === 'invalid'"
                      type="button"
                      class="tf-site-manual is-inline"
                      :title="t('tasks.betaSiteManualDomainsHint')"
                      @click.stop="openSiteDetails(site)"
                    >
                      {{ t('tasks.betaSiteManualDomains') }}
                    </button>
                  </div>
                  <div class="tf-site-meta" :class="{ 'is-single': sitesShareSource }">
                    <span v-if="!sitesShareSource" class="tf-site-source" :title="siteSourceName(site)">{{ siteSourceName(site) }}</span>
                    <span class="tf-site-status-text">{{ siteStatusLabel(site.status) }}</span>
                  </div>
                  <div class="tf-domains">
                    <span
                      v-for="domain in domainsOf(site).domains.slice(0, 4)"
                      :key="domain"
                      class="tf-domain"
                      :title="domain"
                    >{{ domain }}</span>
                    <span
                      v-if="domainsOf(site).domains.length > 4"
                      class="tf-more"
                      :title="domainsOf(site).domains.slice(4).join(', ')"
                    >
                      +{{ domainsOf(site).domains.length - 4 }}
                    </span>
                    <span
                      v-for="domain in domainsOf(site).excluded.slice(0, 2)"
                      :key="'excluded-' + domain"
                      class="tf-domain is-excluded"
                      :title="excludedDomainTitle(domain)"
                    >{{ domain }}</span>
                    <span
                      v-if="domainsOf(site).excluded.length > 2"
                      class="tf-more is-excluded"
                      :title="domainsOf(site).excluded.slice(2).join(', ')"
                    >
                      +{{ domainsOf(site).excluded.length - 2 }}
                    </span>
                    <span v-if="!domainsOf(site).domains.length && !domainsOf(site).excluded.length" class="tf-muted">—</span>
                  </div>
                  <button
                    v-if="site.status === 'invalid' && !compactSites"
                    type="button"
                    class="tf-site-manual"
                    :title="t('tasks.betaSiteManualDomainsHint')"
                    @click.stop="openSiteDetails(site)"
                  >
                    {{ t('tasks.betaSiteManualDomains') }}
                  </button>
                </div>
              </div>
            </section>

            <!-- 泳道 3：证书组 -->
            <section
              class="tf-lane tf-lane-group"
              :class="{ 'is-collapsed': groupsCollapsed }"
              aria-labelledby="tf-lane-group-title"
            >
              <header class="tf-lane-head">
                <div class="tf-lane-title-row">
                  <span id="tf-lane-group-title" class="tf-lane-title">{{ t('tasks.betaGraphGroups') }}</span>
                  <div class="tf-lane-title-actions">
                    <span class="tf-lane-count">{{ groups.length }}</span>
                    <el-tooltip
                      :content="groupsCollapsed ? t('tasks.betaGraphExpandGroups') : t('tasks.betaGraphCollapseGroups')"
                      placement="top"
                    >
                      <button
                        type="button"
                        class="tf-lane-toggle"
                        :aria-expanded="!groupsCollapsed"
                        aria-controls="tf-lane-group-body"
                        :aria-label="groupsCollapsed ? t('tasks.betaGraphExpandGroups') : t('tasks.betaGraphCollapseGroups')"
                        :disabled="dragActive"
                        @click="toggleGroupsCollapsed"
                      >
                        <el-icon>
                          <ArrowDown v-if="groupsCollapsed" />
                          <ArrowUp v-else />
                        </el-icon>
                      </button>
                    </el-tooltip>
                  </div>
                </div>
                <div class="tf-lane-controls">
                  <el-select
                    class="tf-strategy-select"
                    :model-value="strategy"
                    size="small"
                    :fit-input-width="false"
                    :aria-label="t('tasks.betaStrategy')"
                    @change="changeStrategy"
                  >
                    <el-option
                      v-for="item in strategies"
                      :key="item.value"
                      :label="t(item.label)"
                      :value="item.value"
                    >
                      <span class="tf-strategy-option">
                        <span class="tf-strategy-option-label">{{ t(item.label) }}</span>
                        <span class="tf-strategy-option-desc">{{ t(item.desc) }}</span>
                      </span>
                    </el-option>
                  </el-select>
                  <el-tooltip :content="t('tasks.betaMaxDomains')" placement="top">
                    <span class="tf-cap-control">
                      <span class="tf-cap-label">{{ t('tasks.betaGraphCap') }}</span>
                      <el-input-number
                        :model-value="maxDomains"
                        :min="1"
                        :max="500"
                        size="small"
                        controls-position="right"
                        class="tf-cap-input"
                        @change="changeMaxDomains"
                      />
                    </span>
                  </el-tooltip>
                </div>
              </header>

              <div
                v-if="!groupsCollapsed || dragActive"
                id="tf-lane-group-body"
                class="tf-lane-body"
              >
                <div v-if="dragActive" class="tf-drop-hint">{{ t('tasks.betaGraphDropHere') }}</div>
                <div v-if="!groups.length" class="tf-empty">
                  {{ loading ? t('tasks.betaGraphLoading') : t('tasks.betaGraphEmptyGroups') }}
                  <div class="tf-empty-sub">{{ t('tasks.betaGraphDropHere') }}</div>
                </div>
                <div
                  v-for="group in groups"
                  :key="group.key"
                  class="tf-card tf-group-card"
                  :class="{
                    'is-selected': isNodeSelected('group', group.key),
                    'is-drop-target': dragActive && dropGroupKey === group.key
                  }"
                  data-node-kind="group"
                  :data-node-id="group.key"
                  :data-group-key="group.key"
                  role="button"
                  tabindex="0"
                  @click="onGroupClick(group)"
                  @keydown="onGroupKeydown($event, group)"
                >
                  <div class="tf-group-top">
                    <span class="tf-group-label" :title="group.label">{{ group.label }}</span>
                    <span v-if="group.reuse_cert_id" class="tf-reuse" :title="'#' + group.reuse_cert_id">
                      {{ t('tasks.betaGraphReuse') }}
                    </span>
                    <el-icon
                      v-if="(group.warnings || []).length"
                      class="tf-warn-icon"
                      :title="warningsText(group.warnings)"
                    ><WarningFilled /></el-icon>
                  </div>

                  <div class="tf-group-meta">
                    <span>{{ t('tasks.betaGroupSiteCount', { count: group.sites.length }) }}</span>
                    <span>{{ t('tasks.betaGroupDomainCount', { count: group.domains.length }) }}</span>
                  </div>

                  <div class="tf-group-lines">
                    <div v-if="group.sites.length" class="tf-chips" :title="groupSitesTitle(group)">
                      <span
                        v-for="site in group.sites.slice(0, 8)"
                        :key="site.key"
                        class="tf-chip"
                      >{{ siteTitle(site) }}</span>
                      <span v-if="group.sites.length > 8" class="tf-chip is-more">+{{ group.sites.length - 8 }}</span>
                    </div>

                    <div class="tf-domains" :title="groupDomainsTitle(group)">
                      <span
                        v-for="domain in group.domains.slice(0, 6)"
                        :key="domain"
                        class="tf-domain"
                      >{{ domain }}</span>
                      <span v-if="group.domains.length > 6" class="tf-more">+{{ group.domains.length - 6 }}</span>
                      <span v-if="!group.domains.length" class="tf-muted">—</span>
                    </div>
                  </div>
                </div>
              </div>
            </section>
          </div>

          <svg class="tf-links" aria-hidden="true">
            <path
              v-for="link in links"
              :key="link.key"
              :d="link.d"
              class="tf-link"
              :class="['is-' + link.kind, { 'is-reuse': link.reuse }]"
            />
          </svg>
        </div>
      </div>
    </div>

    <div v-if="loading" class="tf-loading">
      <el-icon class="is-loading"><Loading /></el-icon>
      <span>{{ t('tasks.betaGraphLoading') }}</span>
    </div>

    <div class="tf-move-hint">{{ t('tasks.betaGraphMoveHint') }}</div>

    <div class="tf-zoom" role="group" :aria-label="t('tasks.betaGraphPlan')">
      <button
        type="button"
        class="tf-zoom-btn"
        :title="t('tasks.betaGraphZoomOut')"
        :aria-label="t('tasks.betaGraphZoomOut')"
        :disabled="zoom <= MIN_ZOOM"
        @click="stepZoom(-ZOOM_STEP)"
      >
        <el-icon><ZoomOut /></el-icon>
      </button>
      <span class="tf-zoom-value">{{ Math.round(zoom * 100) }}%</span>
      <button
        type="button"
        class="tf-zoom-btn"
        :title="t('tasks.betaGraphZoomIn')"
        :aria-label="t('tasks.betaGraphZoomIn')"
        :disabled="zoom >= MAX_ZOOM"
        @click="stepZoom(ZOOM_STEP)"
      >
        <el-icon><ZoomIn /></el-icon>
      </button>
      <button
        type="button"
        class="tf-zoom-btn tf-zoom-reset"
        :title="t('tasks.betaGraphFitView')"
        :aria-label="t('tasks.betaGraphFitView')"
        @click="fitView(true)"
      >
        <el-icon><Aim /></el-icon>
      </button>
    </div>

    <div v-if="ghost.visible" class="tf-ghost" :style="{ left: ghost.x + 'px', top: ghost.y + 'px' }">
      {{ ghost.label }}
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  Aim,
  ArrowDown,
  ArrowUp,
  Check,
  Expand,
  Filter,
  Fold,
  Loading,
  Plus,
  Refresh,
  RefreshRight,
  WarningFilled,
  ZoomIn,
  ZoomOut
} from '@element-plus/icons-vue'
import { deployLabel, siteFieldOf } from '../deployConfig'
import { readStorage, writeStorage } from '../storage'
import type {
  CertGroup,
  CertStrategy,
  DeployAccount,
  SiteSelectionMode,
  StrategyRecommendation,
  TargetFlowGraphSummary,
  TargetFlowNodeSelection,
  TargetSite,
  TargetSiteStatus,
  TargetSource
} from '../types'

interface Props {
  sources: TargetSource[]
  accounts: DeployAccount[]
  sites: TargetSite[]
  groups: CertGroup[]
  selectedKeys: string[]
  strategy: CertStrategy
  maxDomains: number
  loading: boolean
  dirty: boolean
  selection: TargetFlowNodeSelection | null
  focusSourceId: number | null
  availableAccounts: DeployAccount[]
  recommendation: StrategyRecommendation | null
  error: string
  selectionMode: SiteSelectionMode
  includeText: string
  excludeText: string
  summary: TargetFlowGraphSummary
}

const props = defineProps<Props>()

const emit = defineEmits<{
  'select-node': [selection: TargetFlowNodeSelection]
  'toggle-site': [site: TargetSite]
  'move-site-to-group': [siteKey: string, groupKey: string]
  'focus-source': [id: number | null]
  'add-source': [accountId: number]
  'read-sites': []
  'refresh': []
  'update:selectionMode': [mode: SiteSelectionMode]
  'select-all': []
  'clear-selection': []
  'update:include': [text: string]
  'update:exclude': [text: string]
  'update:strategy': [strategy: CertStrategy]
  'update:maxDomains': [n: number]
  'apply-recommendation': []
}>()

const { t } = useI18n()

const MIN_ZOOM = 0.4
const MAX_ZOOM = 1.4
const ZOOM_STEP = 0.1
const MIN_PLANE_WIDTH = 900
const SITE_DRAG_THRESHOLD = 4
const COMPACT_SITES_KEY = 'lactssl.targetFlow.compactSites'

// ---------- 缩放、滚动与尺寸 ----------

const viewport = ref<HTMLElement | null>(null)
const plane = ref<HTMLElement | null>(null)

const zoom = ref(1)
const viewportWidth = ref(0)
const planeHeight = ref(0)
const baseWidth = ref(MIN_PLANE_WIDTH)
const panning = ref(false)
// 用户手动缩放后，窗口尺寸变化不再强制回到适配比例。
const userZoomed = ref(false)

const planeStyle = computed(() => ({
  width: `${baseWidth.value}px`,
  transform: `scale(${zoom.value})`
}))

const stageStyle = computed(() => ({
  width: `${Math.max(baseWidth.value * zoom.value, viewportWidth.value)}px`,
  height: `${Math.max(planeHeight.value * zoom.value, 1)}px`
}))

function stepZoom(delta: number): void {
  userZoomed.value = true
  const next = Math.round((zoom.value + delta) * 10) / 10
  zoom.value = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, next))
}

// 按视口与画布实际高度计算缩放，让整张图尽量进入可视区域。
function fitView(forceScroll = false): void {
  if (!viewport.value) return
  const vw = viewport.value.clientWidth
  const vh = viewport.value.clientHeight
  if (vw <= 0 || vh <= 0 || !planeHeight.value || !baseWidth.value) return
  userZoomed.value = false
  const raw = Math.min(1, vw / baseWidth.value, vh / planeHeight.value)
  // 先向下取整到 1%，避免 100% 时因舍入导致 1px 溢出而出现滚动条。
  const next = Math.min(1, Math.max(MIN_ZOOM, Math.floor(raw * 100) / 100))
  const changed = Math.abs(next - zoom.value) >= 0.005
  if (changed) zoom.value = next
  if (!changed && !forceScroll) return
  void nextTick(() => {
    viewport.value?.scrollTo({ left: 0, top: 0 })
  })
}

let fitFrame = 0

function scheduleFit(): void {
  if (userZoomed.value || fitFrame) return
  fitFrame = requestAnimationFrame(() => {
    fitFrame = 0
    if (!userZoomed.value) fitView()
  })
}

function updateViewportSize(): void {
  if (!viewport.value) return
  viewportWidth.value = viewport.value.clientWidth
  const nextBase = Math.max(viewportWidth.value, MIN_PLANE_WIDTH)
  if (nextBase !== baseWidth.value) baseWidth.value = nextBase
  scheduleLinks()
  scheduleFit()
}

function measurePlane(): void {
  if (!plane.value) return
  const next = plane.value.offsetHeight
  if (next && Math.abs(next - planeHeight.value) > 0.5) planeHeight.value = next
}

// ---------- 派生数据 ----------

const selectedSet = computed(() => new Set(props.selectedKeys))
const accountMap = computed(() => new Map(props.accounts.map((account) => [account.id, account])))
const reuseGroupKeys = computed(() => new Set(props.groups.filter((group) => !!group.reuse_cert_id).map((group) => group.key)))
const siteCountMap = computed(() => {
  const counts = new Map<number, number>()
  for (const site of props.sites) counts.set(site.account_id, (counts.get(site.account_id) || 0) + 1)
  return counts
})
// 所有站点来自同一个来源时，每张卡不再重复显示来源名。
const sitesShareSource = computed(() => {
  if (!props.sites.length) return false
  const first = props.sites[0].account_id
  return props.sites.every((site) => site.account_id === first)
})
const groupBySite = computed(() => {
  const map = new Map<string, string>()
  for (const group of props.groups) {
    for (const site of group.sites || []) {
      if (!map.has(site.key)) map.set(site.key, group.key)
    }
  }
  return map
})

const strategies: Array<{ value: CertStrategy; label: string; desc: string }> = [
  { value: 'smart', label: 'tasks.betaStrategySmart', desc: 'tasks.betaStrategySmartDesc' },
  { value: 'per_site', label: 'tasks.betaStrategyPerSite', desc: 'tasks.betaStrategyPerSiteDesc' },
  { value: 'per_base_domain', label: 'tasks.betaStrategyPerBaseDomain', desc: 'tasks.betaStrategyPerBaseDomainDesc' },
  { value: 'wildcard', label: 'tasks.betaStrategyWildcard', desc: 'tasks.betaStrategyWildcardDesc' },
  { value: 'single', label: 'tasks.betaStrategySingle', desc: 'tasks.betaStrategySingleDesc' },
  { value: 'per_source', label: 'tasks.betaStrategyPerSource', desc: 'tasks.betaStrategyPerSourceDesc' },
  { value: 'custom', label: 'tasks.betaStrategyCustom', desc: 'tasks.betaStrategyCustomDesc' }
]

const hasSources = computed(() => props.sources.length > 0)
const selectionModeLabel = computed(() =>
  props.selectionMode === 'selected' ? t('tasks.betaGraphModeSelected') : t('tasks.betaGraphModeAll')
)

const freshness = computed<'fresh' | 'stale' | 'loading' | 'error' | 'pending'>(() => {
  if (props.error) return 'error'
  if (props.loading) return 'loading'
  if (!hasSources.value) return 'pending'
  return props.dirty ? 'stale' : 'fresh'
})

// ---------- 内嵌工具栏控件状态 ----------

const selectionOpen = ref(false)
const filterOpen = ref(false)
const includeDraft = ref(props.includeText)
const excludeDraft = ref(props.excludeText)

// 紧凑站点视图：隐藏次要信息，仅保留单行关键状态，偏好持久化。
const compactSites = ref(readStorage(COMPACT_SITES_KEY) === '1')

// 泳道纵向折叠：折叠后仅保留头部，偏好持久化。
const COLLAPSED_SITES_KEY = 'lactssl.targetFlow.collapsedSites'
const COLLAPSED_GROUPS_KEY = 'lactssl.targetFlow.collapsedGroups'
const sitesCollapsed = ref(readStorage(COLLAPSED_SITES_KEY) === '1')
const groupsCollapsed = ref(readStorage(COLLAPSED_GROUPS_KEY) === '1')

function toggleCompactSites(): void {
  compactSites.value = !compactSites.value
  writeStorage(COMPACT_SITES_KEY, compactSites.value ? '1' : '0')
}

function toggleSitesCollapsed(): void {
  sitesCollapsed.value = !sitesCollapsed.value
  writeStorage(COLLAPSED_SITES_KEY, sitesCollapsed.value ? '1' : '0')
}

function toggleGroupsCollapsed(): void {
  groupsCollapsed.value = !groupsCollapsed.value
  writeStorage(COLLAPSED_GROUPS_KEY, groupsCollapsed.value ? '1' : '0')
}

const hasFilterText = computed(() => !!(props.includeText.trim() || props.excludeText.trim()))

watch(
  () => props.includeText,
  (value) => {
    includeDraft.value = value
  }
)
watch(
  () => props.excludeText,
  (value) => {
    excludeDraft.value = value
  }
)

function addSource(command: unknown): void {
  const id = Number(command)
  if (Number.isFinite(id) && id > 0) emit('add-source', id)
}

function changeSelectionMode(value: unknown): void {
  emit('update:selectionMode', value === 'selected' ? 'selected' : 'all')
}

function onSelectAll(): void {
  emit('select-all')
  selectionOpen.value = false
}

function onClearSelection(): void {
  emit('clear-selection')
  selectionOpen.value = false
}

function applyFilters(): void {
  emit('update:include', includeDraft.value)
  emit('update:exclude', excludeDraft.value)
  filterOpen.value = false
}

function changeStrategy(value: unknown): void {
  const next = String(value || '') as CertStrategy
  if (!strategies.some((item) => item.value === next)) return
  emit('update:strategy', next)
}

function changeMaxDomains(value: number | undefined): void {
  const next = Number(value)
  if (!Number.isFinite(next)) return
  emit('update:maxDomains', Math.min(500, Math.max(1, Math.round(next))))
}

const STATUS_KEYS: Record<string, string> = {
  ready: 'tasks.betaStatusReady',
  covered: 'tasks.betaStatusCovered',
  duplicate: 'tasks.betaStatusDuplicate',
  invalid: 'tasks.betaStatusInvalid',
  skipped: 'tasks.betaStatusSkipped'
}

// ---------- 卡片展示辅助 ----------

function sourceKey(source: TargetSource, index: number): string {
  return `${source.deploy_account_id || 0}:${index}`
}

function accountOf(id: number): DeployAccount | undefined {
  return accountMap.value.get(id)
}

function accountName(source: TargetSource): string {
  const account = accountOf(source.deploy_account_id)
  return account?.name || `#${source.deploy_account_id}`
}

function sourceType(source: TargetSource): string {
  const account = accountOf(source.deploy_account_id)
  return deployLabel(account?.type) || account?.type || ''
}

function sourceField(source: TargetSource): string {
  return siteFieldOf(accountOf(source.deploy_account_id), source.deploy_config || {})
}

function sourceSiteCount(accountId: number): number {
  return siteCountMap.value.get(accountId) || 0
}

function isFocusedSource(source: TargetSource): boolean {
  return props.focusSourceId !== null && props.focusSourceId === source.deploy_account_id
}

function siteTitle(site: TargetSite): string {
  return site.name || site.value || site.key
}

function siteSourceName(site: TargetSite): string {
  if (site.account_name) return site.account_name
  return accountOf(site.account_id)?.name || t('common.unknown')
}

function siteStatusLabel(status: TargetSiteStatus | string): string {
  return t(STATUS_KEYS[status] || status)
}

function warningsText(warnings?: string[]): string {
  return (warnings || []).join('; ')
}

function excludedDomainTitle(domain: string): string {
  return `${t('tasks.betaDomainExcluded')}: ${domain}`
}

function normalizeDomain(value?: string): string {
  return (value || '').trim().toLowerCase()
}

// 站点名/值本身就是域名时，不再重复展示同名 chip。
function hiddenDomainKeys(site: TargetSite): Set<string> {
  const keys = new Set<string>()
  const name = normalizeDomain(site.name)
  const value = normalizeDomain(site.value)
  if (name) keys.add(name)
  if (value) keys.add(value)
  return keys
}

function visibleDomainsOf(site: TargetSite): string[] {
  const hidden = hiddenDomainKeys(site)
  return (site.domains || []).filter((domain) => !hidden.has(normalizeDomain(domain)))
}

// 排除域名同样去掉与站点名重复的项，并避免和可申请域名重复出现。
function visibleExcludedDomainsOf(site: TargetSite): string[] {
  const hidden = hiddenDomainKeys(site)
  const seen = new Set(visibleDomainsOf(site).map((domain) => normalizeDomain(domain)))
  const excluded: string[] = []
  for (const domain of site.excluded_domains || []) {
    const key = normalizeDomain(domain)
    if (!key || hidden.has(key) || seen.has(key)) continue
    seen.add(key)
    excluded.push(domain)
  }
  return excluded
}

interface SiteDomainView {
  domains: string[]
  excluded: string[]
}

const EMPTY_DOMAIN_VIEW: SiteDomainView = { domains: [], excluded: [] }

const siteDomainViews = computed(() => {
  const map = new Map<string, SiteDomainView>()
  for (const site of props.sites) {
    map.set(site.key, {
      domains: visibleDomainsOf(site),
      excluded: visibleExcludedDomainsOf(site)
    })
  }
  return map
})

function domainsOf(site: TargetSite): SiteDomainView {
  return siteDomainViews.value.get(site.key) || EMPTY_DOMAIN_VIEW
}

// 紧凑模式只有单行，完整信息通过卡片 title 提供。
function siteCompactTitle(site: TargetSite): string {
  const view = domainsOf(site)
  const parts = [
    siteTitle(site),
    site.name && site.name !== site.value ? site.value : '',
    siteSourceName(site),
    siteStatusLabel(site.status),
    view.domains.join(', '),
    view.excluded.length ? `${t('tasks.betaDomainExcluded')}: ${view.excluded.join(', ')}` : '',
    warningsText(site.warnings)
  ]
  return parts.filter(Boolean).join(' · ')
}

function isSiteSelected(site: TargetSite): boolean {
  return selectedSet.value.has(site.key)
}

function isNodeSelected(kind: TargetFlowNodeSelection['kind'], id: string): boolean {
  return props.selection?.kind === kind && props.selection.id === id
}

function groupSitesTitle(group: CertGroup): string {
  return (group.sites || []).map((site) => siteTitle(site)).join('; ')
}

function groupDomainsTitle(group: CertGroup): string {
  return (group.domains || []).join(', ')
}

// ---------- 选中与键盘 ----------

function emitSelectSource(source: TargetSource): void {
  const accountId = source.deploy_account_id
  emit('select-node', { kind: 'source', id: String(accountId) })
  if (accountId) emit('focus-source', props.focusSourceId === accountId ? null : accountId)
}

function onSourceClick(source: TargetSource): void {
  emitSelectSource(source)
}

function onSourceKeydown(event: KeyboardEvent, source: TargetSource): void {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault()
    emitSelectSource(source)
  }
}

function canToggleSite(site: TargetSite): boolean {
  return site.status !== 'invalid'
}

function onSiteClick(site: TargetSite): void {
  if (isClickSuppressed()) return
  // 同时把站点设为检查器选中节点；无效站点也允许查看原因，只是不能勾选。
  emit('select-node', { kind: 'site', id: site.key })
  if (!canToggleSite(site)) return
  emit('toggle-site', site)
}

// 无效站点的手动域名入口：只选中节点，交给检查器补域名，不切换勾选。
function openSiteDetails(site: TargetSite): void {
  emit('select-node', { kind: 'site', id: site.key })
}

function onSiteKeydown(event: KeyboardEvent, site: TargetSite): void {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault()
    onSiteClick(site)
  }
}

function onGroupClick(group: CertGroup): void {
  emit('select-node', { kind: 'group', id: group.key })
}

function onGroupKeydown(event: KeyboardEvent, group: CertGroup): void {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault()
    onGroupClick(group)
  }
}

// ---------- 拖拽网站到证书组 ----------

interface SiteDrag {
  site: TargetSite
  pointerId: number
  startX: number
  startY: number
  active: boolean
}

const dragActive = ref(false)
const dragSiteKey = ref('')
const dropGroupKey = ref('')
const ghost = reactive({ visible: false, x: 0, y: 0, label: '' })

let drag: SiteDrag | null = null
let suppressClickUntil = 0

function isClickSuppressed(): boolean {
  return performance.now() < suppressClickUntil
}

function onSitePointerDown(event: PointerEvent, site: TargetSite): void {
  if (event.button !== 0 || !canToggleSite(site)) return
  event.stopPropagation()
  drag = {
    site,
    pointerId: event.pointerId,
    startX: event.clientX,
    startY: event.clientY,
    active: false
  }
  window.addEventListener('pointermove', onDragMove, { passive: false })
  window.addEventListener('pointerup', onDragEnd)
  window.addEventListener('pointercancel', onDragCancel)
}

function groupKeyAt(x: number, y: number): string {
  const element = document.elementFromPoint(x, y) as HTMLElement | null
  const groupEl = element?.closest('[data-group-key]') as HTMLElement | null
  return groupEl?.getAttribute('data-group-key') || ''
}

function onDragMove(event: PointerEvent): void {
  const current = drag
  if (!current || event.pointerId !== current.pointerId) return
  const dx = event.clientX - current.startX
  const dy = event.clientY - current.startY
  if (!current.active) {
    if (Math.hypot(dx, dy) < SITE_DRAG_THRESHOLD) return
    current.active = true
    dragActive.value = true
    dragSiteKey.value = current.site.key
    ghost.visible = true
    ghost.label = siteTitle(current.site)
  }
  event.preventDefault()
  ghost.x = event.clientX
  ghost.y = event.clientY
  dropGroupKey.value = groupKeyAt(event.clientX, event.clientY)
}

function onDragEnd(event: PointerEvent): void {
  const current = drag
  if (!current || event.pointerId !== current.pointerId) return
  if (current.active) {
    const targetKey = groupKeyAt(event.clientX, event.clientY)
    if (targetKey) emit('move-site-to-group', current.site.key, targetKey)
    // 拖动结束后浏览器仍会派发一次 click，这里短暂抑制，避免误切换选中。
    suppressClickUntil = performance.now() + 300
  }
  cleanupDrag()
}

function onDragCancel(): void {
  cleanupDrag()
}

function cleanupDrag(): void {
  window.removeEventListener('pointermove', onDragMove)
  window.removeEventListener('pointerup', onDragEnd)
  window.removeEventListener('pointercancel', onDragCancel)
  drag = null
  dragActive.value = false
  dragSiteKey.value = ''
  dropGroupKey.value = ''
  ghost.visible = false
}

// ---------- 背景拖动平移 ----------

interface PanState {
  x: number
  y: number
  left: number
  top: number
  pointerId: number
}

let pan: PanState | null = null

function onBackgroundPointerDown(event: PointerEvent): void {
  if (event.button !== 0 || !viewport.value) return
  const target = event.target as HTMLElement | null
  if (
    target?.closest(
      '[data-node-kind], button, a, input, textarea, select, [role="combobox"], ' +
        '.tf-lane-head, .tf-lane-controls, .tf-ghost-node, .el-select, .el-input-number, ' +
        '.el-popover, .el-dropdown, .el-radio-group, .el-textarea, .el-tooltip__trigger, .el-badge'
    )
  ) {
    return
  }
  pan = {
    x: event.clientX,
    y: event.clientY,
    left: viewport.value.scrollLeft,
    top: viewport.value.scrollTop,
    pointerId: event.pointerId
  }
  panning.value = true
  window.addEventListener('pointermove', onPanMove, { passive: false })
  window.addEventListener('pointerup', onPanEnd)
  window.addEventListener('pointercancel', onPanEnd)
}

function onPanMove(event: PointerEvent): void {
  if (!pan || event.pointerId !== pan.pointerId || !viewport.value) return
  event.preventDefault()
  viewport.value.scrollLeft = pan.left - (event.clientX - pan.x)
  viewport.value.scrollTop = pan.top - (event.clientY - pan.y)
}

function onPanEnd(): void {
  window.removeEventListener('pointermove', onPanMove)
  window.removeEventListener('pointerup', onPanEnd)
  window.removeEventListener('pointercancel', onPanEnd)
  pan = null
  panning.value = false
}

// ---------- 连线测量 ----------

interface GraphLink {
  key: string
  d: string
  kind: 'site' | 'source'
  reuse: boolean
}

const links = ref<GraphLink[]>([])

let linkFrame = 0

function scheduleLinks(): void {
  if (linkFrame) return
  linkFrame = requestAnimationFrame(() => {
    linkFrame = 0
    measurePlane()
    measureLinks()
  })
}

function round(value: number): number {
  return Math.round(value * 100) / 100
}

// 直角折线：只走水平/垂直方向，拐角保持 90°。
// 同一来源到同一列目标的 trunkX 相同，多条线会自然叠成一条垂直干线。
function elbow(from: { x: number; y: number }, to: { x: number; y: number }): string {
  const dx = to.x - from.x
  const dy = to.y - from.y
  // 同一水平线直接连，避免出现 0 高度的折角。
  if (Math.abs(dy) < 0.5) {
    return `M ${round(from.x)} ${round(from.y)} L ${round(to.x)} ${round(to.y)}`
  }
  if (dx > 0) {
    const trunkX = from.x + dx / 2
    return `M ${round(from.x)} ${round(from.y)} L ${round(trunkX)} ${round(from.y)} L ${round(trunkX)} ${round(to.y)} L ${round(to.x)} ${round(to.y)}`
  }
  // 兜底：目标在起点左侧时改为纵向中转，仍保证直角。
  const midY = from.y + dy / 2
  return `M ${round(from.x)} ${round(from.y)} L ${round(from.x)} ${round(midY)} L ${round(to.x)} ${round(midY)} L ${round(to.x)} ${round(to.y)}`
}

function measureLinks(): void {
  const planeEl = plane.value
  if (!planeEl) {
    links.value = []
    return
  }
  const planeRect = planeEl.getBoundingClientRect()
  if (!planeRect.width || !planeRect.height) {
    links.value = []
    return
  }
  const scale = zoom.value || 1

  const siteEls = new Map<string, HTMLElement>()
  const groupEls = new Map<string, HTMLElement>()
  const sourceEls = new Map<string, HTMLElement>()
  for (const el of planeEl.querySelectorAll<HTMLElement>('[data-node-kind]')) {
    const id = el.dataset.nodeId
    if (!id) continue
    if (el.dataset.nodeKind === 'site') siteEls.set(id, el)
    else if (el.dataset.nodeKind === 'group') groupEls.set(id, el)
    else if (el.dataset.nodeKind === 'source' && !sourceEls.has(id)) sourceEls.set(id, el)
  }

  const rectCache = new Map<HTMLElement, DOMRect>()
  function rectOf(el: HTMLElement): DOMRect {
    let rect = rectCache.get(el)
    if (!rect) {
      rect = el.getBoundingClientRect()
      rectCache.set(el, rect)
    }
    return rect
  }

  // getBoundingClientRect 返回缩放后的屏幕坐标，换算回画布平面坐标需除以缩放比例。
  function anchor(el: HTMLElement, side: 'left' | 'right'): { x: number; y: number } {
    const rect = rectOf(el)
    return {
      x: ((side === 'right' ? rect.right : rect.left) - planeRect.left) / scale,
      y: (rect.top - planeRect.top + rect.height / 2) / scale
    }
  }

  const next: GraphLink[] = []
  const membership = groupBySite.value
  const reuse = reuseGroupKeys.value

  for (const siteKey of props.selectedKeys) {
    const siteEl = siteEls.get(siteKey)
    const groupKey = membership.get(siteKey)
    if (!siteEl || !groupKey) continue
    const groupEl = groupEls.get(groupKey)
    if (!groupEl) continue
    next.push({
      key: `site:${siteKey}`,
      d: elbow(anchor(siteEl, 'right'), anchor(groupEl, 'left')),
      kind: 'site',
      reuse: reuse.has(groupKey)
    })
  }

  if (props.focusSourceId !== null && props.focusSourceId !== undefined) {
    const sourceEl = sourceEls.get(String(props.focusSourceId))
    if (sourceEl) {
      const from = anchor(sourceEl, 'right')
      for (const site of props.sites) {
        if (site.account_id !== props.focusSourceId) continue
        const siteEl = siteEls.get(site.key)
        if (!siteEl) continue
        next.push({
          key: `focus:${site.key}`,
          d: elbow(from, anchor(siteEl, 'left')),
          kind: 'source',
          reuse: false
        })
      }
    }
  }

  links.value = next
}

// ---------- 生命周期 ----------

let planeObserver: ResizeObserver | null = null
let viewportObserver: ResizeObserver | null = null

onMounted(() => {
  updateViewportSize()
  if (typeof ResizeObserver !== 'undefined') {
    planeObserver = new ResizeObserver(() => {
      measurePlane()
      scheduleLinks()
      scheduleFit()
    })
    viewportObserver = new ResizeObserver(() => updateViewportSize())
    if (plane.value) planeObserver.observe(plane.value)
    if (viewport.value) viewportObserver.observe(viewport.value)
  }
  window.addEventListener('resize', updateViewportSize)
  void nextTick(() => {
    measurePlane()
    scheduleLinks()
    scheduleFit()
  })
})

onBeforeUnmount(() => {
  planeObserver?.disconnect()
  viewportObserver?.disconnect()
  window.removeEventListener('resize', updateViewportSize)
  cleanupDrag()
  onPanEnd()
  if (linkFrame) cancelAnimationFrame(linkFrame)
  linkFrame = 0
  if (fitFrame) cancelAnimationFrame(fitFrame)
  fitFrame = 0
})

watch(
  [() => props.sites, () => props.groups, () => props.selectedKeys, () => props.focusSourceId, zoom],
  () => scheduleLinks(),
  { deep: true, flush: 'post' }
)

// 站点/证书组/选中项变化后自动适配；用户手动缩放后不再强制回到适配比例。
// 详情浮层无固定宽度或不参与布局，展开/收起不触发重新适配。
watch(
  [() => props.sites, () => props.groups, () => props.selectedKeys],
  () => scheduleFit(),
  { deep: true, flush: 'post' }
)

watch(compactSites, () => {
  void nextTick(() => {
    measurePlane()
    scheduleLinks()
    scheduleFit()
  })
})

watch([sitesCollapsed, groupsCollapsed], async () => {
  await nextTick()
  measurePlane()
  scheduleLinks()
  scheduleFit()
})

// 拖拽开始时证书组会临时展开，需要重新测量高度与连线。
watch(dragActive, async () => {
  await nextTick()
  measurePlane()
  scheduleLinks()
})

watch(
  () => props.accounts,
  () => {
    measurePlane()
    scheduleLinks()
  },
  { deep: true, flush: 'post' }
)
</script>

<style scoped>
.tf-canvas {
  position: relative;
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: clamp(420px, 62vh, 720px);
  border: 1px solid var(--kp-border);
  border-radius: 10px;
  background: var(--kp-bg);
  overflow: hidden;
}

/* HUD：画布顶部固定条，独立于滚动画布，不随缩放变化 */
.tf-hud {
  position: relative;
  z-index: 6;
  display: flex;
  align-items: center;
  gap: 8px;
  flex: none;
  flex-wrap: wrap;
  padding: 7px 10px;
  border-bottom: 1px solid var(--kp-border);
  background: var(--kp-card);
}

.tf-hud-title {
  flex: none;
  font-size: 11px;
  font-weight: 700;
  color: var(--kp-muted);
  letter-spacing: 0.02em;
}

.tf-hud-pills {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  min-width: 0;
}

.tf-hud-pill {
  display: inline-flex;
  align-items: baseline;
  gap: 4px;
  padding: 2px 9px;
  border: 1px solid var(--kp-border);
  border-radius: 999px;
  background: #f8fafc;
  color: var(--kp-muted);
  font-size: 11px;
  line-height: 18px;
  white-space: nowrap;
}

.tf-hud-pill strong {
  color: var(--kp-text);
  font-size: 12px;
  font-variant-numeric: tabular-nums;
}

.tf-hud-pill-label {
  color: var(--kp-muted);
}

.tf-hud-pill.is-risk {
  border-color: #fecaca;
  background: #fef2f2;
  color: #b91c1c;
}

.tf-hud-pill.is-risk strong {
  color: #b91c1c;
}

.tf-hud-spacer {
  flex: 1 1 auto;
}

.tf-hud-state {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-width: 0;
  max-width: min(48%, 420px);
  font-size: 11px;
  color: var(--kp-muted);
  white-space: nowrap;
}

.tf-hud-state.is-fresh {
  color: var(--kp-green);
}

.tf-hud-state.is-stale {
  color: #c2410c;
}

.tf-hud-state.is-loading {
  color: var(--kp-primary);
}

.tf-hud-state.is-error {
  color: #b45309;
  cursor: help;
}

.tf-error-text {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.tf-hud-action {
  display: inline-flex;
  align-items: center;
  flex: none;
}

.tf-viewport {
  position: relative;
  flex: 1;
  min-height: 0;
  overflow: auto;
  overscroll-behavior: contain;
  cursor: grab;
  background-color: #f7faff;
  background-image: radial-gradient(#e2e9f4 1px, transparent 1px);
  background-size: 18px 18px;
}

.tf-canvas.is-panning .tf-viewport,
.tf-viewport:active {
  cursor: grabbing;
}

.tf-stage {
  position: relative;
  min-height: 100%;
}

.tf-plane {
  position: absolute;
  left: 0;
  top: 0;
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 14px 16px 26px;
  transform-origin: 0 0;
}

.tf-lanes {
  position: relative;
  z-index: 1;
  display: grid;
  grid-template-columns: minmax(220px, 0.9fr) minmax(260px, 1.05fr) minmax(290px, 1.25fr);
  gap: 48px;
  align-items: start;
}

.tf-lane {
  display: flex;
  flex-direction: column;
  gap: 9px;
  min-width: 0;
  padding: 8px;
  border: 1px dashed #dbe4f0;
  border-radius: 10px;
  background: transparent;
}

/* 泳道头两行布局，滚动时吸顶，背景必须不透明 */
.tf-lane-head {
  position: sticky;
  top: 0;
  z-index: 3;
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 6px 8px;
  border: 1px solid #d8e3f3;
  border-radius: 7px;
  background: #eef3fb;
  box-shadow: 0 2px 6px rgba(15, 23, 42, 0.06);
}

.tf-lane-title-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

.tf-lane-controls {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  min-width: 0;
}

/* 目标来源泳道：头部“添加目标”与空状态幽灵节点同宽，铺满整行 */
.tf-lane-source .tf-lane-controls,
.tf-lane-source .tf-lane-controls .tf-inline,
.tf-lane-source .tf-lane-controls :deep(.el-dropdown) {
  width: 100%;
}

.tf-lane-source .tf-lane-controls :deep(.el-button) {
  width: 100%;
}

.tf-inline,
.tf-ghost-wrap,
.tf-filter-trigger {
  display: inline-flex;
  align-items: center;
  min-width: 0;
}

.tf-lane-title {
  font-size: 12px;
  font-weight: 700;
  color: #334155;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.tf-lane-count {
  flex: none;
  padding: 1px 7px;
  border-radius: 999px;
  background: #fff;
  color: var(--kp-muted);
  font-size: 11px;
  font-variant-numeric: tabular-nums;
}

.tf-lane-title-actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex: none;
}

.tf-lane-body {
  display: flex;
  flex-direction: column;
  gap: 9px;
  min-width: 0;
}

.tf-lane-toggle {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  padding: 0;
  border: 1px solid #d8e3f3;
  border-radius: 5px;
  background: #fff;
  color: #475569;
  cursor: pointer;
  transition: color 0.15s, border-color 0.15s, background 0.15s;
}

.tf-lane-toggle:hover:not(:disabled) {
  color: var(--kp-primary);
  border-color: var(--kp-primary);
}

.tf-lane-toggle:disabled {
  color: #cbd5e1;
  background: #f8fafc;
  cursor: not-allowed;
}

.tf-lane-toggle .el-icon {
  font-size: 13px;
}

.tf-lane.is-collapsed {
  padding-bottom: 8px;
}

/* 泳道头控件 */
.tf-strategy-select {
  width: 132px;
}

.tf-strategy-option {
  display: flex;
  flex-direction: column;
  gap: 2px;
  line-height: 1.35;
}

.tf-strategy-option-label {
  font-size: 13px;
  color: var(--kp-text);
}

.tf-strategy-option-desc {
  max-width: 250px;
  font-size: 11px;
  color: var(--kp-muted);
}

.tf-cap-control {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-width: 0;
}

.tf-cap-label {
  flex: none;
  font-size: 11px;
  color: var(--kp-muted);
  white-space: nowrap;
}

.tf-cap-input {
  width: 88px;
}

.tf-menu-panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.tf-menu-actions {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
}

.tf-menu-actions .el-button + .el-button {
  margin-left: 0;
}

.tf-filter-panel {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.tf-filter-label {
  margin-top: 2px;
  font-size: 12px;
  font-weight: 600;
  color: var(--kp-text);
}

.tf-filter-actions {
  display: flex;
  justify-content: flex-end;
  margin-top: 2px;
}

.tf-card {
  position: relative;
  padding: 9px 10px;
  border: 1px solid #e3eaf4;
  border-radius: 8px;
  background: #fff;
  cursor: pointer;
  user-select: none;
  transition: border-color 0.15s ease, box-shadow 0.15s ease, opacity 0.15s ease;
}

.tf-card:hover {
  border-color: #b9cdf0;
  box-shadow: 0 2px 8px rgba(15, 23, 42, 0.06);
}

.tf-card.is-selected {
  border-color: var(--kp-primary);
  box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.14);
}

.tf-card:focus-visible {
  outline: 2px solid var(--kp-primary);
  outline-offset: 1px;
}

/* 目标来源卡片 */
.tf-source-card {
  border-left: 3px solid #93c5fd;
}

.tf-source-card.is-focused {
  border-left-color: var(--kp-primary);
  background: #f8fbff;
}

.tf-source-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.tf-kind-badge {
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.04em;
  color: #2563eb;
}

.tf-source-index {
  font-size: 10px;
  color: #94a3b8;
  font-variant-numeric: tabular-nums;
}

.tf-source-name {
  margin-top: 3px;
  font-size: 13px;
  font-weight: 700;
  color: var(--kp-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.tf-source-type {
  margin-top: 1px;
  font-size: 11px;
  color: var(--kp-muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.tf-source-field {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-top: 6px;
  font-size: 11px;
  min-width: 0;
}

.tf-source-field-value {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding: 1px 6px;
  border-radius: 4px;
  background: #f1f5fb;
  color: #334155;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

.tf-source-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 6px;
  font-size: 11px;
}

.tf-source-warn {
  margin-top: 6px;
  padding: 3px 6px;
  border-radius: 4px;
  background: #fff7ed;
  color: #b45309;
  font-size: 10px;
  line-height: 1.4;
}

/* 网站卡片 */
.tf-site-card {
  cursor: grab;
  touch-action: pan-y;
}

.tf-canvas.is-dragging .tf-site-card {
  cursor: grabbing;
}

.tf-site-card.is-invalid {
  opacity: 0.62;
  cursor: default;
}

.tf-site-card.is-ghosted {
  opacity: 0.4;
}

.tf-site-row {
  display: flex;
  align-items: flex-start;
  gap: 7px;
}

.tf-check {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: none;
  width: 15px;
  height: 15px;
  margin-top: 1px;
  border: 1px solid #c8d3e2;
  border-radius: 4px;
  background: #fff;
  color: #fff;
  transition: background 0.12s ease, border-color 0.12s ease;
}

.tf-check.is-on {
  border-color: var(--kp-primary);
  background: var(--kp-primary);
}

.tf-check.is-disabled {
  background: #f1f5f9;
  border-color: #dbe2ec;
}

.tf-check :deep(.el-icon) {
  font-size: 11px;
}

.tf-site-main {
  flex: 1 1 auto;
  min-width: 0;
}

.tf-site-name {
  font-size: 12px;
  font-weight: 600;
  color: var(--kp-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.tf-site-value {
  margin-top: 1px;
  font-size: 10px;
  color: #94a3b8;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.tf-status-dot {
  flex: none;
  width: 7px;
  height: 7px;
  margin-top: 5px;
  border-radius: 50%;
  background: #94a3b8;
}

.tf-status-dot.status-ready,
.tf-status-dot.status-covered {
  background: var(--kp-green);
}

.tf-status-dot.status-duplicate {
  background: var(--kp-amber);
}

.tf-status-dot.status-invalid {
  background: var(--kp-red);
}

.tf-status-dot.status-skipped {
  background: #cbd5e1;
}

.tf-warn-icon {
  flex: none;
  margin-top: 2px;
  color: var(--kp-amber);
  font-size: 13px;
}

.tf-site-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin: 4px 0 0 22px;
  font-size: 10px;
  color: #94a3b8;
}

.tf-site-source {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.tf-site-status-text {
  flex: none;
}

.tf-domains {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
  /* 占位符（—）也撑起与域名标签一致的高度，保证与证书组卡片等高、连线水平。 */
  min-height: 17px;
  margin: 5px 0 0 22px;
}

.tf-domain {
  max-width: 100%;
  padding: 1px 5px;
  border-radius: 3px;
  background: #f1f5fb;
  color: #475569;
  font-size: 10px;
  line-height: 1.5;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.tf-more {
  padding: 1px 5px;
  border-radius: 3px;
  background: #e2e8f2;
  color: #64748b;
  font-size: 10px;
  line-height: 1.5;
  font-variant-numeric: tabular-nums;
}

/* 公共 CA 排除的域名（如 IP）：保留可见性，但弱化表示不参与证书申请。 */
.tf-domain.is-excluded,
.tf-more.is-excluded {
  border: 1px dashed #dbe4f0;
  background: transparent;
  color: #94a3b8;
}

/* 无效站点的手动域名入口：紧凑链接样式，仍保持卡片不可勾选 */
.tf-site-manual {
  display: inline-flex;
  align-items: center;
  margin: 5px 0 0 22px;
  padding: 1px 7px;
  border: 1px dashed #c8d3e2;
  border-radius: 999px;
  background: #f8fafc;
  color: #2563eb;
  font-size: 10px;
  line-height: 1.6;
  cursor: pointer;
}

.tf-site-manual:hover {
  border-color: var(--kp-primary);
  background: #eff6ff;
  color: #1d4ed8;
}

/* 单一来源时隐藏来源名，状态文字仍靠右显示。 */
.tf-site-meta.is-single {
  justify-content: flex-end;
}

/* 紧凑站点视图：单行卡片，完整信息通过卡片 title 查看。 */
.tf-lane-site.is-compact .tf-site-card {
  padding: 5px 9px;
}

.tf-lane-site.is-compact .tf-site-row {
  align-items: center;
  gap: 6px;
  min-height: 20px;
}

.tf-lane-site.is-compact .tf-check,
.tf-lane-site.is-compact .tf-status-dot,
.tf-lane-site.is-compact .tf-warn-icon {
  margin-top: 0;
}

.tf-lane-site.is-compact .tf-site-meta,
.tf-lane-site.is-compact .tf-domains,
.tf-lane-site.is-compact .tf-site-value {
  display: none;
}

.tf-lane-site.is-compact .tf-site-manual.is-inline {
  flex: none;
  max-width: 74px;
  margin: 0;
  padding: 0 5px;
  font-size: 9px;
  line-height: 1.5;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* 证书组卡片 */
.tf-group-card {
  border-left: 3px solid #bfdbfe;
}

.tf-group-card.is-drop-target {
  border-color: var(--kp-green);
  border-left-color: var(--kp-green);
  box-shadow: 0 0 0 2px rgba(16, 185, 129, 0.22);
  background: #f3fdf9;
}

.tf-group-top {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.tf-group-label {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 12px;
  font-weight: 700;
  color: var(--kp-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* 与网站卡片的 meta 行同高：两列卡片高度对齐，连线保持水平。 */
.tf-group-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 4px;
  font-size: 10px;
  color: #94a3b8;
}

.tf-group-meta span {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.tf-reuse {
  flex: none;
  padding: 1px 6px;
  border-radius: 999px;
  background: #e8f8f2;
  color: #047857;
  font-size: 10px;
  font-weight: 600;
  white-space: nowrap;
}

/* 站点胶囊与域名标签并排展示；移除容量进度条后仍保留两组信息。 */
.tf-group-lines {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  margin-top: 4px;
}

.tf-group-lines > .tf-chips,
.tf-group-lines > .tf-domains {
  flex: 1 1 0;
  min-width: 0;
  margin: 0;
}

.tf-chips {
  display: flex;
  gap: 4px;
  flex-wrap: wrap;
}

.tf-chip {
  max-width: 100%;
  padding: 1px 7px;
  border-radius: 999px;
  background: #eef6ff;
  color: #1d4ed8;
  font-size: 10px;
  line-height: 1.6;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.tf-chip.is-more {
  background: #e2e8f2;
  color: #64748b;
}

.tf-group-card .tf-domains {
  margin-left: 0;
}

/* 空态与提示 */
.tf-empty {
  padding: 18px 10px;
  border: 1px dashed #dbe4f0;
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.7);
  text-align: center;
  font-size: 12px;
  color: #94a3b8;
  line-height: 1.6;
}

.tf-empty-sub {
  margin-top: 4px;
  font-size: 11px;
  color: #b6c2d4;
}

/* 空状态“添加目标”：el-dropdown 默认收缩包裹按钮，逐层拉满到泳道宽度 */
.tf-lane-empty .tf-ghost-wrap,
.tf-lane-empty :deep(.el-dropdown) {
  width: 100%;
}

/* 泳道内幽灵节点（添加目标 / 读取网站） */
.tf-lane-empty {
  display: flex;
  flex-direction: column;
  gap: 9px;
}

.tf-ghost-node {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  width: 100%;
  min-height: 56px;
  padding: 12px 10px;
  border: 1px dashed #b9cdf0;
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.58);
  color: #2563eb;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  transition: border-color 0.15s ease, background-color 0.15s ease, color 0.15s ease;
}

.tf-ghost-node:hover:not(:disabled) {
  border-color: var(--kp-primary);
  background: #f3f8ff;
}

.tf-ghost-node:disabled {
  border-color: #dbe4f0;
  color: #94a3b8;
  cursor: default;
}

.tf-ghost-node :deep(.el-icon) {
  font-size: 15px;
}

.tf-drop-hint {
  padding: 3px 8px;
  border: 1px dashed #6ee7b7;
  border-radius: 6px;
  background: #ecfdf5;
  color: #047857;
  font-size: 10px;
  text-align: center;
}

.tf-muted {
  color: var(--kp-muted);
  font-size: 11px;
}

/* 连线层 */
.tf-links {
  position: absolute;
  inset: 0;
  z-index: 0;
  width: 100%;
  height: 100%;
  overflow: visible;
  pointer-events: none;
}

.tf-link {
  fill: none;
  stroke-linecap: round;
  /* 直角走线用尖角连接，拐角不会被圆化。 */
  stroke-linejoin: miter;
}

.tf-link.is-site {
  /* 不透明色代替半透明：多条线共享干线重叠时颜色不会加深。 */
  stroke: #92b1f5;
  stroke-width: 1.5;
}

.tf-link.is-site.is-reuse {
  stroke: #64d1ad;
}

.tf-link.is-source {
  /* 同上，来源到多个站点共用垂直干线时保持统一灰度。 */
  stroke: #a8b4c6;
  stroke-width: 1.3;
  stroke-dasharray: 4 5;
}

/* 浮动控件 */
.tf-loading {
  position: absolute;
  bottom: 52px;
  left: 50%;
  z-index: 5;
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 5px 12px;
  transform: translateX(-50%);
  border: 1px solid #dbe4f0;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.96);
  box-shadow: 0 2px 10px rgba(15, 23, 42, 0.08);
  font-size: 11px;
  color: var(--kp-muted);
}

.tf-loading :deep(.el-icon) {
  color: var(--kp-primary);
}

.tf-move-hint {
  position: absolute;
  left: 12px;
  bottom: 12px;
  z-index: 4;
  max-width: calc(100% - 190px);
  padding: 4px 10px;
  border: 1px solid #e3eaf4;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.92);
  color: #94a3b8;
  font-size: 10px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  pointer-events: none;
}

.tf-zoom {
  position: absolute;
  right: 12px;
  bottom: 12px;
  z-index: 5;
  display: flex;
  align-items: center;
  gap: 2px;
  padding: 3px;
  border: 1px solid #dfe7f2;
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.96);
  box-shadow: 0 2px 10px rgba(15, 23, 42, 0.08);
}

.tf-zoom-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 26px;
  height: 26px;
  padding: 0;
  border: none;
  border-radius: 5px;
  background: transparent;
  color: #475569;
  cursor: pointer;
}

.tf-zoom-btn:hover:not(:disabled) {
  background: #eef3fb;
  color: var(--kp-primary);
}

.tf-zoom-btn:disabled {
  color: #cbd5e1;
  cursor: default;
}

.tf-zoom-btn :deep(.el-icon) {
  font-size: 14px;
}

.tf-zoom-value {
  min-width: 38px;
  text-align: center;
  font-size: 10px;
  color: var(--kp-muted);
  font-variant-numeric: tabular-nums;
}

.tf-zoom-reset {
  border-left: 1px solid #e6ecf5;
  border-radius: 0 5px 5px 0;
}

.tf-ghost {
  position: fixed;
  z-index: 4000;
  max-width: 240px;
  padding: 5px 10px;
  transform: translate(12px, 12px);
  border-radius: 6px;
  background: #0f172a;
  color: #fff;
  font-size: 11px;
  line-height: 1.4;
  box-shadow: 0 6px 18px rgba(15, 23, 42, 0.25);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  pointer-events: none;
}

@media (max-width: 720px) {
  .tf-canvas {
    min-height: clamp(360px, 58vh, 620px);
  }

  .tf-move-hint {
    display: none;
  }
}
</style>
