<template>
  <div class="page table-page ca-page">
    <div class="page-head">
      <div>
        <h1>{{ t('ca.title') }}</h1>
      </div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="loading" @click="load" />
      </div>
    </div>

    <div class="k-card ca-card table-fill" v-loading="loading" style="padding: 0; overflow: hidden">
      <el-tabs v-model="tab" class="ca-tabs">
        <el-tab-pane :label="t('ca.tabs.upstreams')" name="upstreams">
          <div class="ca-notice">
            <el-icon><InfoFilled /></el-icon>
            <span>{{ t('ca.alert') }}</span>
          </div>

          <div class="filter-row">
            <el-radio-group v-model="upstreamFilter" size="default">
              <el-radio-button value="all">{{ t('ca.filterAll', { count: upstreamRows.length }) }}</el-radio-button>
              <el-radio-button value="builtin">{{ t('ca.filterBuiltin', { count: builtinCount }) }}</el-radio-button>
              <el-radio-button value="custom">{{ t('ca.filterCustom', { count: customCount }) }}</el-radio-button>
            </el-radio-group>
            <el-input v-model="upstreamKeyword" clearable :placeholder="t('ca.searchPlaceholder')" style="width: 240px">
              <template #prefix><el-icon><Search /></el-icon></template>
            </el-input>
            <span class="filter-spacer" />
            <el-button type="primary" :icon="Plus" @click="openGenericCreate">{{ t('ca.genericAdd') }}</el-button>
          </div>

          <div class="table-scroll">
            <el-table :data="filteredUpstreams" height="100%" style="width: 100%">
              <el-table-column min-width="260" :label="t('ca.ca')">
                <template #default="{ row }">
                  <div class="ca-title">
                    <span class="ca-name">{{ row.label }}</span>
                    <span class="tag-soft tag-gray">{{ row.source === 'builtin' ? t('ca.sourceBuiltin') : t('ca.sourceCustom') }}</span>
                    <span v-if="row.isDefault" class="tag-soft tag-blue">{{ t('ca.default') }}</span>
                  </div>
                  <div class="ca-desc">{{ row.desc || t('ca.genericTitle') }}</div>
                </template>
              </el-table-column>
              <el-table-column min-width="240" :label="t('ca.directory')">
                <template #default="{ row }">
                  <el-tooltip :content="row.url" placement="top" :disabled="!row.url">
                    <span class="ca-url">{{ row.url }}</span>
                  </el-tooltip>
                </template>
              </el-table-column>
              <el-table-column width="150" :label="t('ca.eab')">
                <template #default="{ row }">
                  <template v-if="!row.eabRequired">
                    <el-tag v-if="row.registered" type="primary" effect="light" round size="small">
                      {{ t('ca.eabRegistered') }}
                    </el-tag>
                    <span v-else class="tag-soft tag-gray">{{ t('ca.eabNotRequired') }}</span>
                  </template>
                  <template v-else>
                    <el-tag v-if="row.registered" type="primary" effect="light" round size="small">
                      {{ t('ca.eabRegistered') }}
                    </el-tag>
                    <el-tag v-else-if="row.eabConfigured" type="success" effect="light" round size="small">
                      {{ t('ca.eabConfigured') }}
                    </el-tag>
                    <el-tag v-else type="warning" effect="light" round size="small">{{ t('ca.eabNotConfigured') }}</el-tag>
                  </template>
                </template>
              </el-table-column>
              <el-table-column width="140" :label="t('ca.rateLimitColumn')">
                <template #default="{ row }">
                  <div class="rate-limit-cell">
                    <span v-if="row.rateLimit.status === 'published'" class="tag-soft tag-blue">
                      {{ t('ca.rateLimitBadgePublished') }}
                    </span>
                    <span v-else-if="row.rateLimit.status === 'partial'" class="tag-soft tag-green">
                      {{ t('ca.rateLimitBadgePartial') }}
                    </span>
                    <span v-else class="tag-soft tag-gray">{{ t('ca.rateLimitBadgeUnpublished') }}</span>
                    <el-button text type="primary" size="small" @click="openRateLimit(row)">
                      {{ t('ca.rateLimitView') }}
                    </el-button>
                  </div>
                </template>
              </el-table-column>
              <el-table-column width="250" fixed="right" label-class-name="ca-actions-head" :label="t('ca.actions')">
                <template #default="{ row }">
                  <template v-if="row.source === 'builtin'">
                    <el-button v-if="row.eabRequired" text type="primary" size="small" @click="openBuiltinEAB(row)">
                      {{ t('ca.configureEAB') }}
                    </el-button>
                    <el-button
                      v-else
                      text
                      type="primary"
                      size="small"
                      :loading="registeringCA === row.value"
                      @click="registerBuiltinCA(row)"
                    >
                      {{ t('ca.registerNow') }}
                    </el-button>
                  </template>
                  <template v-else>
                    <el-button text type="primary" size="small" @click="editCustomUpstream(row)">{{ t('ca.genericEdit') }}</el-button>
                    <el-dropdown trigger="click" @command="(cmd: string) => handleUpstreamCommand(cmd, row)">
                      <el-button text size="small">
                        {{ t('common.more') }}<el-icon class="el-icon--right"><ArrowDown /></el-icon>
                      </el-button>
                      <template #dropdown>
                        <el-dropdown-menu>
                          <el-dropdown-item command="delete" divided>{{ t('ca.genericDelete') }}</el-dropdown-item>
                        </el-dropdown-menu>
                      </template>
                    </el-dropdown>
                  </template>
                </template>
              </el-table-column>
              <template #empty>
                <div class="ca-empty">
                  {{ upstreamKeyword ? t('ca.noMatchingUpstream') : t('ca.genericEmpty') }}
                </div>
              </template>
            </el-table>
          </div>
        </el-tab-pane>

        <el-tab-pane :label="t('ca.tabs.rateLimits')" name="rateLimits">
          <div class="ca-notice">
            <el-icon><InfoFilled /></el-icon>
            <span>{{ t('ca.rateLimitActualHint') }}</span>
          </div>

          <div class="filter-row">
            <span class="muted">{{ t('ca.rateLimitActualCount', { count: actualRateLimits.length }) }}</span>
            <span class="rate-limit-intelligent-switch">
              <el-switch
                v-model="intelligentEnabled"
                :active-text="t('ca.rateLimitIntelligent')"
                @change="toggleIntelligentMode"
              />
              <el-tooltip :content="t('ca.rateLimitIntelligentHint')" placement="top">
                <el-icon class="muted"><InfoFilled /></el-icon>
              </el-tooltip>
            </span>
            <el-button @click="openIntelligentDialog">
              {{ t('ca.rateLimitSuggestions') }}
              <span v-if="pendingSuggestionCount" class="rate-limit-suggestion-count">{{ pendingSuggestionCount }}</span>
            </el-button>
            <span class="filter-spacer" />
            <el-button type="primary" :icon="Plus" @click="openActualRateLimitCreate">
              {{ t('ca.rateLimitActualAdd') }}
            </el-button>
          </div>

          <div class="table-scroll">
            <el-table :data="actualRateLimits" height="100%" style="width: 100%">
              <el-table-column min-width="190" :label="t('ca.rateLimitActualCA')">
                <template #default="{ row }">
                  <div class="ca-title">
                    <span class="ca-name">{{ caOptionLabel(row.ca_value) }}</span>
                    <span class="tag-soft" :class="sourceClass(row.source)">{{ sourceLabel(row.source) }}</span>
                  </div>
                </template>
              </el-table-column>
              <el-table-column width="140" :label="t('ca.rateLimitActualScope')">
                <template #default="{ row }">{{ scopeLabel(row) }}</template>
              </el-table-column>
              <el-table-column min-width="190" :label="t('ca.rateLimitActualMetric')">
                <template #default="{ row }">
                  <div>{{ metricLabel(row) }}</div>
                  <div v-if="row.endpoint" class="rate-limit-endpoint">{{ row.endpoint }}</div>
                </template>
              </el-table-column>
              <el-table-column width="110" :label="t('ca.rateLimitActualLimit')">
                <template #default="{ row }">
                  <div>{{ row.limit.toLocaleString() }}</div>
                  <div v-if="row.burst" class="rate-limit-endpoint">
                    {{ t('ca.rateLimitBurst') }} {{ row.burst }}
                  </div>
                </template>
              </el-table-column>
              <el-table-column width="120" :label="t('ca.rateLimitActualWindow')">
                <template #default="{ row }">{{ formatWindow(row.window_seconds) }}</template>
              </el-table-column>
              <el-table-column min-width="160" :label="t('ca.rateLimitActualNote')">
                <template #default="{ row }">{{ row.note || '-' }}</template>
              </el-table-column>
              <el-table-column width="170" :label="t('ca.rateLimitActualUpdated')">
                <template #default="{ row }">{{ formatDate(row.updated_at) }}</template>
              </el-table-column>
              <el-table-column width="150" fixed="right" label-class-name="ca-actions-head" :label="t('ca.actions')">
                <template #default="{ row }">
                  <el-button text type="primary" size="small" @click="openActualRateLimitEdit(row)">
                    {{ t('common.edit') }}
                  </el-button>
                  <el-dropdown trigger="click" @command="(cmd: string) => handleActualRateLimitCommand(cmd, row)">
                    <el-button text size="small">
                      {{ t('common.more') }}<el-icon class="el-icon--right"><ArrowDown /></el-icon>
                    </el-button>
                    <template #dropdown>
                      <el-dropdown-menu>
                        <el-dropdown-item command="delete" divided>{{ t('common.delete') }}</el-dropdown-item>
                      </el-dropdown-menu>
                    </template>
                  </el-dropdown>
                </template>
              </el-table-column>
              <template #empty>
                <div class="ca-empty">{{ t('ca.rateLimitActualEmpty') }}</div>
              </template>
            </el-table>
          </div>
        </el-tab-pane>

        <el-tab-pane :label="t('ca.tabs.pools')" name="pools">
          <div class="filter-row">
            <span class="muted">{{ t('ca.poolCount', { count: pools.length }) }}</span>
            <span class="filter-spacer" />
            <el-button type="primary" :icon="Plus" @click="openPoolCreate">{{ t('ca.poolAdd') }}</el-button>
          </div>

          <div class="table-scroll">
            <el-table :data="pools" height="100%" style="width: 100%">
              <el-table-column min-width="200" :label="t('ca.poolName')">
                <template #default="{ row }">
                  <div class="ca-title">
                    <span class="ca-name">{{ row.name }}</span>
                    <span v-if="mode === 'pool' && acme.acme_ca_pool_id === row.id" class="tag-soft tag-blue">{{ t('ca.default') }}</span>
                    <span v-if="!row.enabled" class="tag-soft tag-gray">{{ t('common.disabled') }}</span>
                  </div>
                </template>
              </el-table-column>
              <el-table-column width="120" :label="t('ca.poolStrategy')">
                <template #default="{ row }">
                  <span class="tag-soft tag-gray">{{ strategyLabel(row.strategy) }}</span>
                </template>
              </el-table-column>
              <el-table-column min-width="280" :label="t('ca.poolCandidates')">
                <template #default="{ row }">
                  <el-tooltip :content="poolTooltip(row)" placement="top" :disabled="!enabledCandidates(row).length">
                    <div class="ca-chips">
                      <span v-for="(label, index) in poolChips(row)" :key="index" class="tag-soft tag-gray">{{ label }}</span>
                      <span v-if="poolHiddenCount(row) > 0" class="tag-soft tag-gray">+{{ poolHiddenCount(row) }}</span>
                      <span v-if="!enabledCandidates(row).length" class="muted">{{ t('ca.poolNoCandidates') }}</span>
                    </div>
                  </el-tooltip>
                </template>
              </el-table-column>
              <el-table-column width="150" fixed="right" label-class-name="ca-actions-head" :label="t('ca.actions')">
                <template #default="{ row }">
                  <el-button text type="primary" size="small" @click="openPoolEdit(row)">{{ t('common.edit') }}</el-button>
                  <el-dropdown trigger="click" @command="(cmd: string) => handlePoolCommand(cmd, row)">
                    <el-button text size="small">
                      {{ t('common.more') }}<el-icon class="el-icon--right"><ArrowDown /></el-icon>
                    </el-button>
                    <template #dropdown>
                      <el-dropdown-menu>
                        <el-dropdown-item command="delete" divided>{{ t('common.delete') }}</el-dropdown-item>
                      </el-dropdown-menu>
                    </template>
                  </el-dropdown>
                </template>
              </el-table-column>
              <template #empty>
                <div class="ca-empty">{{ t('ca.poolEmpty') }}</div>
              </template>
            </el-table>
          </div>
        </el-tab-pane>

        <el-tab-pane :label="t('ca.tabs.defaults')" name="defaults">
          <div class="ca-form-scroll">
            <div class="ca-effective" :class="{ 'is-warning': mode === 'pool' && !defaultPoolActive }">
              <el-icon><InfoFilled /></el-icon>
              <span>{{ effectiveSummary }}</span>
            </div>

            <el-form :model="acme" label-position="top" class="ca-default-form">
              <div class="grid grid-2" style="gap: 0 18px">
                <el-form-item :label="t('ca.acmeEmail')">
                  <el-input v-model="acme.acme_email" placeholder="name@example.com" />
                  <div class="form-help">{{ t('ca.acmeEmailHelp') }}</div>
                </el-form-item>
                <el-form-item :label="t('ca.defaultKeyType')">
                  <el-select v-model="acme.acme_key_type" style="width: 100%">
                    <el-option v-for="item in keyTypeOptions" :key="item.value" :label="item.label" :value="item.value" />
                  </el-select>
                </el-form-item>
                <el-form-item :label="t('ca.renewDays')">
                  <el-input-number v-model="acme.acme_renew_days" :min="1" :max="60" style="width: 100%" />
                </el-form-item>
              </div>

              <div class="ca-mode">
                <div class="ca-mode-title">{{ t('ca.defaultMode') }}</div>
                <el-radio-group v-model="mode" size="default">
                  <el-radio-button value="single">{{ t('ca.defaultModeSingle') }}</el-radio-button>
                  <el-radio-button value="pool">{{ t('ca.defaultModePool') }}</el-radio-button>
                </el-radio-group>

                <div class="grid grid-2 ca-mode-fields">
                  <el-form-item v-if="mode === 'single'" :label="t('ca.defaultCA')">
                    <el-select v-model="acme.acme_ca" style="width: 100%">
                      <el-option v-for="ca in meta?.cas || []" :key="ca.value" :label="ca.label" :value="ca.value" />
                    </el-select>
                    <div class="form-help">{{ t('ca.defaultCAHelp') }}</div>
                  </el-form-item>
                  <template v-else>
                    <el-form-item :label="t('ca.defaultPool')">
                      <el-select v-model="acme.acme_ca_pool_id" style="width: 100%">
                        <el-option
                          v-for="pool in pools"
                          :key="pool.id"
                          :label="pool.enabled ? pool.name : `${pool.name} · ${t('common.disabled')}`"
                          :value="pool.id"
                          :disabled="!pool.enabled"
                        />
                      </el-select>
                      <div class="form-help">{{ t('ca.defaultPoolHelp') }}</div>
                    </el-form-item>
                    <el-form-item :label="t('ca.fallbackCA')">
                      <el-select v-model="acme.acme_ca" style="width: 100%">
                        <el-option v-for="ca in meta?.cas || []" :key="ca.value" :label="ca.label" :value="ca.value" />
                      </el-select>
                    </el-form-item>
                  </template>
                </div>
                <div class="form-help">{{ t('ca.defaultModeHelp') }}</div>
              </div>
            </el-form>
          </div>

          <div class="ca-form-footer">
            <span class="muted">{{ t('ca.defaultParamsSub') }}</span>
            <el-button type="primary" :loading="savingACME" @click="saveACME">{{ t('ca.saveCerts') }}</el-button>
          </div>
        </el-tab-pane>
      </el-tabs>
    </div>

    <el-dialog
      v-model="poolDialogVisible"
      :title="poolEditingId ? t('ca.poolEditTitle') : t('ca.poolAddTitle')"
      width="680px"
      destroy-on-close
    >
      <el-form :model="poolForm" label-position="top">
        <div class="grid grid-2" style="gap: 0 16px">
          <el-form-item :label="t('ca.poolName')" required>
            <el-input v-model="poolForm.name" :placeholder="t('ca.poolNamePlaceholder')" maxlength="80" />
          </el-form-item>
          <el-form-item :label="t('ca.poolStrategy')">
            <el-select v-model="poolForm.strategy" style="width: 100%">
              <el-option :label="t('ca.strategyRoundRobin')" value="round_robin" />
              <el-option :label="t('ca.strategyRandom')" value="random" />
              <el-option :label="t('ca.strategyPriority')" value="priority" />
            </el-select>
          </el-form-item>
        </div>
        <el-form-item :label="t('common.enabled')">
          <el-switch v-model="poolForm.enabled" />
        </el-form-item>
        <el-form-item :label="t('ca.poolCandidates')">
          <div style="width: 100%">
            <div v-for="(item, index) in poolForm.items" :key="index" class="pool-item">
              <el-select v-model="item.ca_value" filterable style="flex: 1" :placeholder="t('ca.poolSelectCA')">
                <el-option v-for="ca in poolCAOptions(index)" :key="ca.value" :label="ca.label" :value="ca.value" />
              </el-select>
              <el-input-number v-model="item.priority" :min="0" :max="9999" controls-position="right" style="width: 120px" />
              <el-input-number v-model="item.weight" :min="1" :max="100" controls-position="right" style="width: 110px" />
              <el-switch v-model="item.enabled" />
              <el-button text type="danger" @click="removePoolItem(index)">{{ t('common.delete') }}</el-button>
            </div>
            <div class="form-help">{{ t('ca.poolCandidateHelp') }}</div>
          </div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="poolDialogVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="poolSaving" @click="savePool">{{ t('common.save') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog
      v-model="genericDialogVisible"
      :title="genericEditingId ? t('ca.genericEditTitle') : t('ca.genericAddTitle')"
      width="540px"
      destroy-on-close
    >
      <el-form :model="genericForm" label-position="top">
        <el-form-item :label="t('ca.genericName')" required>
          <el-input v-model="genericForm.name" :placeholder="t('ca.genericNamePlaceholder')" maxlength="80" />
        </el-form-item>
        <el-form-item :label="t('ca.genericURL')" required>
          <el-input v-model="genericForm.directory_url" :placeholder="t('ca.genericURLPlaceholder')" />
          <div class="form-help">{{ t('ca.genericURLHelp') }}</div>
        </el-form-item>
        <el-form-item :label="t('ca.genericEAB')">
          <el-switch v-model="genericForm.eab_required" />
        </el-form-item>
        <template v-if="genericForm.eab_required">
          <el-form-item :label="t('ca.eabKid')" required>
            <el-input v-model="genericForm.eab_kid" :placeholder="t('ca.eabKidPlaceholder')" maxlength="200" />
          </el-form-item>
          <el-form-item :label="t('ca.eabHmac')" required>
            <el-input
              v-model="genericForm.eab_hmac"
              type="password"
              show-password
              :placeholder="genericEditing?.eab_hmac_set ? t('ca.eabHmacPlaceholderSet') : t('ca.eabHmacPlaceholderNew')"
            />
            <div class="form-help">{{ t('ca.eabHelp') }}</div>
          </el-form-item>
          <div class="form-help">{{ t('ca.registerHint') }}</div>
        </template>
      </el-form>
      <template #footer>
        <el-button @click="genericDialogVisible = false">{{ t('ca.cancel') }}</el-button>
        <el-button :disabled="genericSaving || registering" @click="saveGeneric(false)">{{ t('ca.saveOnly') }}</el-button>
        <el-button type="primary" :loading="genericSaving || registering" @click="saveGeneric(true)">
          {{ t('ca.saveAndRegister') }}
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="dialogVisible" :title="t('ca.eabTitle', { ca: editing?.label || '' })" width="500px" destroy-on-close>
      <el-alert
        v-if="editing?.desc"
        :title="editing.desc"
        type="warning"
        :closable="false"
        show-icon
        style="margin-bottom: 18px"
      />
      <el-alert
        v-if="editing?.registered && editing.account_uri"
        :title="t('ca.registerSuccess')"
        type="success"
        :closable="false"
        show-icon
        style="margin-bottom: 18px"
      />
      <el-form :model="form" label-position="top">
        <el-form-item :label="t('ca.eabKid')" required>
          <el-input v-model="form.eab_kid" :placeholder="t('ca.eabKidPlaceholder')" maxlength="200" />
        </el-form-item>
        <el-form-item :label="t('ca.eabHmac')" required>
          <el-input
            v-model="form.eab_hmac"
            type="password"
            show-password
            :placeholder="editing?.eab_hmac_set ? t('ca.eabHmacPlaceholderSet') : t('ca.eabHmacPlaceholderNew')"
          />
          <div class="form-help">{{ t('ca.eabHelp') }}</div>
        </el-form-item>
      </el-form>
      <div class="form-help">{{ t('ca.registerHint') }}</div>
      <template #footer>
        <el-button
          v-if="editing?.eab_kid || editing?.eab_hmac_set"
          type="danger"
          plain
          :loading="saving"
          @click="clearEAB"
        >
          {{ t('ca.clear') }}
        </el-button>
        <el-button @click="dialogVisible = false">{{ t('ca.cancel') }}</el-button>
        <el-button :disabled="saving || registering" @click="saveEAB(false)">{{ t('ca.saveOnly') }}</el-button>
        <el-button type="primary" :loading="saving || registering" @click="saveEAB(true)">{{ t('ca.saveAndRegister') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog
      v-model="rateLimitVisible"
      :title="t('ca.rateLimitDrawerTitle', { ca: rateLimitRow?.label || '' })"
      width="760px"
      destroy-on-close
    >
      <el-alert
        :title="t('ca.rateLimitDisclaimer')"
        type="info"
        :closable="false"
        show-icon
        style="margin-bottom: 16px"
      />
      <div v-if="rateLimitProfile" class="rate-limit-meta">
        <el-link
          v-if="rateLimitProfile.source_url"
          :href="rateLimitProfile.source_url"
          target="_blank"
          rel="noopener noreferrer"
          type="primary"
        >
          {{ t('ca.rateLimitSource') }}
        </el-link>
        <span v-if="rateLimitProfile.last_synced" class="muted">
          {{ t('ca.rateLimitLastSynced', { date: formatDate(rateLimitProfile.last_synced, false) }) }}
        </span>
        <span v-if="rateLimitProfile.source_updated" class="muted">
          {{ t('ca.rateLimitSourceUpdated', { date: formatDate(rateLimitProfile.source_updated, false) }) }}
        </span>
      </div>
      <el-alert
        v-if="rateLimitProfile && (rateLimitProfile.note_key || rateLimitProfile.note)"
        :title="noteLabel(rateLimitProfile)"
        type="warning"
        :closable="false"
        show-icon
        style="margin-bottom: 16px"
      />
      <div v-if="!rateLimitItems.length" class="ca-empty rate-limit-empty">
        {{ t('ca.rateLimitEmpty') }}
      </div>
      <el-table v-else :data="rateLimitItems" size="small" style="width: 100%">
        <el-table-column :label="t('ca.rateLimitScope')" min-width="120">
          <template #default="{ row }">{{ scopeLabel(row) }}</template>
        </el-table-column>
        <el-table-column :label="t('ca.rateLimitMetric')" min-width="200">
          <template #default="{ row }">
            <div>{{ metricLabel(row) }}</div>
            <div v-if="row.endpoint" class="rate-limit-endpoint">{{ row.endpoint }}</div>
          </template>
        </el-table-column>
        <el-table-column :label="t('ca.rateLimitLimit')" width="110">
          <template #default="{ row }">
            <div>{{ row.limit.toLocaleString() }}</div>
            <div v-if="row.burst" class="rate-limit-endpoint">
              {{ t('ca.rateLimitBurst') }} {{ row.burst }}
            </div>
          </template>
        </el-table-column>
        <el-table-column :label="t('ca.rateLimitWindow')" width="140">
          <template #default="{ row }">{{ formatWindow(row.window_seconds) }}</template>
        </el-table-column>
        <el-table-column :label="t('ca.rateLimitNote')" min-width="160">
          <template #default="{ row }">{{ noteLabel(row) || '-' }}</template>
        </el-table-column>
      </el-table>
    </el-dialog>

    <el-dialog
      v-model="actualRateLimitDialogVisible"
      :title="actualRateLimitEditingId ? t('ca.rateLimitActualEditTitle') : t('ca.rateLimitActualAddTitle')"
      width="620px"
      destroy-on-close
    >
      <el-form label-position="top">
        <el-form-item :label="t('ca.rateLimitActualCA')" required>
          <el-select v-model="actualRateLimitForm.ca_value" filterable style="width: 100%">
            <el-option v-for="row in upstreamRows" :key="row.value" :label="row.label" :value="row.value" />
          </el-select>
        </el-form-item>
        <div class="rate-limit-form-grid">
          <el-form-item :label="t('ca.rateLimitActualScope')" required>
            <el-select
              v-model="actualRateLimitForm.scope"
              filterable
              allow-create
              default-first-option
              style="width: 100%"
            >
              <el-option
                v-for="scope in RATE_LIMIT_SCOPE_OPTIONS"
                :key="scope"
                :label="scopeLabel({ scope })"
                :value="scope"
              />
            </el-select>
          </el-form-item>
          <el-form-item :label="t('ca.rateLimitActualMetric')" required>
            <el-select
              v-model="actualRateLimitForm.metric"
              filterable
              allow-create
              default-first-option
              style="width: 100%"
            >
              <el-option
                v-for="metric in RATE_LIMIT_METRIC_OPTIONS"
                :key="metric"
                :label="metricLabel({ metric })"
                :value="metric"
              />
            </el-select>
          </el-form-item>
        </div>
        <el-form-item :label="t('ca.rateLimitActualEndpoint')">
          <el-input
            v-model="actualRateLimitForm.endpoint"
            :placeholder="t('ca.rateLimitActualEndpointPlaceholder')"
          />
        </el-form-item>
        <div class="rate-limit-form-grid">
          <el-form-item :label="t('ca.rateLimitActualLimit')" required>
            <el-input-number
              v-model="actualRateLimitForm.limit"
              :min="1"
              :max="1000000000"
              :step="1"
              controls-position="right"
              style="width: 100%"
            />
          </el-form-item>
          <el-form-item :label="t('ca.rateLimitActualWindow')">
            <el-input-number
              v-model="actualRateLimitForm.window_seconds"
              :min="0"
              :max="31536000"
              :step="1"
              controls-position="right"
              style="width: 100%"
            />
            <div class="muted rate-limit-hint">{{ t('ca.rateLimitActualWindowHint') }}</div>
          </el-form-item>
        </div>
        <el-form-item :label="t('ca.rateLimitActualBurst')">
          <el-input-number
            v-model="actualRateLimitForm.burst"
            :min="0"
            :max="1000000000"
            :step="1"
            controls-position="right"
            style="width: 100%"
          />
          <div class="muted rate-limit-hint">{{ t('ca.rateLimitActualBurstHint') }}</div>
        </el-form-item>
        <el-form-item :label="t('ca.rateLimitActualNote')">
          <el-input
            v-model="actualRateLimitForm.note"
            type="textarea"
            :rows="3"
            maxlength="500"
            show-word-limit
            :placeholder="t('ca.rateLimitActualNotePlaceholder')"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="actualRateLimitDialogVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="actualRateLimitSaving" @click="saveActualRateLimit">
          {{ t('ca.rateLimitActualSave') }}
        </el-button>
      </template>
    </el-dialog>

    <el-dialog
      v-model="intelligentDialogVisible"
      :title="t('ca.rateLimitSuggestionsTitle')"
      width="900px"
      destroy-on-close
    >
      <el-alert
        :title="t('ca.rateLimitIntelligentHint')"
        type="info"
        :closable="false"
        show-icon
        style="margin-bottom: 16px"
      />
      <el-alert
        v-if="!intelligentEnabled"
        :title="t('ca.rateLimitSuggestionsDisabled')"
        type="warning"
        :closable="false"
        show-icon
        style="margin-bottom: 16px"
      />

      <div class="rate-limit-suggestion-block">
        <div class="rate-limit-suggestion-head">
          <span>{{ t('ca.rateLimitOfficialMissing', { count: suggestions.official_missing }) }}</span>
          <el-button
            size="small"
            type="primary"
            :loading="importingOfficial"
            :disabled="suggestions.official_missing <= 0"
            @click="importOfficialSuggestions"
          >
            {{ t('ca.rateLimitImportOfficial') }}
          </el-button>
        </div>
      </div>

      <div class="rate-limit-suggestion-block">
        <div class="rate-limit-suggestion-head">
          <span>{{ t('ca.rateLimitObservations') }}</span>
          <span class="muted">
            {{ t('ca.rateLimitSuggestionCount', { count: pendingSuggestionCount }) }}
          </span>
        </div>
        <el-table
          v-if="suggestions.observations.length"
          :data="suggestions.observations"
          size="small"
          style="width: 100%"
        >
          <el-table-column min-width="150" :label="t('ca.rateLimitActualCA')">
            <template #default="{ row }">{{ caOptionLabel(row.ca_value) }}</template>
          </el-table-column>
          <el-table-column min-width="180" :label="t('ca.rateLimitActualMetric')">
            <template #default="{ row }">
              <div>{{ scopeLabel(row) }} / {{ metricLabel(row) }}</div>
              <div v-if="row.endpoint" class="rate-limit-endpoint">{{ row.endpoint }}</div>
            </template>
          </el-table-column>
          <el-table-column width="110" :label="t('ca.rateLimitActualLimit')">
            <template #default="{ row }">{{ row.limit.toLocaleString() }}</template>
          </el-table-column>
          <el-table-column width="110" :label="t('ca.rateLimitActualWindow')">
            <template #default="{ row }">{{ formatWindow(row.window_seconds) }}</template>
          </el-table-column>
          <el-table-column min-width="200" :label="t('ca.rateLimitObservationDetail')">
            <template #default="{ row }">
              <el-tooltip :content="row.detail" placement="top" :disabled="!row.detail">
                <span class="rate-limit-detail">{{ row.detail }}</span>
              </el-tooltip>
            </template>
          </el-table-column>
          <el-table-column width="150" :label="t('ca.rateLimitObservationTime')">
            <template #default="{ row }">
              <div>{{ formatDate(row.observed_at) }}</div>
              <div v-if="row.retry_after_seconds" class="rate-limit-endpoint">
                {{ t('ca.rateLimitObservationRetry') }} {{ formatWindow(row.retry_after_seconds) }}
              </div>
            </template>
          </el-table-column>
          <el-table-column width="150" fixed="right" label-class-name="ca-actions-head" :label="t('ca.actions')">
            <template #default="{ row }">
              <el-button
                text
                type="primary"
                size="small"
                :loading="suggestionActionId === row.id"
                @click="acceptObservation(row)"
              >
                {{ t('ca.rateLimitAccept') }}
              </el-button>
              <el-button
                text
                size="small"
                :disabled="suggestionActionId === row.id"
                @click="dismissObservation(row)"
              >
                {{ t('ca.rateLimitDismiss') }}
              </el-button>
            </template>
          </el-table-column>
        </el-table>
        <div v-else class="ca-empty rate-limit-empty">{{ t('ca.rateLimitSuggestionsEmpty') }}</div>
      </div>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { ArrowDown, InfoFilled, Plus, Refresh, Search } from '@element-plus/icons-vue'
import { api } from '../api'
import { loadMeta, loadSettings } from '../store'
import { apiErrorMessage, formatDate } from '../utils'
import type {
  ACMECA,
  CADef,
  CAConfig,
  CAPool,
  CAPoolItem,
  CAPoolStrategy,
  CARateLimit,
  CARateLimitInput,
  CARateLimitObservation,
  CARateLimitSuggestions,
  MessageResult,
  Meta,
  Settings,
  UpstreamRateLimitReference
} from '../types'

interface ACMEForm {
  acme_email: string
  acme_ca: string
  acme_ca_pool_id: number
  acme_key_type: string
  acme_renew_days: number
}

type UpstreamSource = 'builtin' | 'custom'
type UpstreamFilter = 'all' | UpstreamSource
type IssuanceMode = 'single' | 'pool'

interface CAUpstreamRow {
  value: string
  label: string
  desc: string
  url: string
  source: UpstreamSource
  eabRequired: boolean
  eabConfigured: boolean
  registered: boolean
  isDefault: boolean
  rateLimit: UpstreamRateLimitReference
  id?: number
  builtin?: CAConfig
  custom?: ACMECA
}

function emptyRateLimit(): UpstreamRateLimitReference {
  return { status: 'unpublished', items: [] }
}

const { t } = useI18n()
const tab = ref<'upstreams' | 'rateLimits' | 'pools' | 'defaults'>('upstreams')
const items = ref<CAConfig[]>([])
const genericItems = ref<ACMECA[]>([])
const pools = ref<CAPool[]>([])
const meta = ref<Meta | null>(null)
// 全局默认私钥类型只用于普通 ACME 签发，SM2 是零信任务级能力，不能设为全局默认。
const keyTypeOptions = computed(() => (meta.value?.key_types || []).filter((item) => item.value !== 'sm2'))
const loading = ref(false)
const poolSaving = ref(false)
const poolDialogVisible = ref(false)
const poolEditingId = ref<number | null>(null)
const saving = ref(false)
const savingACME = ref(false)
const registering = ref(false)
const registeringCA = ref('')
const dialogVisible = ref(false)
const editing = ref<CAConfig | null>(null)

const upstreamFilter = ref<UpstreamFilter>('all')
const upstreamKeyword = ref('')

const genericDialogVisible = ref(false)
const genericSaving = ref(false)
const genericEditingId = ref<number | null>(null)
const genericEditing = ref<ACMECA | null>(null)

const rateLimitVisible = ref(false)
const rateLimitRow = ref<CAUpstreamRow | null>(null)
const rateLimitItems = computed(() => rateLimitRow.value?.rateLimit.items || [])
const rateLimitProfile = computed(() => rateLimitRow.value?.rateLimit)

const RATE_LIMIT_SCOPE_OPTIONS = [
  'account',
  'registered_domain',
  'identifier',
  'ip',
  'ipv6_48',
  'project',
  'endpoint',
  'global'
]
const RATE_LIMIT_METRIC_OPTIONS = [
  'new_order',
  'certificate',
  'exact_identifier_set',
  'authz_failure',
  'consecutive_authz_failure',
  'new_account',
  'authorization',
  'authz_poll',
  'challenge',
  'cert_poll',
  'revocation',
  'http_request'
]

const actualRateLimits = ref<CARateLimit[]>([])
const actualRateLimitDialogVisible = ref(false)
const actualRateLimitSaving = ref(false)
const actualRateLimitEditingId = ref<number | null>(null)
const actualRateLimitForm = reactive<CARateLimitInput>({
  ca_value: '',
  scope: 'account',
  metric: 'new_order',
  endpoint: '',
  limit: 1,
  window_seconds: 3600,
  burst: 0,
  note: ''
})

const intelligentDialogVisible = ref(false)
const intelligentEnabled = ref(false)
const suggestions = ref<CARateLimitSuggestions>({
  enabled: false,
  observations: [],
  official_missing: 0
})
const importingOfficial = ref(false)
const suggestionActionId = ref<number | null>(null)
const pendingSuggestionCount = computed(() => suggestions.value.observations.length)

const form = reactive({ eab_kid: '', eab_hmac: '' })
const genericForm = reactive({
  name: '',
  directory_url: '',
  eab_required: true,
  eab_kid: '',
  eab_hmac: ''
})

const poolForm = reactive<{
  name: string
  strategy: CAPoolStrategy
  enabled: boolean
  items: CAPoolItem[]
}>({
  name: '',
  strategy: 'round_robin',
  enabled: true,
  items: []
})

const acme = reactive<ACMEForm>({
  acme_email: '',
  acme_ca: 'letsencrypt',
  acme_ca_pool_id: 0,
  acme_key_type: 'ecdsa',
  acme_renew_days: 30
})

const mode = ref<IssuanceMode>('single')

const upstreamRows = computed<CAUpstreamRow[]>(() => {
  const rows: CAUpstreamRow[] = items.value.map((ca) => ({
    value: ca.value,
    label: ca.label,
    desc: ca.desc || '',
    url: ca.url || '',
    source: 'builtin',
    eabRequired: !!ca.eab,
    eabConfigured: ca.eab ? ca.eab_hmac_set : false,
    registered: !!ca.registered,
    isDefault: ca.is_default,
    rateLimit: ca.rate_limit_reference || emptyRateLimit(),
    builtin: ca
  }))
  for (const ca of genericItems.value) {
    const value = `acme-ca:${ca.id}`
    rows.push({
      value,
      label: ca.name,
      desc: t('ca.genericTitle'),
      url: ca.directory_url,
      source: 'custom',
      eabRequired: ca.eab_required,
      eabConfigured: ca.eab_required ? ca.eab_hmac_set : false,
      registered: !!ca.registered,
      isDefault: acme.acme_ca === value,
      rateLimit: emptyRateLimit(),
      id: ca.id,
      custom: ca
    })
  }
  return rows
})

const builtinCount = computed(() => upstreamRows.value.filter((row) => row.source === 'builtin').length)
const customCount = computed(() => upstreamRows.value.filter((row) => row.source === 'custom').length)

const filteredUpstreams = computed(() => {
  const keyword = upstreamKeyword.value.trim().toLowerCase()
  return upstreamRows.value.filter((row) => {
    if (upstreamFilter.value !== 'all' && row.source !== upstreamFilter.value) return false
    if (!keyword) return true
    return [row.label, row.url, row.desc].some((value) => value.toLowerCase().includes(keyword))
  })
})

const defaultPool = computed(() => pools.value.find((pool) => pool.id === acme.acme_ca_pool_id))
const defaultPoolActive = computed(
  () => !!defaultPool.value?.enabled && (defaultPool.value.items || []).some((item) => item.enabled)
)
const defaultCALabel = computed(() => caOptionLabel(acme.acme_ca))
const effectiveSummary = computed(() => {
  if (mode.value === 'single') {
    return t('ca.effectiveSingle', { ca: defaultCALabel.value })
  }
  if (!defaultPool.value || !defaultPoolActive.value) {
    return t('ca.poolUnavailable', { ca: defaultCALabel.value })
  }
  return t('ca.effectivePool', { pool: defaultPool.value.name, ca: defaultCALabel.value })
})

function applySettings(data: Settings): void {
  Object.assign(acme, {
    acme_email: data.acme_email || '',
    acme_ca: data.acme_ca || 'letsencrypt',
    acme_ca_pool_id: data.acme_ca_pool_id || 0,
    acme_key_type: data.acme_key_type === 'sm2' ? 'ecdsa' : data.acme_key_type || 'ecdsa',
    acme_renew_days: data.acme_renew_days || 30
  })
  mode.value = acme.acme_ca_pool_id > 0 ? 'pool' : 'single'
}

async function load(): Promise<void> {
  loading.value = true
  try {
    const [caItems, generic, poolItems, actualLimits, suggestionData, metaData, settingData] = await Promise.all([
      api.get<CAConfig[]>('/ca-configs'),
      api.get<ACMECA[]>('/acme-cas'),
      api.get<CAPool[]>('/ca-pools'),
      api.get<CARateLimit[]>('/ca-rate-limits'),
      api.get<CARateLimitSuggestions>('/ca-rate-limits/suggestions'),
      loadMeta(true),
      loadSettings(true)
    ])
    items.value = caItems || []
    genericItems.value = generic || []
    pools.value = poolItems || []
    actualRateLimits.value = actualLimits || []
    if (suggestionData) {
      suggestions.value = suggestionData
      intelligentEnabled.value = !!suggestionData.enabled
    }
    meta.value = metaData
    applySettings(settingData)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

function strategyLabel(value?: string): string {
  switch (value) {
    case 'random':
      return t('ca.strategyRandom')
    case 'priority':
      return t('ca.strategyPriority')
    default:
      return t('ca.strategyRoundRobin')
  }
}

function caOptionLabel(value: string): string {
  return (meta.value?.cas || []).find((item) => item.value === value)?.label || value
}

const RATE_LIMIT_SCOPE_KEYS: Record<string, string> = {
  account: 'ca.rateLimitScopeAccount',
  registered_domain: 'ca.rateLimitScopeRegisteredDomain',
  identifier: 'ca.rateLimitScopeIdentifier',
  ip: 'ca.rateLimitScopeIP',
  ipv6_48: 'ca.rateLimitScopeIPv6',
  project: 'ca.rateLimitScopeProject',
  endpoint: 'ca.rateLimitScopeEndpoint',
  global: 'ca.rateLimitScopeGlobal'
}

const RATE_LIMIT_METRIC_KEYS: Record<string, string> = {
  new_order: 'ca.rateLimitMetricNewOrder',
  certificate: 'ca.rateLimitMetricCertificate',
  exact_identifier_set: 'ca.rateLimitMetricExactIdentifierSet',
  authz_failure: 'ca.rateLimitMetricAuthzFailure',
  consecutive_authz_failure: 'ca.rateLimitMetricConsecutiveAuthzFailure',
  new_account: 'ca.rateLimitMetricNewAccount',
  authorization: 'ca.rateLimitMetricAuthorization',
  authz_poll: 'ca.rateLimitMetricAuthzPoll',
  challenge: 'ca.rateLimitMetricChallenge',
  cert_poll: 'ca.rateLimitMetricCertPoll',
  revocation: 'ca.rateLimitMetricRevocation',
  http_request: 'ca.rateLimitMetricHTTPRequest'
}

function openRateLimit(row: CAUpstreamRow): void {
  rateLimitRow.value = row
  rateLimitVisible.value = true
}

function scopeLabel(item: { scope: string }): string {
  const key = RATE_LIMIT_SCOPE_KEYS[item.scope]
  return key ? t(key) : item.scope
}

function metricLabel(item: { metric: string }): string {
  const key = RATE_LIMIT_METRIC_KEYS[item.metric]
  return key ? t(key) : item.metric
}

function noteLabel(value: { note_key?: string; note?: string }): string {
  if (value.note_key) return t(value.note_key)
  return value.note || ''
}

function formatWindow(seconds: number): string {
  if (!seconds || seconds <= 0) return t('ca.rateLimitNoWindow')
  if (seconds % 86400 === 0) return t('ca.rateLimitWindowDays', { n: seconds / 86400 })
  if (seconds % 3600 === 0) return t('ca.rateLimitWindowHours', { n: seconds / 3600 })
  if (seconds % 60 === 0) return t('ca.rateLimitWindowMinutes', { n: seconds / 60 })
  return t('ca.rateLimitWindowSeconds', { n: seconds })
}

function openActualRateLimitCreate(): void {
  actualRateLimitEditingId.value = null
  Object.assign(actualRateLimitForm, {
    ca_value: upstreamRows.value[0]?.value || '',
    scope: 'account',
    metric: 'new_order',
    endpoint: '',
    limit: 1,
    window_seconds: 3600,
    burst: 0,
    note: ''
  })
  actualRateLimitDialogVisible.value = true
}

function openActualRateLimitEdit(row: CARateLimit): void {
  actualRateLimitEditingId.value = row.id
  Object.assign(actualRateLimitForm, {
    ca_value: row.ca_value,
    scope: row.scope,
    metric: row.metric,
    endpoint: row.endpoint || '',
    limit: row.limit,
    window_seconds: row.window_seconds,
    burst: row.burst,
    note: row.note || ''
  })
  actualRateLimitDialogVisible.value = true
}

function handleActualRateLimitCommand(command: string, row: CARateLimit): void {
  if (command === 'delete') void deleteActualRateLimit(row)
}

async function saveActualRateLimit(): Promise<void> {
  if (!actualRateLimitForm.ca_value) {
    ElMessage.warning(t('ca.rateLimitActualCARequired'))
    return
  }
  if (!actualRateLimitForm.scope.trim()) {
    ElMessage.warning(t('ca.rateLimitActualScopeRequired'))
    return
  }
  if (!actualRateLimitForm.metric.trim()) {
    ElMessage.warning(t('ca.rateLimitActualMetricRequired'))
    return
  }
  if (!actualRateLimitForm.limit || actualRateLimitForm.limit <= 0) {
    ElMessage.warning(t('ca.rateLimitActualLimitRequired'))
    return
  }
  if (actualRateLimitForm.window_seconds < 0) {
    ElMessage.warning(t('ca.rateLimitActualWindowInvalid'))
    return
  }
  if (actualRateLimitForm.burst < 0) {
    ElMessage.warning(t('ca.rateLimitActualBurstInvalid'))
    return
  }

  actualRateLimitSaving.value = true
  try {
    const payload = {
      ca_value: actualRateLimitForm.ca_value,
      scope: actualRateLimitForm.scope.trim(),
      metric: actualRateLimitForm.metric.trim(),
      endpoint: actualRateLimitForm.endpoint.trim(),
      limit: actualRateLimitForm.limit,
      window_seconds: actualRateLimitForm.window_seconds,
      burst: actualRateLimitForm.burst,
      note: actualRateLimitForm.note.trim()
    }
    const saved = await (actualRateLimitEditingId.value
      ? api.put(`/ca-rate-limits/${actualRateLimitEditingId.value}`, payload)
      : api.post('/ca-rate-limits', payload))
    if (saved === null) return
    ElMessage.success(
      actualRateLimitEditingId.value ? t('ca.rateLimitActualUpdatedMsg') : t('ca.rateLimitActualCreated')
    )
    actualRateLimitDialogVisible.value = false
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    actualRateLimitSaving.value = false
  }
}

async function deleteActualRateLimit(row: CARateLimit): Promise<void> {
  try {
    await ElMessageBox.confirm(t('ca.rateLimitActualDeleteConfirm'), t('ca.rateLimitActualDeleteTitle'), {
      confirmButtonText: t('common.delete'),
      cancelButtonText: t('common.cancel'),
      type: 'warning'
    })
  } catch (_) {
    return
  }
  try {
    const deleted = await api.delete(`/ca-rate-limits/${row.id}`)
    if (deleted === null) return
    ElMessage.success(t('ca.rateLimitActualDeleted'))
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  }
}

function sourceLabel(source: string): string {
  switch (source) {
    case 'official':
      return t('ca.rateLimitSourceOfficial')
    case 'observed':
      return t('ca.rateLimitSourceObserved')
    default:
      return t('ca.rateLimitSourceManual')
  }
}

function sourceClass(source: string): string {
  switch (source) {
    case 'official':
      return 'tag-blue'
    case 'observed':
      return 'tag-green'
    default:
      return 'tag-gray'
  }
}

async function loadSuggestions(): Promise<void> {
  const data = await api.get<CARateLimitSuggestions>('/ca-rate-limits/suggestions')
  if (data === null) return
  suggestions.value = data
  intelligentEnabled.value = !!data.enabled
}

async function toggleIntelligentMode(value: string | number | boolean): Promise<void> {
  const enabled = !!value
  try {
    const data = await api.post<{ enabled: boolean }>('/ca-rate-limits/intelligent', { enabled })
    if (data === null) {
      intelligentEnabled.value = !enabled
      return
    }
    intelligentEnabled.value = !!data.enabled
    ElMessage.success(
      data.enabled ? t('ca.rateLimitIntelligentEnabled') : t('ca.rateLimitIntelligentDisabled')
    )
    await loadSuggestions().catch(() => undefined)
  } catch (error: unknown) {
    intelligentEnabled.value = !enabled
    ElMessage.error(apiErrorMessage(error))
  }
}

function openIntelligentDialog(): void {
  intelligentDialogVisible.value = true
  loadSuggestions().catch((error: unknown) => {
    ElMessage.error(apiErrorMessage(error))
  })
}

async function importOfficialSuggestions(): Promise<void> {
  importingOfficial.value = true
  try {
    const data = await api.post<{ created: number; skipped: number }>('/ca-rate-limits/import-official')
    if (data === null) return
    ElMessage.success(
      t('ca.rateLimitImportOfficialDone', { created: data.created, skipped: data.skipped })
    )
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    importingOfficial.value = false
  }
}

async function acceptObservation(row: CARateLimitObservation): Promise<void> {
  suggestionActionId.value = row.id
  try {
    const data = await api.post(`/ca-rate-limits/observations/${row.id}/accept`)
    if (data === null) return
    ElMessage.success(t('ca.rateLimitAccepted'))
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    suggestionActionId.value = null
  }
}

async function dismissObservation(row: CARateLimitObservation): Promise<void> {
  suggestionActionId.value = row.id
  try {
    const data = await api.post(`/ca-rate-limits/observations/${row.id}/dismiss`)
    if (data === null) return
    ElMessage.success(t('ca.rateLimitDismissed'))
    await loadSuggestions()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    suggestionActionId.value = null
  }
}

function enabledCandidates(pool: CAPool): CAPoolItem[] {
  return (pool.items || []).filter((item) => item.enabled).sort((a, b) => a.priority - b.priority)
}

function poolChips(pool: CAPool): string[] {
  return enabledCandidates(pool)
    .slice(0, 3)
    .map((item) => caOptionLabel(item.ca_value))
}

function poolHiddenCount(pool: CAPool): number {
  return Math.max(0, enabledCandidates(pool).length - 3)
}

function poolTooltip(pool: CAPool): string {
  return enabledCandidates(pool)
    .map((item) => `${caOptionLabel(item.ca_value)} · P${item.priority} · W${item.weight}`)
    .join('；')
}

function newPoolItem(): CAPoolItem {
  return { ca_value: '', priority: 10, weight: 1, enabled: true }
}

// 始终在末尾保留一行空白候选：选中 CA 后自动追加下一行，便于连续快速选择。
watch(
  () => poolForm.items.map((item) => item.ca_value),
  () => {
    if (poolForm.items.every((item) => item.ca_value)) {
      poolForm.items.push(newPoolItem())
    }
  }
)

function openPoolCreate(): void {
  poolEditingId.value = null
  Object.assign(poolForm, {
    name: '',
    strategy: 'round_robin',
    enabled: true,
    items: [newPoolItem()]
  })
  poolDialogVisible.value = true
}

function openPoolEdit(row: CAPool): void {
  poolEditingId.value = row.id
  Object.assign(poolForm, {
    name: row.name,
    strategy: row.strategy,
    enabled: row.enabled,
    items: (row.items || []).map((item) => ({ ...item }))
  })
  poolDialogVisible.value = true
}

function removePoolItem(index: number): void {
  poolForm.items.splice(index, 1)
}

// 候选下拉框只展示未被其他行占用的 CA，避免同一调度组内重复选择。
// 保留当前行自身的值，防止已选项被过滤后下拉框无法正常回显。
function poolCAOptions(index: number): CADef[] {
  const current = poolForm.items[index]?.ca_value || ''
  const taken = new Set(
    poolForm.items
      .filter((_, itemIndex) => itemIndex !== index)
      .map((item) => item.ca_value)
      .filter((value) => value !== '')
  )
  return (meta.value?.cas || []).filter((ca) => ca.value === current || (ca.value !== 'zotrus' && !taken.has(ca.value)))
}

function handlePoolCommand(command: string, row: CAPool): void {
  if (command === 'delete') void deletePool(row)
}

async function savePool(): Promise<void> {
  if (!poolForm.name.trim()) {
    ElMessage.warning(t('ca.poolNameRequired'))
    return
  }
  const items = poolForm.items
    .filter((item) => item.ca_value)
    .map((item, index) => ({
      ca_value: item.ca_value,
      priority: item.priority ?? index * 10,
      weight: item.weight || 1,
      enabled: item.enabled
    }))
  if (!items.some((item) => item.enabled)) {
    ElMessage.warning(t('ca.poolEmptyWarning'))
    return
  }
  poolSaving.value = true
  try {
    const payload = {
      name: poolForm.name.trim(),
      strategy: poolForm.strategy,
      enabled: poolForm.enabled,
      items
    }
    const saved = await (poolEditingId.value
      ? api.put(`/ca-pools/${poolEditingId.value}`, payload)
      : api.post('/ca-pools', payload))
    if (saved === null) return
    ElMessage.success(poolEditingId.value ? t('ca.poolUpdated') : t('ca.poolCreated'))
    poolDialogVisible.value = false
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    poolSaving.value = false
  }
}

async function deletePool(row: CAPool): Promise<void> {
  try {
    await ElMessageBox.confirm(t('ca.poolDeleteConfirm', { name: row.name }), t('ca.poolDeleteTitle'), {
      confirmButtonText: t('common.delete'),
      cancelButtonText: t('common.cancel'),
      type: 'warning'
    })
  } catch (_) {
    return
  }
  try {
    const deleted = await api.delete(`/ca-pools/${row.id}`)
    if (deleted === null) return
    ElMessage.success(t('ca.poolDeleted'))
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  }
}

function openGenericCreate(): void {
  genericEditingId.value = null
  genericEditing.value = null
  Object.assign(genericForm, {
    name: '',
    directory_url: '',
    eab_required: true,
    eab_kid: '',
    eab_hmac: ''
  })
  genericDialogVisible.value = true
}

function openGenericEdit(row: ACMECA): void {
  genericEditingId.value = row.id
  genericEditing.value = row
  Object.assign(genericForm, {
    name: row.name,
    directory_url: row.directory_url,
    eab_required: row.eab_required,
    eab_kid: row.eab_kid || '',
    eab_hmac: ''
  })
  genericDialogVisible.value = true
}

function openBuiltinEAB(row: CAUpstreamRow): void {
  if (row.builtin) openConfig(row.builtin)
}

// registerBuiltinCA 为不需要 EAB 的内置公共 CA（如 Let's Encrypt）注册账户。
// 注册可提前验证目录地址与邮箱是否可用，并复用已存在的账户。
async function registerBuiltinCA(row: CAUpstreamRow): Promise<void> {
  registeringCA.value = row.value
  try {
    const data = await api.post<{ message?: string }>(`/ca-configs/${row.value}/register`)
    ElMessage.success(data?.message || t('ca.registerSuccess'))
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    registeringCA.value = ''
  }
}

function editCustomUpstream(row: CAUpstreamRow): void {
  if (row.custom) openGenericEdit(row.custom)
}

function handleUpstreamCommand(command: string, row: CAUpstreamRow): void {
  if (command === 'delete' && row.custom) void deleteGeneric(row.custom)
}

async function saveGeneric(register = false): Promise<void> {
  if (!genericForm.name.trim()) {
    ElMessage.warning(t('ca.genericNameRequired'))
    return
  }
  if (!genericForm.directory_url.trim()) {
    ElMessage.warning(t('ca.genericURLRequired'))
    return
  }
  if (genericForm.eab_required) {
    if (!genericForm.eab_kid.trim()) {
      ElMessage.warning(t('ca.kidRequired'))
      return
    }
    if (!genericForm.eab_hmac.trim() && !genericEditing.value?.eab_hmac_set) {
      ElMessage.warning(t('ca.hmacRequired'))
      return
    }
  }
  genericSaving.value = true
  try {
    const payload = {
      name: genericForm.name.trim(),
      directory_url: genericForm.directory_url.trim(),
      eab_required: genericForm.eab_required,
      eab_kid: genericForm.eab_kid.trim(),
      eab_hmac: genericForm.eab_hmac.trim()
    }
    const saved = await (genericEditingId.value
      ? api.put<ACMECA>(`/acme-cas/${genericEditingId.value}`, payload)
      : api.post<ACMECA>('/acme-cas', payload))
    if (saved === null) return
    ElMessage.success(genericEditingId.value ? t('ca.genericUpdated') : t('ca.genericCreated'))
    const id = genericEditingId.value ?? saved.id
    if (register && id) {
      await registerAccount(`/acme-cas/${id}/register`)
    }
    genericDialogVisible.value = false
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    genericSaving.value = false
  }
}

async function deleteGeneric(row: ACMECA): Promise<void> {
  try {
    await ElMessageBox.confirm(t('ca.genericDeleteConfirm', { name: row.name }), t('ca.genericDeleteTitle'), {
      confirmButtonText: t('ca.genericDelete'),
      cancelButtonText: t('common.cancel'),
      type: 'warning'
    })
  } catch (_) {
    return
  }
  try {
    const deleted = await api.delete(`/acme-cas/${row.id}`)
    if (deleted === null) return
    ElMessage.success(t('ca.genericDeleted'))
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  }
}

async function saveACME(): Promise<void> {
  if (mode.value === 'pool') {
    if (!acme.acme_ca_pool_id) {
      ElMessage.warning(t('ca.defaultPoolRequired'))
      return
    }
    if (!defaultPoolActive.value) {
      ElMessage.warning(t('ca.defaultPoolUnavailable'))
      return
    }
  }
  savingACME.value = true
  try {
    const saved = await api.put('/settings', {
      acme_email: acme.acme_email,
      acme_ca: acme.acme_ca || 'letsencrypt',
      acme_ca_pool_id: mode.value === 'pool' ? acme.acme_ca_pool_id : 0,
      acme_key_type: acme.acme_key_type,
      acme_renew_days: acme.acme_renew_days
    })
    if (saved === null) return
    ElMessage.success(t('ca.saved'))
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    savingACME.value = false
  }
}

function openConfig(ca: CAConfig): void {
  editing.value = ca
  form.eab_kid = ca.eab_kid || ''
  form.eab_hmac = ''
  dialogVisible.value = true
}

// registerAccount 调用注册接口。内置 CA 与通用上游共用同一段服务层逻辑，
// 仅接口路径不同。
async function registerAccount(endpoint: string): Promise<boolean> {
  registering.value = true
  try {
    const data = await api.post<{ message?: string }>(endpoint)
    ElMessage.success(data?.message || t('ca.registerSuccess'))
    return true
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
    return false
  } finally {
    registering.value = false
  }
}

async function saveEAB(register = false): Promise<void> {
  if (!editing.value) return
  const currentCA = editing.value
  if (!form.eab_kid.trim()) {
    ElMessage.warning(t('ca.kidRequired'))
    return
  }
  if (!form.eab_hmac.trim() && !editing.value.eab_hmac_set) {
    ElMessage.warning(t('ca.hmacRequired'))
    return
  }
  saving.value = true
  try {
    const data = await api.put<MessageResult>(`/ca-configs/${currentCA.value}`, {
      eab_kid: form.eab_kid.trim(),
      eab_hmac: form.eab_hmac.trim()
    })
    if (data === null) return
    if (!register) {
      ElMessage.success(data?.message || t('ca.eabSaved'))
      dialogVisible.value = false
      await load()
      return
    }
    // 凭据已落库；注册失败时保留对话框，便于用户直接重试。
    if (await registerAccount(`/ca-configs/${currentCA.value}/register`)) {
      dialogVisible.value = false
    }
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    saving.value = false
  }
}

async function clearEAB(): Promise<void> {
  if (!editing.value) return
  const currentCA = editing.value
  try {
    await ElMessageBox.confirm(t('ca.clearConfirm', { ca: editing.value.label }), t('ca.clearTitle'), {
      confirmButtonText: t('ca.clear'),
      cancelButtonText: t('common.cancel'),
      type: 'warning'
    })
  } catch (_) {
    return
  }
  saving.value = true
  try {
    const data = await api.put<MessageResult>(`/ca-configs/${currentCA.value}`, { clear: true })
    if (data === null) return
    ElMessage.success(data?.message || t('ca.eabCleared'))
    dialogVisible.value = false
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.ca-card {
  padding: 0;
  overflow: hidden;
}

.ca-tabs :deep(.el-tabs__header) {
  margin: 0;
  padding: 0 20px;
}

.ca-tabs :deep(.el-tabs__item) {
  padding: 0 12px;
}

.ca-tabs :deep(.el-tabs__item:first-child) {
  padding-left: 0;
}

.filter-row {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 20px;
  flex: none;
}

.filter-row .muted {
  font-size: 12px;
}

.filter-spacer {
  margin-left: auto;
}

.ca-notice {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 9px 20px;
  background: #f8fafc;
  border-bottom: 1px solid var(--kp-border);
  color: #64748b;
  font-size: 12px;
  line-height: 1.5;
  flex: none;
}

.ca-notice .el-icon {
  margin-top: 1px;
  color: #94a3b8;
}

.ca-title {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
  font-weight: 600;
  font-size: 14px;
  color: #0f172a;
}

.ca-name {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ca-desc {
  margin-top: 3px;
  color: #94a3b8;
  font-size: 12px;
  line-height: 1.5;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ca-url {
  display: block;
  color: #475569;
  font-size: 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ca-card :deep(.el-table .cell) {
  padding: 0 20px;
}

/* “操作”表头文字较窄，单独收紧内边距，避免与其他列共用 20px 显得过于松散。 */
:deep(.el-table th.ca-actions-head .cell) {
  padding: 5px 11px;
}

.ca-chips {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.ca-empty {
  padding: 40px 0;
  color: #94a3b8;
}

.rate-limit-cell {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
}

.rate-limit-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 16px;
  margin-bottom: 16px;
  font-size: 12px;
}

.rate-limit-endpoint {
  margin-top: 2px;
  color: #94a3b8;
  font-size: 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.rate-limit-empty {
  padding: 32px 0;
  text-align: center;
}

.rate-limit-form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0 16px;
}

.rate-limit-hint {
  margin-top: 2px;
  font-size: 12px;
  line-height: 1.4;
}

.rate-limit-intelligent-switch {
  display: flex;
  align-items: center;
  gap: 4px;
}

.rate-limit-suggestion-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 18px;
  height: 18px;
  margin-left: 4px;
  padding: 0 5px;
  border-radius: 9px;
  background: #ef4444;
  color: #fff;
  font-size: 11px;
  line-height: 1;
}

.rate-limit-suggestion-block {
  margin-bottom: 18px;
}

.rate-limit-suggestion-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 8px;
}

.rate-limit-detail {
  display: block;
  max-width: 220px;
  overflow: hidden;
  color: #94a3b8;
  font-size: 12px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ca-form-scroll {
  padding: 4px 20px 20px;
}

.ca-effective {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 4px 0 18px;
  padding: 10px 12px;
  background: #f8fafc;
  border: 1px solid var(--kp-border);
  color: #475569;
  font-size: 12px;
}

.ca-effective.is-warning {
  background: #fffbeb;
  border-color: #fde68a;
  color: #92400e;
}

.ca-mode {
  margin-top: 6px;
  padding-top: 18px;
  border-top: 1px solid var(--kp-border);
}

.ca-mode-title {
  margin-bottom: 12px;
  font-weight: 600;
  font-size: 14px;
  color: #0f172a;
}

.ca-mode-fields {
  margin-top: 16px;
}

.ca-form-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 20px;
  border-top: 1px solid var(--kp-border);
  flex: none;
}

.ca-form-footer .muted {
  font-size: 12px;
}

.pool-item {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 8px;
}

/* 桌面端：标签页内部接上高度链，只有表体/表单滚动。 */
@media (min-width: 861px) {
  .ca-card {
    flex: 1 1 auto;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }

  .ca-card :deep(.el-tabs) {
    flex: 1 1 auto;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }

  .ca-card :deep(.el-tabs__content) {
    flex: 1 1 auto;
    min-height: 0;
    overflow: hidden;
  }

  .ca-card :deep(.el-tab-pane) {
    height: 100%;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }

  .ca-card :deep(.el-tab-pane > .table-scroll) {
    flex: 1 1 auto;
    min-height: 0;
  }

  .ca-card :deep(.el-tab-pane > .table-scroll > .el-table) {
    min-width: 0;
  }

  .ca-form-scroll {
    flex: 1 1 auto;
    min-height: 0;
    overflow-y: auto;
  }

  .ca-form-footer {
    flex: none;
  }
}

@media (max-width: 860px) {
  .ca-tabs :deep(.el-tabs__header) {
    padding: 0 12px;
  }

  .filter-row {
    padding: 12px;
  }

  .filter-row :deep(.el-input) {
    width: 100% !important;
  }

  .filter-spacer {
    margin-left: 0;
  }

  .ca-notice {
    padding: 9px 12px;
  }

  .ca-form-scroll {
    padding: 4px 12px 16px;
  }

  .ca-form-footer {
    padding: 12px;
  }
}

@media (max-width: 620px) {
  .pool-item {
    flex-wrap: wrap;
  }

  .pool-item :deep(.el-select) {
    flex: 1 1 100%;
  }

  .ca-form-footer {
    flex-direction: column;
    align-items: stretch;
  }

  .ca-form-footer .el-button {
    width: 100%;
  }
}
</style>
