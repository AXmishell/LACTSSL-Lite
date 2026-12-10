<template>
  <div class="page table-page">
    <div class="page-head">
      <div>
        <h1>{{ t('certs.title') }}</h1>
      </div>
      <div class="page-actions">
        <el-input v-model="keyword" :placeholder="t('certs.searchDomain')" clearable style="width: 200px">
          <template #prefix><el-icon><Search /></el-icon></template>
        </el-input>
        <el-button type="warning" plain :icon="Delete" @click="openCleanup">{{ t('certs.cleanup') }}</el-button>
        <el-button :icon="Refresh" circle @click="load" />
      </div>
    </div>

    <div class="cert-list table-fill">
      <div class="k-card table-fill" style="padding: 0; overflow: hidden">
        <div class="filter-row">
          <el-radio-group v-model="filter" size="default">
            <el-radio-button value="all">{{ t('certs.all', { count: sourceCerts.length }) }}</el-radio-button>
            <el-radio-button value="valid">{{ t('certs.valid', { count: counts.valid }) }}</el-radio-button>
            <el-radio-button value="expiring">{{ t('certs.expiring30', { count: counts.expiring }) }}</el-radio-button>
            <el-radio-button value="expired">{{ t('certs.expired', { count: counts.expired }) }}</el-radio-button>
          </el-radio-group>
          <div class="filter-meta">
            <el-select v-model="sourceFilter" clearable :placeholder="t('certs.allSources')" style="width: 150px">
              <el-option :label="t('certs.sourceTask')" value="task" />
              <el-option :label="t('certs.sourceCSR')" value="csr" />
            </el-select>
          </div>
        </div>

        <div class="table-scroll">
          <el-table
            ref="tableRef"
            :data="filtered"
            row-key="id"
            v-loading="loading"
            height="100%"
            style="width: 100%"
            @selection-change="onSelectionChange"
          >
            <el-table-column type="selection" width="48" fixed="left" :reserve-selection="true" />
            <el-table-column min-width="230" :label="t('certs.primaryDomain')">
              <template #default="{ row }">
                <div class="domain-cell">
                  <div class="domain-main-row">
                    <span class="domain-main">{{ row.primary_domain }}</span>
                    <span v-if="row.has_sm2" class="tag-soft tag-blue">{{ t('certs.sm2Badge') }}</span>
                  </div>
                  <span class="domain-sub">{{ t('certs.domainsCount', { count: row.domains?.length || 1, issuer: row.issuer || t('certs.unknownIssuer') }) }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column width="140" :label="t('certs.issuer')">
              <template #default="{ row }">
                <span class="tag-soft tag-gray">{{ caLabel(row.ca) }}</span>
              </template>
            </el-table-column>
            <el-table-column width="120" :label="t('certs.source')">
              <template #default="{ row }">
                <el-tag :type="sourceTagType(row.source)" effect="plain" round size="small">{{ sourceLabel(row.source) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column width="190" :label="t('certs.expiresAt')">
              <template #default="{ row }">
                <div class="domain-cell">
                  <span>{{ formatDate(row.not_after) }}</span>
                  <span class="days-left">{{ t('certs.remainingDays', { days: daysLeft(row.not_after) }) }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column width="120" :label="t('certs.status')">
              <template #default="{ row }">
                <el-tag :type="certState(row).type" effect="light" round size="small">{{ certState(row).label }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column width="150" :label="t('certs.issuedAt')">
              <template #default="{ row }">
                <span class="muted">{{ formatDate(row.created_at) }}</span>
              </template>
            </el-table-column>
            <el-table-column width="255" :label="t('certs.actions')" fixed="right">
              <template #default="{ row }">
                <el-button text type="primary" size="small" @click="openDetail(row)">{{ t('certs.details') }}</el-button>
                <el-dropdown trigger="click" @command="(kind: string) => download(row, kind)">
                  <el-button text size="small">{{ t('certs.download') }}<el-icon class="el-icon--right"><ArrowDown /></el-icon></el-button>
                  <template #dropdown>
                    <el-dropdown-menu>
                      <el-dropdown-item command="fullchain">{{ t('certs.fullchain') }}</el-dropdown-item>
                      <el-dropdown-item command="cert">{{ t('certs.cert') }}</el-dropdown-item>
                      <el-dropdown-item v-if="hasPrivateKey(row)" command="key">{{ t('certs.key') }}</el-dropdown-item>
                    </el-dropdown-menu>
                  </template>
                </el-dropdown>
                <el-button v-if="canDeploy(row)" text size="small" @click="openDeploy(row)">{{ t('certs.deploy') }}</el-button>
                <el-button text type="danger" size="small" @click="remove(row)">{{ t('common.delete') }}</el-button>
              </template>
            </el-table-column>
            <template #empty>
              <div style="padding: 40px 0; color: #94a3b8">
                <el-icon size="30"><Document /></el-icon>
                <p>{{ t('certs.empty') }}</p>
              </div>
            </template>
          </el-table>
        </div>
        <div class="batch-foot" :class="{ 'is-selecting': showBatchBar && selectedCerts.length }">
          <div v-if="showBatchBar && selectedCerts.length" class="batch-bar">
            <div class="batch-actions">
              <el-button
                size="small"
                type="primary"
                plain
                :icon="Download"
                :loading="batchDownloading"
                :title="t('certs.batchDownload')"
                @click="batchDownload"
              >
                <span class="cert-batch-label">{{ t('certs.batchDownload') }}</span>
              </el-button>
              <el-button
                size="small"
                :icon="UploadFilled"
                :disabled="deployableSelected.length === 0"
                :title="t('certs.batchDeploy')"
                @click="openBatchDeploy"
              >
                <span class="cert-batch-label">{{ t('certs.batchDeploy') }}</span>
              </el-button>
              <el-button
                size="small"
                type="danger"
                plain
                :icon="Delete"
                :loading="batchDeleting"
                :title="t('certs.batchDelete')"
                @click="batchRemove"
              >
                <span class="cert-batch-label">{{ t('certs.batchDelete') }}</span>
              </el-button>
              <el-button size="small" text :icon="Close" :title="t('certs.clearSelection')" @click="clearSelection">
                <span class="cert-batch-label">{{ t('certs.clearSelection') }}</span>
              </el-button>
            </div>
            <span class="batch-count">{{ t('certs.selectedCount', { count: selectedCerts.length }) }}</span>
          </div>
          <span v-else class="muted">{{ t('certs.count', { count: filtered.length }) }}</span>
        </div>
      </div>
    </div>

    <!-- 证书详情 -->
    <el-drawer v-model="detailVisible" size="760px" destroy-on-close @closed="clearDetailSecrets" :title="detail?.primary_domain || t('certs.detailTitle')">
      <div v-loading="detailLoading">
        <div class="detail-top">
          <div>
            <div class="flex gap-10 wrap">
              <el-tag :type="certState(detail).type" effect="light" round>{{ certState(detail).label }}</el-tag>
              <span class="tag-soft tag-gray">{{ caLabel(detail?.ca) }}</span>
              <span class="tag-soft tag-blue">{{ detail?.issuer }}</span>
              <span v-if="detail?.has_sm2" class="tag-soft tag-blue">{{ t('certs.sm2Badge') }}</span>
            </div>
            <div class="muted mt-12">
              {{ t('certs.validityRange', { from: formatDate(detail?.not_before, false), to: formatDate(detail?.not_after, false), days: daysLeft(detail?.not_after) }) }}
            </div>
            <div v-if="detail?.has_sm2" class="muted mt-12">{{ t('certs.sm2SectionHint') }}</div>
          </div>
          <div class="flex gap-10">
            <el-button :icon="Download" @click="download(detail, 'fullchain')">{{ t('certs.download') }}</el-button>
            <el-button v-if="canDeploy(detail)" type="primary" :icon="UploadFilled" @click="openDeploy(detail)">{{ t('certs.deploy') }}</el-button>
          </div>
        </div>

        <el-tabs v-model="detailTab" style="margin-top: 10px">
          <el-tab-pane :label="t('certs.overview')" name="overview">
            <el-descriptions :column="2" border size="small">
              <el-descriptions-item :label="t('certs.primaryDomain')">{{ detail?.primary_domain }}</el-descriptions-item>
              <el-descriptions-item :label="t('certs.serial')"><span class="mono break-all">{{ detail?.serial }}</span></el-descriptions-item>
              <el-descriptions-item :label="t('certs.includedDomains')" :span="2">
                <div class="flex wrap gap-6">
                  <span v-for="domain in detail?.domains || []" :key="domain" class="tag-soft tag-gray">{{ domain }}</span>
                </div>
              </el-descriptions-item>
              <el-descriptions-item :label="t('certs.notBefore')">{{ formatDate(detail?.not_before) }}</el-descriptions-item>
              <el-descriptions-item :label="t('certs.notAfter')">{{ formatDate(detail?.not_after) }}</el-descriptions-item>
              <el-descriptions-item :label="t('certs.issuer')">{{ detail?.issuer }}</el-descriptions-item>
              <el-descriptions-item :label="t('certs.caId')">{{ caLabel(detail?.ca) }}</el-descriptions-item>
              <el-descriptions-item :label="t('certs.source')">{{ sourceLabel(detail?.source) }}</el-descriptions-item>
              <el-descriptions-item :label="t('certs.savedAt')">{{ formatDate(detail?.created_at) }}</el-descriptions-item>
            </el-descriptions>

            <div v-if="detail?.has_sm2" class="analysis-switch mt-20">
              <span class="muted">{{ t('certs.sm2Analysis') }}</span>
              <el-radio-group v-model="analysisType" size="small" @change="onAnalysisTypeChange">
                <el-radio-button value="ecc">ECC</el-radio-button>
                <el-radio-button value="sm2-sign">{{ t('certs.sm2Sign') }}</el-radio-button>
                <el-radio-button value="sm2-enc">{{ t('certs.sm2Enc') }}</el-radio-button>
              </el-radio-group>
            </div>

            <div class="analysis-box mt-20" v-if="analysis" v-loading="analysisLoading">
              <div class="score-ring" :style="{ background: scoreGradient }">
                <span :style="{ color: levelInfo(analysis.level).color }">{{ analysis.score }}</span>
              </div>
              <div style="flex: 1">
                <div class="flex gap-10">
                  <strong>{{ t('certs.securityScore') }}</strong>
                  <span class="tag-soft" :class="levelInfo(analysis.level).tag">{{ levelInfo(analysis.level).label }}</span>
                </div>
                <div class="muted mt-12">
                  {{ t('certs.keyInfo', { algorithm: analysis.public_key_algorithm, bits: analysis.key_bits }) }} ·
                  {{ t('certs.signatureInfo', { algorithm: analysis.signature_algorithm }) }} ·
                  {{ t('certs.validityInfo', { days: analysis.validity_days }) }}
                </div>
                <div v-if="analysis.issues?.length" class="issue-list">
                  <div v-for="issue in analysis.issues" :key="issue" class="issue-item">
                    <el-icon color="#d97706"><Warning /></el-icon>{{ issue }}
                  </div>
                </div>
                <div v-else class="issue-item ok">
                  <el-icon color="#10b981"><CircleCheck /></el-icon>{{ t('certs.noIssues') }}
                </div>
              </div>
            </div>
          </el-tab-pane>

          <el-tab-pane :label="t('certs.chainTab')" name="chain">
            <div v-if="!analysis?.chain?.length" class="muted">{{ t('certs.noAnalysis') }}</div>
            <div v-for="(item, index) in analysis?.chain || []" :key="index" class="chain-item">
              <div class="flex-between">
                <strong>#{{ index + 1 }} {{ index === 0 ? t('certs.leaf') : item.is_ca ? t('certs.intermediate') : t('certs.chain') }}</strong>
                <span class="tag-soft" :class="item.is_ca ? 'tag-blue' : 'tag-green'">{{ item.is_ca ? 'CA' : 'Leaf' }}</span>
              </div>
              <div class="muted mt-12 break-all">{{ t('certs.subject', { subject: item.subject }) }}</div>
              <div class="muted break-all">{{ t('certs.chainIssuer', { issuer: item.issuer }) }}</div>
              <div class="muted">{{ t('certs.validity', { from: formatDate(item.not_before, false), to: formatDate(item.not_after, false) }) }}</div>
              <div class="muted">{{ t('certs.algorithm', { signature: item.signature_algorithm, key: item.public_key }) }}</div>
            </div>
          </el-tab-pane>

          <el-tab-pane :label="t('certs.pemTab')" name="pem">
            <el-radio-group v-model="pemTab" size="small" style="margin-bottom: 12px; flex-wrap: wrap">
              <el-radio-button value="fullchain">{{ t('certs.fullchain') }}</el-radio-button>
              <el-radio-button v-if="hasPrivateKey(detail)" value="key">{{ t('certs.key') }}</el-radio-button>
              <el-radio-button v-if="detail?.has_sm2" value="sm2-sign">{{ t('certs.sm2Sign') }}</el-radio-button>
              <el-radio-button v-if="detail?.has_sm2" value="sm2-enc">{{ t('certs.sm2Enc') }}</el-radio-button>
              <el-radio-button v-if="sm2SignKeyAvailable(detail)" value="sm2-sign-key">{{ t('certs.sm2SignKey') }}</el-radio-button>
              <el-radio-button v-if="sm2EncKeyAvailable(detail)" value="sm2-enc-key">{{ t('certs.sm2EncKey') }}</el-radio-button>
            </el-radio-group>
            <div class="flex gap-10" style="margin-bottom: 10px">
              <el-button size="small" :icon="CopyDocument" @click="copyPem">{{ t('certs.copyContent') }}</el-button>
              <el-button size="small" :icon="Download" @click="download(detail, pemTab)">{{ t('certs.downloadFile') }}</el-button>
              <span class="muted" style="font-size: 12px">{{ t('certs.keyWarning') }}</span>
            </div>
            <div class="pem-box">{{ pemContent }}</div>
          </el-tab-pane>

          <el-tab-pane v-if="detail?.has_sm2" :label="t('certs.sm2SectionTitle')" name="sm2">
            <div class="sm2-hint">{{ t('certs.sm2SectionHint') }}</div>
            <div class="sm2-list">
              <div class="sm2-item">
                <div class="sm2-item-main">
                  <strong>ECC · {{ t('certs.fullchain') }}</strong>
                </div>
                <div class="sm2-actions">
                  <el-button size="small" @click="viewPem('fullchain')">{{ t('certs.pemTab') }}</el-button>
                  <el-button size="small" :icon="Download" @click="download(detail, 'fullchain')">{{ t('certs.download') }}</el-button>
                </div>
              </div>
              <div class="sm2-item">
                <div class="sm2-item-main">
                  <strong>{{ t('certs.sm2Sign') }}</strong>
                </div>
                <div class="sm2-actions">
                  <el-button size="small" @click="viewPem('sm2-sign')">{{ t('certs.pemTab') }}</el-button>
                  <el-button size="small" :icon="Download" @click="download(detail, 'sm2-sign')">{{ t('certs.download') }}</el-button>
                </div>
              </div>
              <div class="sm2-item">
                <div class="sm2-item-main">
                  <strong>{{ t('certs.sm2Enc') }}</strong>
                </div>
                <div class="sm2-actions">
                  <el-button size="small" @click="viewPem('sm2-enc')">{{ t('certs.pemTab') }}</el-button>
                  <el-button size="small" :icon="Download" @click="download(detail, 'sm2-enc')">{{ t('certs.download') }}</el-button>
                </div>
              </div>
              <div class="sm2-item">
                <div class="sm2-item-main">
                  <strong>{{ t('certs.sm2SignKey') }}</strong>
                  <span v-if="!sm2SignKeyAvailable(detail)" class="muted">{{ t('certs.sm2KeyUnavailable') }}</span>
                </div>
                <div v-if="sm2SignKeyAvailable(detail)" class="sm2-actions">
                  <el-button size="small" @click="viewPem('sm2-sign-key')">{{ t('certs.pemTab') }}</el-button>
                  <el-button size="small" :icon="Download" @click="download(detail, 'sm2-sign-key')">{{ t('certs.download') }}</el-button>
                </div>
              </div>
              <div class="sm2-item">
                <div class="sm2-item-main">
                  <strong>{{ t('certs.sm2EncKey') }}</strong>
                  <span v-if="!sm2EncKeyAvailable(detail)" class="muted">{{ t('certs.sm2KeyUnavailable') }}</span>
                </div>
                <div v-if="sm2EncKeyAvailable(detail)" class="sm2-actions">
                  <el-button size="small" @click="viewPem('sm2-enc-key')">{{ t('certs.pemTab') }}</el-button>
                  <el-button size="small" :icon="Download" @click="download(detail, 'sm2-enc-key')">{{ t('certs.download') }}</el-button>
                </div>
              </div>
              <div class="sm2-item is-bundle">
                <div class="sm2-item-main">
                  <strong>{{ t('certs.sm2Bundle') }}</strong>
                </div>
                <div class="sm2-actions">
                  <el-button size="small" type="primary" :icon="Download" @click="download(detail, 'sm2-bundle')">
                    {{ t('certs.sm2BundleDownload') }}
                  </el-button>
                </div>
              </div>
            </div>
            <div class="muted sm2-key-warning">{{ t('certs.keyWarning') }}</div>
          </el-tab-pane>
        </el-tabs>
      </div>
    </el-drawer>

    <!-- 部署 -->
    <el-dialog
      v-model="deployVisible"
      :title="deployCerts.length > 1 ? t('certs.batchDeployTitle', { count: deployCerts.length }) : t('certs.deployTitle')"
      width="720px"
    >
      <p class="muted" style="margin-top: 0">
        {{ deployCerts.length > 1 ? t('certs.batchDeployDesc', { count: deployCerts.length }) : t('certs.deployDesc') }}
      </p>
      <el-alert
        v-if="deployCerts.length > 1"
        :title="t('certs.batchDeploySiteHint')"
        type="info"
        :closable="false"
        show-icon
        style="margin-bottom: 12px"
      />
      <el-alert
        v-if="deployCerts.length > 1 && hasLocalDeployTarget"
        :title="t('certs.localBatchHint')"
        type="warning"
        :closable="false"
        show-icon
        style="margin-bottom: 12px"
      />
      <div v-for="(target, index) in deployTargets" :key="index" class="deploy-target">
        <div class="deploy-target-head">
          <el-select
            :model-value="deployTargetKey(target)"
            :placeholder="t('certs.deployPlaceholder')"
            style="width: 100%"
            @change="(value: string) => onDeployTargetAccountChange(target, value)"
          >
            <el-option :label="localDeployLabel" :value="LOCAL_DEPLOY_KEY" />
            <el-option v-for="item in deployAccounts" :key="item.id" :label="`${item.name} · ${deployLabel(item.type)}`" :value="`account:${item.id}`" />
          </el-select>
          <el-button text type="danger" :icon="Delete" :disabled="deployTargets.length <= 1" @click="removeDeployTarget(index)" />
        </div>
        <el-form label-position="top">
          <DeployConfigFields
            v-if="deployAccountFor(target)"
            :key="`${index}:${target.deploy_type || 'account'}`"
            :account-type="deployAccountFor(target)?.type || ''"
            :account-id="deployAccountFor(target)?.id"
            :model-value="target.deploy_config"
            @update:model-value="target.deploy_config = $event"
          />
          <div v-if="deployCerts.length > 1 && targetSupportsMatch(target)" class="deploy-force">
            <el-switch v-model="target.force" />
            <div>
              <strong>{{ t('certs.forceDeploy') }}</strong>
              <div class="muted">{{ t('certs.forceDeployHint') }}</div>
            </div>
          </div>
        </el-form>
      </div>
      <el-button text type="primary" :icon="Plus" @click="addDeployTarget">{{ t('certs.addDeployTarget') }}</el-button>
      <div v-if="deployResults.length" class="deploy-results">
        <div
          v-for="(result, index) in deployResults"
          :key="index"
          class="deploy-result"
          :class="{ fail: result.status === 'failed' || (!result.status && !result.success), skipped: result.status === 'skipped' || result.status === 'conflict' }"
        >
          <el-icon><component :is="deployResultIcon(result)" /></el-icon>
          <div>
            <strong>{{ result.name }}</strong>
            <el-tag v-if="result.status" size="small" effect="plain" class="deploy-status">{{ deployStatusLabel(result.status) }}</el-tag>
            <div class="muted">{{ result.message }}</div>
          </div>
        </div>
      </div>
      <template #footer>
        <el-button @click="deployVisible = false">{{ t('certs.close') }}</el-button>
        <el-button type="primary" :loading="deploying" @click="submitDeploy">{{ t('certs.startDeploy') }}</el-button>
      </template>
    </el-dialog>

    <!-- 一键清理 -->
    <el-dialog v-model="cleanupVisible" :title="t('certs.cleanupTitle')" width="680px">
      <el-alert :title="t('certs.cleanupIntro')" type="warning" :closable="false" show-icon />
      <el-form label-position="top" class="cleanup-form">
        <el-form-item :label="t('certs.cleanupScope')">
          <el-radio-group v-model="cleanupForm.scope">
            <el-radio-button value="expired">{{ t('certs.cleanupScopeExpired') }}</el-radio-button>
            <el-radio-button value="revoked">{{ t('certs.cleanupScopeRevoked') }}</el-radio-button>
            <el-radio-button value="all">{{ t('certs.cleanupScopeAll') }}</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <div class="cleanup-grid">
          <el-form-item v-if="cleanupForm.scope === 'expired'" :label="t('certs.cleanupExpiredDays')">
            <el-input-number v-model="cleanupForm.expired_days" :min="0" :max="36500" controls-position="right" />
          </el-form-item>
          <el-form-item v-if="cleanupForm.scope === 'revoked'" :label="t('certs.cleanupRevokedDays')">
            <el-input-number v-model="cleanupForm.revoked_days" :min="0" :max="36500" controls-position="right" />
          </el-form-item>
          <el-form-item :label="t('certs.cleanupOlderThanDays')">
            <el-input-number v-model="cleanupForm.older_than_days" :min="0" :max="36500" controls-position="right" />
          </el-form-item>
          <el-form-item :label="t('certs.cleanupDomain')">
            <el-input v-model="cleanupForm.domain" clearable :placeholder="t('certs.cleanupDomainPlaceholder')" />
          </el-form-item>
          <el-form-item :label="t('certs.cleanupCA')">
            <el-select v-model="cleanupForm.ca" clearable :placeholder="t('certs.cleanupAny')">
              <el-option v-for="item in cleanupCAOptions" :key="item.value" :label="item.label" :value="item.value" />
            </el-select>
          </el-form-item>
          <el-form-item :label="t('certs.cleanupSource')">
            <el-select v-model="cleanupForm.source" clearable :placeholder="t('certs.cleanupAny')">
              <el-option :label="t('certs.cleanupSourceTask')" value="task" />
              <el-option :label="t('certs.cleanupSourceCSR')" value="csr" />
            </el-select>
          </el-form-item>
        </div>
        <div class="cleanup-note">{{ t('certs.cleanupDaysHint') }}</div>
        <el-checkbox v-model="cleanupForm.keep_latest_per_task">{{ t('certs.cleanupKeepLatest') }}</el-checkbox>
      </el-form>
      <el-alert class="cleanup-preview" :title="t('certs.cleanupPreview', { count: cleanupCount })" :type="cleanupCount ? 'error' : 'info'" :closable="false" show-icon />
      <template #footer>
        <el-button @click="cleanupVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button type="danger" :loading="cleaning" :disabled="cleanupCount === 0" @click="submitCleanup">{{ t('certs.cleanupStart') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch, type Component } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { ArrowDown, CircleCheck, CircleClose, Close, CopyDocument, Delete, Document, Download, Plus, Refresh, Search, UploadFilled, Warning } from '@element-plus/icons-vue'
import { api, copyText, downloadFile } from '../api'
import { loadMeta, state } from '../store'
import DeployConfigFields from '../components/DeployConfigFields.vue'
import { isLocalDeployConfig, localDeployAccount } from '../deployConfig'
import { apiErrorMessage, certState, daysLeft, fieldVisible, formatDate, isExpired } from '../utils'
import type { Certificate, CertificateAnalysis, DeployAccount, DeployResponse, DeployResult, PipelineConfig, Task } from '../types'

interface DeployTarget {
  deploy_type?: string
  deploy_account_id: number
  deploy_config: Record<string, string>
  force: boolean
}

interface LevelInfo {
  label: string
  color: string
  tag: string
}

interface CleanupForm {
  scope: 'expired' | 'revoked' | 'all'
  expired_days: number
  revoked_days: number
  older_than_days: number
  domain: string
  ca: string
  source: string
  keep_latest_per_task: boolean
}

const DAY_MS = 86400000

const { t } = useI18n()
const loading = ref(false)
const certs = ref<Certificate[]>([])
const filter = ref('all')
const sourceFilter = ref('')
const keyword = ref('')
const deployAccounts = ref<DeployAccount[]>([])

const tableRef = ref<{ clearSelection: () => void } | null>(null)
const selectedCerts = ref<Certificate[]>([])
const deployableSelected = computed(() => selectedCerts.value.filter((cert) => canDeploy(cert)))
const showBatchBar = computed(() => selectedCerts.value.length > 0)
const batchDownloading = ref(false)
const batchDeleting = ref(false)

const detailVisible = ref(false)
const detailLoading = ref(false)
const detail = ref<Certificate | null>(null)
const analysis = ref<CertificateAnalysis | null>(null)
const analysisType = ref<'ecc' | 'sm2-sign' | 'sm2-enc'>('ecc')
const analysisLoading = ref(false)
const detailTab = ref('overview')
const pemTab = ref('fullchain')
// 私钥 PEM 按页签按需获取并缓存；关闭抽屉时统一清空。
const pemCache = ref<Record<string, string>>({})

// 关闭详情抽屉时清空已获取的私钥，避免明文长期留在 DOM/组件状态中。
function clearDetailSecrets(): void {
  pemCache.value = {}
}

const deployVisible = ref(false)
const deployTargets = ref<DeployTarget[]>([])
const deploying = ref(false)
const deployResults = ref<DeployResult[]>([])
const deployCerts = ref<Certificate[]>([])
const tasks = ref<Task[]>([])

const cleanupVisible = ref(false)
const cleaning = ref(false)
const cleanupForm = reactive<CleanupForm>({
  scope: 'expired',
  expired_days: 0,
  revoked_days: 0,
  older_than_days: 0,
  domain: '',
  ca: '',
  source: '',
  keep_latest_per_task: false
})

// 来源筛选独立于状态筛选，先应用来源条件，让状态计数与列表保持一致。
const sourceCerts = computed(() => {
  if (!sourceFilter.value) return certs.value
  return certs.value.filter((cert) => sourceOf(cert) === sourceFilter.value)
})

const counts = computed(() => {
  let valid = 0, expiring = 0, expired = 0
  for (const cert of sourceCerts.value) {
    if (isExpired(cert.not_after)) expired++
    else if (daysLeft(cert.not_after) <= 30) expiring++
    else valid++
  }
  return { valid, expiring, expired }
})

const filtered = computed(() => {
  const key = keyword.value.trim().toLowerCase()
  return sourceCerts.value.filter((cert) => {
    const expired = isExpired(cert.not_after)
    const left = daysLeft(cert.not_after)
    if (filter.value === 'valid' && (expired || left <= 30)) return false
    if (filter.value === 'expiring' && (expired || left > 30)) return false
    if (filter.value === 'expired' && !expired) return false
    if (key) {
      const haystack = [cert.primary_domain, ...(cert.domains || [])].join(' ').toLowerCase()
      if (!haystack.includes(key)) return false
    }
    return true
  })
})

const cleanupCAOptions = computed(() => [
  ...(state.meta?.cas || []).map((item) => ({ value: item.value, label: item.label })),
  ...(state.meta?.private_cas || []).map((item) => ({ value: item.value, label: item.label }))
])

const cleanupCandidates = computed(() => {
  let list = certs.value.filter(cleanupMatches)
  if (cleanupForm.keep_latest_per_task) {
    const latest = new Map<number, number>()
    for (const cert of certs.value) {
      if (cert.task_id > 0 && cert.id > (latest.get(cert.task_id) || 0)) latest.set(cert.task_id, cert.id)
    }
    list = list.filter((cert) => cert.task_id <= 0 || latest.get(cert.task_id) !== cert.id)
  }
  return list
})

const cleanupCount = computed(() => cleanupCandidates.value.length)

const pemContent = computed(() => {
  if (!detail.value) return ''
  const type = pemTab.value
  if (type === 'key' || type === 'sm2-sign-key' || type === 'sm2-enc-key') {
    return pemCache.value[type] || ''
  }
  if (type === 'sm2-sign') return detail.value.sm2_bundle?.sm2_sign_fullchain_pem || ''
  if (type === 'sm2-enc') return detail.value.sm2_bundle?.sm2_enc_fullchain_pem || ''
  return detail.value.fullchain_pem
})

function isSecretPemType(type: string): boolean {
  return type === 'key' || type === 'sm2-sign-key' || type === 'sm2-enc-key'
}

// 私钥不再随证书详情接口返回，切换到私钥页签时按需获取。
// 仅查看私钥；下载证书文件同样只需登录会话。
async function loadPem(type: string): Promise<void> {
  const cert = detail.value
  if (!cert || !isSecretPemType(type) || pemCache.value[type]) return
  try {
    const data = await api.get<{ content: string }>(`/certificates/${cert.id}/pem?type=${type}`, undefined)
    if (!data) return
    pemCache.value = { ...pemCache.value, [type]: data.content }
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  }
}

watch([pemTab, detail], () => {
  if (isSecretPemType(pemTab.value)) void loadPem(pemTab.value)
})

function viewPem(type: string): void {
  pemTab.value = type
  detailTab.value = 'pem'
}

function sm2SignKeyAvailable(cert?: Certificate | null): boolean {
  return !!cert?.sm2_bundle?.sm2_sign_key_available
}

function sm2EncKeyAvailable(cert?: Certificate | null): boolean {
  return !!cert?.sm2_bundle?.sm2_enc_key_available
}

async function loadAnalysis(type: 'ecc' | 'sm2-sign' | 'sm2-enc' = analysisType.value): Promise<void> {
  const cert = detail.value
  if (!cert) return
  analysisLoading.value = true
  try {
    const query = type === 'ecc' ? '' : `?type=${type}`
    const report = await api.get<CertificateAnalysis>(`/certificates/${cert.id}/analysis${query}`)
    if (report) analysis.value = report
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    analysisLoading.value = false
  }
}

function onAnalysisTypeChange(value: string | number | boolean | undefined): void {
  const type = value === 'sm2-sign' || value === 'sm2-enc' ? value : 'ecc'
  void loadAnalysis(type)
}

const scoreGradient = computed(() => {
  const score = analysis.value?.score || 0
  const color = levelInfo(analysis.value?.level).color
  return `conic-gradient(${color} 0 ${score}%, #e2e8f0 ${score}% 100%)`
})

function levelInfo(level?: string): LevelInfo {
  const map: Record<string, LevelInfo> = {
    excellent: { label: t('certs.levelExcellent'), color: '#10b981', tag: 'tag-green' },
    good: { label: t('certs.levelGood'), color: '#2563eb', tag: 'tag-blue' },
    warning: { label: t('certs.levelWarning'), color: '#f59e0b', tag: 'tag-amber' },
    danger: { label: t('certs.levelDanger'), color: '#ef4444', tag: 'tag-red' }
  }
  return (level && map[level]) || map.good
}

// CSR 申请与 ACME Server 签发的证书没有服务端私钥，不能下载私钥或执行
// 需要私钥的部署。优先使用后端返回的 key_available，兼容旧接口回退到来源判断。
function hasPrivateKey(cert?: Certificate | null): boolean {
  if (!cert) return false
  if (typeof cert.key_available === 'boolean') return cert.key_available
  return cert.source !== 'acme' && cert.source !== 'csr'
}

function canDeploy(cert?: Certificate | null): boolean {
  return hasPrivateKey(cert) && !cert?.has_sm2
}

function caLabel(value?: string): string {
  if (!value) return t('common.unknown')
  const publicCA = (state.meta?.cas || []).find((item) => item.value === value)
  if (publicCA) return publicCA.label
  return (state.meta?.private_cas || []).find((item) => item.value === value)?.label || value
}
// 旧证书没有 source 时按任务签发处理，与后端落库默认值保持一致。
function sourceOf(cert: Certificate): string {
  return cert.source || 'task'
}
function sourceLabel(value?: string): string {
  switch (value || 'task') {
    case 'csr':
      return t('certs.sourceCSR')
    case 'task':
      return t('certs.sourceTask')
    default:
      return value || t('certs.sourceTask')
  }
}
function sourceTagType(value?: string): 'success' | 'warning' | 'info' {
  switch (value || 'task') {
    case 'acme':
      return 'warning'
    case 'csr':
      return 'info'
    default:
      return 'success'
  }
}
function deployLabel(value?: string): string {
  return (state.meta?.deploy_types || []).find((item) => item.value === value)?.label || value || ''
}
function deployTypeDef(type?: string) {
  return (state.meta?.deploy_types || []).find((item) => item.value === type)
}
function defaultDeployConfig(type?: string): Record<string, string> {
  const config: Record<string, string> = {}
  for (const field of deployTypeDef(type)?.deploy_fields || []) {
    if (field.default) config[field.key] = field.default
    else if (field.type === 'select' && field.options?.length) config[field.key] = field.options[0].value
    else config[field.key] = ''
  }
  return config
}
function normalizeDeployConfig(type: string | undefined, current: Record<string, string> | undefined): Record<string, string> {
  const def = deployTypeDef(type)
  // 插件未安装时元数据不在列表中，保留原参数，避免编辑部署目标时误清空。
  if (!def) return { ...(current || {}) }
  const fields = def.deploy_fields || []
  const allowed = new Set(fields.map((field) => field.key))
  const out: Record<string, string> = {}
  for (const [key, value] of Object.entries(current || {})) {
    if (allowed.has(key)) out[key] = value
  }
  for (const [key, value] of Object.entries(defaultDeployConfig(type))) {
    if (out[key] === undefined) out[key] = value
  }
  return out
}
function deployAccountFor(target: DeployTarget): DeployAccount | undefined {
  // 本地文件无需凭据，返回虚拟对象供 DeployConfigFields 渲染 deploy_fields。
  if (isLocalDeployConfig(target)) return localDeployAccount(localDeployLabel.value)
  return deployAccounts.value.find((item) => item.id === target.deploy_account_id)
}

// 部署目标下拉用字符串 key 区分“本地文件”和凭据，避免 0 既表示未选择又表示 local。
const LOCAL_DEPLOY_KEY = 'local'
const localDeployLabel = computed(() => deployLabel('local') || t('common.localFile'))
const hasLocalDeployTarget = computed(() => deployTargets.value.some((target) => isLocalDeployConfig(target)))

function deployTargetKey(target: DeployTarget): string {
  if (isLocalDeployConfig(target)) return LOCAL_DEPLOY_KEY
  return target.deploy_account_id ? `account:${target.deploy_account_id}` : ''
}

// 这些部署目标支持先读取网站列表再按证书域名匹配。
function targetSupportsMatch(target: DeployTarget): boolean {
  if (isLocalDeployConfig(target)) return false
  const type = deployAccountFor(target)?.type || ''
  const mode = target.deploy_config?.target || ''
  if (mode === 'panel') return false
  return ['baota', 'baota_site', 'baota_docker', '1panel', '1panel_site', 'acepanel'].includes(type)
}

async function load(): Promise<void> {
  loading.value = true
  try {
    const [list, accounts, taskList] = await Promise.all([
      api.get<Certificate[]>('/certificates'),
      api.get<DeployAccount[]>('/deploy-accounts'),
      api.get<Task[]>('/tasks')
    ])
    certs.value = list || []
    deployAccounts.value = accounts || []
    tasks.value = taskList || []
    clearSelection()
    await loadMeta(true)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

async function openDetail(row: Certificate): Promise<void> {
  detailVisible.value = true
  detailLoading.value = true
  detail.value = null
  analysis.value = null
  analysisType.value = 'ecc'
  detailTab.value = 'overview'
  pemTab.value = 'fullchain'
  pemCache.value = {}
  try {
    const [cert, report] = await Promise.all([
      api.get<Certificate>(`/certificates/${row.id}`),
      api.get<CertificateAnalysis>(`/certificates/${row.id}/analysis`)
    ])
    detail.value = cert
    analysis.value = report
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    detailLoading.value = false
  }
}

async function download(cert: Certificate | null, kind: string): Promise<boolean> {
  if (!cert) return false
  const suffixes: Record<string, string> = {
    key: '.key',
    cert: '.crt',
    fullchain: '.fullchain.crt',
    'sm2-sign': '.sm2-sign.fullchain.crt',
    'sm2-enc': '.sm2-enc.fullchain.crt',
    'sm2-sign-key': '.sm2-sign.key',
    'sm2-enc-key': '.sm2-enc.key',
    'sm2-bundle': '.sm2.zip'
  }
  const suffix = suffixes[kind] || '.fullchain.crt'
  try {
    await downloadFile(`/certificates/${cert.id}/download?type=${kind}`, `${cert.primary_domain}${suffix}`)
    return true
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
    return false
  }
}

async function copyPem(): Promise<void> {
  const ok = await copyText(pemContent.value || '')
  if (ok) ElMessage.success(t('certs.copied'))
  else ElMessage.error(t('certs.copyFailed'))
}

function openDeploy(cert: Certificate | null): void {
  if (!cert) return
  openDeployFor([cert])
}

function openBatchDeploy(): void {
  if (!deployableSelected.value.length) return
  openDeployFor(deployableSelected.value)
}

function openDeployFor(list: Certificate[]): void {
  deployCerts.value = list
  deployResults.value = []
  const taskIds = new Set(list.map((cert) => cert.task_id))
  // 同一任务的证书复用任务里的部署模块配置；跨任务时从空白目标开始。
  const targets = taskIds.size === 1 ? deployTargetsFromTask(list[0].task_id) : []
  deployTargets.value = targets.length ? targets : [newDeployTarget()]
  deployVisible.value = true
}

function deployTargetsFromTask(taskId: number): DeployTarget[] {
  const task = tasks.value.find((item) => item.id === taskId)
  const nodes = task
    ? (task.pipeline?.length
        ? task.pipeline.filter((node) => node.type === 'deploy' && node.enabled)
        : (task.deploy_ids || []).map((id) => ({ config: { deploy_account_id: id, deploy_config: {} } })))
    : []
  return nodes
    .map((node): DeployTarget | null => {
      const config = (node.config || {}) as PipelineConfig
      if (isLocalDeployConfig(config)) {
        // local 直连节点不需要账号，直接复用节点里的部署参数。
        return {
          deploy_type: 'local',
          deploy_account_id: 0,
          deploy_config: normalizeDeployConfig('local', config.deploy_config || {}),
          force: false
        }
      }
      const account = deployAccounts.value.find((item) => item.id === config.deploy_account_id)
      // 历史 local 账号已不再出现在列表中，找不到账号时跳过。
      if (!account) return null
      const source = Object.keys(config.deploy_config || {}).length ? config.deploy_config : account.config
      return {
        deploy_type: '',
        deploy_account_id: account.id,
        deploy_config: normalizeDeployConfig(account.type, source),
        force: false
      }
    })
    .filter((target): target is DeployTarget => target !== null)
}

function newDeployTarget(): DeployTarget {
  const account = deployAccounts.value[0]
  // 没有目标凭据时默认使用无需凭据的本地文件。
  if (!account) {
    return {
      deploy_type: 'local',
      deploy_account_id: 0,
      deploy_config: normalizeDeployConfig('local', {}),
      force: false
    }
  }
  return {
    deploy_type: '',
    deploy_account_id: account.id,
    deploy_config: normalizeDeployConfig(account.type, {}),
    force: false
  }
}

function addDeployTarget(): void {
  deployTargets.value.push(newDeployTarget())
}

function removeDeployTarget(index: number): void {
  if (deployTargets.value.length <= 1) return
  deployTargets.value.splice(index, 1)
}

function onDeployTargetAccountChange(target: DeployTarget, value: string): void {
  resetDeployResults()
  if (value === LOCAL_DEPLOY_KEY) {
    target.deploy_type = 'local'
    target.deploy_account_id = 0
    target.deploy_config = normalizeDeployConfig('local', {})
    return
  }
  const accountID = Number(value.replace(/^account:/, '')) || 0
  const account = deployAccounts.value.find((item) => item.id === accountID)
  target.deploy_type = ''
  target.deploy_account_id = account?.id || 0
  target.deploy_config = normalizeDeployConfig(account?.type, {})
}

// 切换目标后旧的部署结果不再对应当前配置，清空避免误读。
function resetDeployResults(): void {
  if (deployResults.value.length) deployResults.value = []
}

function deployResultIcon(result: DeployResult): Component {
  if (result.status === 'skipped' || result.status === 'conflict') return Warning
  return result.success ? CircleCheck : CircleClose
}

function deployStatusLabel(status?: string): string {
  switch (status) {
    case 'deployed':
      return t('certs.deployStatusDeployed')
    case 'skipped':
      return t('certs.deployStatusSkipped')
    case 'conflict':
      return t('certs.deployStatusConflict')
    case 'failed':
      return t('certs.deployStatusFailed')
    default:
      return ''
  }
}

async function submitDeploy(): Promise<void> {
  if (!deployTargets.value.length) {
    ElMessage.warning(t('certs.selectDeploy'))
    return
  }
  for (const target of deployTargets.value) {
    const account = deployAccountFor(target)
    if (!account) {
      ElMessage.warning(t('certs.selectDeploy'))
      return
    }
    const fields = deployTypeDef(account.type)?.deploy_fields || []
    const config = target.deploy_config
    const missing = fields.find(
      (field) =>
        field.required &&
        fieldVisible(field, fields, config) &&
        !String(config?.[field.key] || field.default || '').trim()
    )
    if (missing) {
      ElMessage.warning(t('certs.deployConfigRequired', { field: missing.label }))
      return
    }
  }
  if (!deployCerts.value.length) return
  // 凭据型目标不写 deploy_type；本地文件显式带 deploy_type='local' 与 account_id=0。
  const targets = deployTargets.value.map((target) => {
    const item: Record<string, unknown> = {
      deploy_account_id: target.deploy_account_id || 0,
      deploy_config: target.deploy_config || {},
      force: !!target.force
    }
    if (target.deploy_type) item.deploy_type = target.deploy_type
    return item
  })
  deploying.value = true
  deployResults.value = []
  try {
    const batch = deployCerts.value.length > 1
    // 批量部署必须交给后端统一预检：站点类目标需要按证书域名逐张解析，
    // 并在执行前拦截同一站点被多张证书覆盖的情况。
    const data = batch
      ? await api.post<DeployResponse>('/certificates/batch/deploy', {
          certificate_ids: deployCerts.value.map((cert) => cert.id),
          targets
        })
      : await api.post<DeployResponse>(`/certificates/${deployCerts.value[0].id}/deploy`, { targets })
    deployResults.value = (data.results || []).map((item) => ({
      ...item,
      name: batch && item.domain
        ? `${item.domain} · ${item.name}${item.site ? ` · ${item.site}` : ''}`
        : item.name
    }))
    const failed = deployResults.value.filter((item) => item.status === 'failed' || (!item.status && !item.success)).length
    const skipped = deployResults.value.filter((item) => item.status === 'skipped').length
    const conflicts = deployResults.value.filter((item) => item.status === 'conflict').length
    if (failed) ElMessage.warning(t('certs.deployFailed', { count: failed }))
    else if (skipped || conflicts) ElMessage.warning(t('certs.batchDeploySkipped', { count: skipped + conflicts }))
    else ElMessage.success(t('certs.deployDone'))
    load()
  } catch (error: unknown) {
    deployResults.value = [{
      success: false,
      name: deployCerts.value.length > 1 ? t('certs.batchDeploy') : deployCerts.value[0].primary_domain,
      message: apiErrorMessage(error)
    }]
    ElMessage.error(apiErrorMessage(error))
  } finally {
    deploying.value = false
  }
}

function cleanupMatches(cert: Certificate): boolean {
  const now = Date.now()
  if (cleanupForm.scope === 'expired') {
    const expiredAt = new Date(cert.not_after).getTime()
    if (!Number.isFinite(expiredAt) || expiredAt >= now - cleanupForm.expired_days * DAY_MS) return false
  } else if (cleanupForm.scope === 'revoked') {
    if (cert.status !== 'revoked') return false
    if (cleanupForm.revoked_days > 0) {
      const revokedAt = cert.revoked_at ? new Date(cert.revoked_at).getTime() : Number.NaN
      if (!Number.isFinite(revokedAt) || revokedAt >= now - cleanupForm.revoked_days * DAY_MS) return false
    }
  }
  if (cleanupForm.older_than_days > 0) {
    const createdAt = new Date(cert.created_at).getTime()
    if (!Number.isFinite(createdAt) || createdAt >= now - cleanupForm.older_than_days * DAY_MS) return false
  }
  const key = cleanupForm.domain.trim().toLowerCase()
  if (key) {
    const haystack = [cert.primary_domain, ...(cert.domains || [])].join(' ').toLowerCase()
    if (!haystack.includes(key)) return false
  }
  if (cleanupForm.ca && cert.ca !== cleanupForm.ca) return false
  const source = cert.source || 'task'
  if (cleanupForm.source && source !== cleanupForm.source) return false
  return true
}

function openCleanup(): void {
  if (!certs.value.length) {
    ElMessage.info(t('certs.cleanupEmpty'))
    return
  }
  cleanupForm.scope = counts.value.expired > 0 ? 'expired' : certs.value.some((cert) => cert.status === 'revoked') ? 'revoked' : 'all'
  cleanupForm.expired_days = 0
  cleanupForm.revoked_days = 0
  cleanupForm.older_than_days = 0
  cleanupForm.domain = ''
  cleanupForm.ca = ''
  cleanupForm.source = ''
  cleanupForm.keep_latest_per_task = false
  cleanupVisible.value = true
}

async function submitCleanup(): Promise<void> {
  const count = cleanupCount.value
  if (!count) {
    ElMessage.info(t('certs.cleanupEmpty'))
    return
  }
  cleaning.value = true
  try {
    const data = await api.post<{ deleted: number }>('/certificates/cleanup', { ...cleanupForm })
    if (data === null) return
    ElMessage.success(t('certs.cleanupDone', { count: data?.deleted ?? count }))
    cleanupVisible.value = false
    detailVisible.value = false
    await load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    cleaning.value = false
  }
}

async function remove(cert: Certificate): Promise<void> {
  try {
    await ElMessageBox.confirm(t('certs.deleteConfirm', { domain: cert.primary_domain }), t('certs.deleteTitle'), {
      confirmButtonText: t('common.delete'),
      cancelButtonText: t('common.cancel'),
      type: 'warning'
    })
  } catch (_) {
    return
  }
  try {
    const deleted = await api.delete(`/certificates/${cert.id}`)
    if (deleted === null) return
    ElMessage.success(t('certs.deleted'))
    if (detail.value?.id === cert.id) detailVisible.value = false
    load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  }
}

function onSelectionChange(rows: Certificate[]): void {
  selectedCerts.value = rows
}

function clearSelection(): void {
  tableRef.value?.clearSelection()
  selectedCerts.value = []
}

async function batchDownload(): Promise<void> {
  const list = [...selectedCerts.value]
  if (!list.length) return
  batchDownloading.value = true
  let failed = 0
  try {
    for (const cert of list) {
      // 浏览器可能拦截连续下载，逐张触发即可，失败项单独计数。
      if (!(await download(cert, 'fullchain'))) failed++
    }
  } finally {
    batchDownloading.value = false
  }
  if (!failed) ElMessage.success(t('certs.batchDownloadDone', { count: list.length }))
  else ElMessage.warning(t('certs.batchDownloadFailed', { count: failed }))
}

async function batchRemove(): Promise<void> {
  const list = [...selectedCerts.value]
  if (!list.length) return
  try {
    await ElMessageBox.confirm(t('certs.batchDeleteConfirm', { count: list.length }), t('certs.batchDeleteTitle'), {
      confirmButtonText: t('common.delete'),
      cancelButtonText: t('common.cancel'),
      type: 'warning'
    })
  } catch (_) {
    return
  }
  batchDeleting.value = true
  let failed = 0
  try {
    for (const cert of list) {
      try {
        await api.delete(`/certificates/${cert.id}`)
        if (detail.value?.id === cert.id) detailVisible.value = false
      } catch (error: unknown) {
        failed++
        ElMessage.error(`${cert.primary_domain}: ${apiErrorMessage(error)}`)
      }
    }
  } finally {
    batchDeleting.value = false
  }
  if (failed) ElMessage.warning(t('certs.batchDeleteFailed', { count: failed }))
  else ElMessage.success(t('certs.batchDeleted', { count: list.length }))
  clearSelection()
  await load()
}

onMounted(load)
</script>

<style scoped>
/* 外边框统一由 .k-card 负责，内部只保留分隔线，避免子元素补边造成断线和重线 */
.filter-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--kp-border);
}
.filter-meta {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-left: auto;
}
/* 分段按钮自身已有描边，不再叠加一条底线 */
.filter-row :deep(.el-radio-group) {
  border-bottom: 0;
}
/* 筛选行底边即表头分隔线 */
.cert-list :deep(.el-table__header-wrapper) {
  border-top: 0;
}
/* 表格自带的底边和最后一行边线会与卡片底边形成双线，这里清除 */
.cert-list :deep(.el-table__inner-wrapper::before) {
  display: none;
}
.cert-list :deep(.el-table__body tr:last-child > td.el-table__cell) {
  border-bottom: 0;
}
.detail-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  padding: 4px 0 8px;
  flex-wrap: wrap;
}
.domain-main-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.analysis-switch {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.analysis-switch :deep(.el-radio-group) {
  flex-wrap: wrap;
}
.sm2-hint {
  padding: 10px 12px;
  margin-bottom: 12px;
  border-radius: 10px;
  background: #f7f9fd;
  color: #64748b;
  font-size: 12px;
  line-height: 1.7;
}
.sm2-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.sm2-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 14px;
  border: 1px solid var(--kp-border);
  border-radius: 12px;
  background: #fcfdff;
  flex-wrap: wrap;
}
.sm2-item.is-bundle {
  background: #f5f9ff;
  border-color: #dbe7ff;
}
.sm2-item-main {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.sm2-item-main .muted {
  font-size: 12px;
}
.sm2-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.sm2-key-warning {
  margin-top: 12px;
  font-size: 12px;
}
.analysis-box {
  display: flex;
  gap: 22px;
  align-items: center;
  padding: 20px;
  border: 1px solid #e6eaf2;
  border-radius: 16px;
  background: linear-gradient(135deg, #fbfdff, #f5f9ff);
}
.issue-list {
  margin-top: 12px;
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.issue-item {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  color: #b45309;
  background: #fffbeb;
  border-radius: 8px;
  padding: 7px 10px;
}
.issue-item.ok {
  color: #047857;
  background: #ecfdf5;
  margin-top: 12px;
}
.cleanup-form {
  margin-top: 18px;
}
.cleanup-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 18px;
}
.cleanup-grid :deep(.el-input-number),
.cleanup-grid :deep(.el-select) {
  width: 100%;
}
.cleanup-note {
  margin: -4px 0 10px;
  color: #94a3b8;
  font-size: 12.5px;
  line-height: 1.6;
}
.cleanup-preview {
  margin-top: 6px;
}
.deploy-target {
  border: 1px solid var(--kp-border);
  border-radius: 12px;
  padding: 14px 14px 2px;
  margin-bottom: 12px;
}
.deploy-target-head {
  display: flex;
  align-items: center;
  gap: 8px;
}
.deploy-results {
  margin-top: 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.deploy-result {
  display: flex;
  gap: 9px;
  align-items: flex-start;
  background: #ecfdf5;
  color: #047857;
  border-radius: 10px;
  padding: 10px 12px;
  font-size: 12.5px;
}
.deploy-result.fail {
  background: #fef2f2;
  color: #b91c1c;
}
.deploy-result.skipped {
  background: #fffbeb;
  color: #b45309;
}
.deploy-force {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  margin-top: 4px;
  font-size: 12.5px;
}
.deploy-status {
  margin-left: 8px;
}
.deploy-status :deep(.el-tag__content) {
  font-size: 11px;
}
/* 批量操作较多：窄屏隐藏文字只留图标，避免底部操作行换行。 */
@media (max-width: 1360px) {
  .cert-batch-label {
    display: none;
  }
}
</style>
