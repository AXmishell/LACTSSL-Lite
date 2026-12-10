<template>
  <el-dialog
    v-model="dialogVisible"
    :title="editingId ? t('tasks.editTitle') : t('tasks.createTitle')"
    fullscreen
    modal-class="task-pipeline-modal"
    destroy-on-close
    class="task-pipeline-dialog"
  >
    <div class="dialog-head">
      <div class="dialog-head-main">
        <el-input v-model="form.name" :placeholder="t('tasks.namePlaceholder')" maxlength="60" clearable />
      </div>
      <div class="dialog-enable">
        <span class="muted">{{ form.enabled ? t('tasks.enabled') : t('tasks.paused') }}</span>
        <el-switch v-model="form.enabled" />
      </div>
    </div>

    <div class="flow-mode-bar">
      <el-radio-group v-model="form.flow_mode" @change="onFlowModeChange">
        <el-radio-button value="standard">{{ t('tasks.flowStandard') }}</el-radio-button>
        <el-radio-button value="target_beta">{{ t('tasks.flowTargetBeta') }}</el-radio-button>
        <el-radio-button value="target_http01">{{ t('tasks.flowTargetHTTP01') }}</el-radio-button>
      </el-radio-group>
      <span class="muted">{{ isHTTP01 ? t('tasks.http01ModeHint') : isTargetFlow ? t('tasks.betaModeHint') : t('tasks.standardModeHint') }}</span>
      <div v-if="!editingId && lastConfigApplied" class="last-config-hint">
        <span>
          {{ reusedDeployCount
            ? t('tasks.lastConfigAppliedDeploy', { count: reusedDeployCount })
            : t('tasks.lastConfigApplied') }}
        </span>
        <el-button link type="primary" size="small" @click="useDefaultCreateConfig">
          {{ t('tasks.useDefaultConfig') }}
        </el-button>
      </div>
    </div>

    <div v-if="form.flow_mode === 'standard'" class="pipeline-editor">
      <aside class="pipeline-flow">
        <div class="pipeline-flow-head">
          <div>
            <div class="pipeline-flow-title">{{ t('tasks.pipeline') }}</div>
            <div class="pipeline-flow-sub">{{ t('tasks.nodeCount', { count: form.pipeline.length }) }}</div>
          </div>
          <el-dropdown trigger="click" @command="addPipelineNode">
            <el-button size="small" type="primary" plain :icon="Plus">{{ t('tasks.addNode') }}</el-button>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item command="deploy">{{ t('tasks.deployNode') }}</el-dropdown-item>
                <el-dropdown-item command="notify">{{ t('tasks.notifyNode') }}</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>

        <div ref="pipelineListRef" class="pipeline-list" @dragstart.prevent>
          <TransitionGroup
            name="pipeline"
            tag="div"
            class="pipeline-track"
            :class="{ 'is-dragging': draggingId, 'is-settling': settling }"
          >
            <div
              v-for="(node, index) in form.pipeline"
              :key="node.id"
              class="pipeline-item"
              :class="{ 'is-dragging': draggingId === node.id }"
              :style="itemShiftStyle(node.id)"
            >
              <div v-if="index > 0" class="pipeline-connector" aria-hidden="true">
                <span class="pipeline-connector-line"></span>
                <span class="pipeline-connector-dot"></span>
              </div>
              <div
                class="pipeline-node"
                :class="{
                  active: selectedNodeId === node.id,
                  muted: !node.enabled
                }"
                @click="selectNode(node)"
              >
                <div
                  v-if="node.type !== 'apply'"
                  class="drag-handle"
                  :title="t('tasks.dragHint')"
                  @pointerdown.stop.prevent="onHandlePointerDown($event, index, node)"
                  @click.stop
                >
                  <el-icon><Rank /></el-icon>
                </div>
                <div class="pipeline-node-icon" :class="`type-${node.type}`">
                  <el-icon>
                    <DocumentAdd v-if="node.type === 'apply'" />
                    <UploadFilled v-else-if="node.type === 'deploy'" />
                    <Bell v-else />
                  </el-icon>
                </div>
                <div class="pipeline-node-main">
                  <div class="pipeline-node-title">
                    {{ node.name || nodeTypeLabel(node.type) }}
                    <el-tag v-if="!node.enabled && node.type !== 'apply'" size="small" type="info" effect="plain">{{ t('tasks.disabled') }}</el-tag>
                  </div>
                  <div class="pipeline-node-summary">{{ nodeSummary(node) }}</div>
                </div>
                <div v-if="node.type !== 'apply'" class="pipeline-node-actions" @click.stop>
                  <el-switch v-model="node.enabled" size="small" />
                  <el-button text circle size="small" :icon="ArrowUp" :disabled="index <= 1" @click="moveNode(index, -1)" />
                  <el-button text circle size="small" :icon="ArrowDown" :disabled="index >= form.pipeline.length - 1" @click="moveNode(index, 1)" />
                  <el-button text circle size="small" :icon="Delete" @click="removeNode(index)" />
                </div>
              </div>
            </div>
          </TransitionGroup>

          <div class="pipeline-add">
            <el-button text type="primary" :icon="Plus" @click="addPipelineNode('deploy')">{{ t('tasks.deployModule') }}</el-button>
            <el-button text :icon="Plus" @click="addPipelineNode('notify')">{{ t('tasks.notifyModule') }}</el-button>
          </div>
        </div>
      </aside>

      <section class="pipeline-config">
        <template v-if="selectedNode">
          <div class="config-head">
            <div class="config-head-title">
              <span class="config-type-dot" :class="`type-${selectedNode.type}`"></span>
              {{ nodeTypeLabel(selectedNode.type) }}
            </div>
            <el-tag size="small" effect="plain">{{ nodeStateLabel(selectedNode) }}</el-tag>
          </div>

          <el-form label-position="top" class="config-form">
            <el-form-item :label="t('tasks.moduleName')">
              <el-input v-model="selectedNode.name" :placeholder="nodeTypeLabel(selectedNode.type)" maxlength="40" />
            </el-form-item>

            <template v-if="selectedNode.type === 'apply'">
              <el-form-item :label="t('tasks.domains')" required>
                <el-input
                  v-model="form.domainsText"
                  type="textarea"
                  :rows="3"
                  placeholder="example.com&#10;www.example.com&#10;*.example.com"
                  @focus="domainsEditing = true"
                  @blur="domainsEditing = false"
                />
                <div class="form-help">{{ t('tasks.domainsHelp') }}</div>
                <div v-for="item in visibleDomainInvalidLines" :key="`${item.line}-${item.domain}`" class="form-help warn">
                  {{ t('tasks.domainsInvalidLine', item) }}
                </div>
              </el-form-item>
              <el-form-item v-if="!isPrivateCA" :label="t('tasks.dnsAccount')" required>
                <el-select
                  v-model="form.dns_account_id"
                  :placeholder="t('tasks.dnsPlaceholder')"
                  style="width: 100%"
                  @change="onDNSAccountChange"
                >
                  <el-option :label="t('tasks.dnsAutoOption')" :value="0" />
                  <el-option v-for="item in dnsAccounts" :key="item.id" :label="`${item.name} · ${dnsLabel(item.provider)}`" :value="item.id" />
                </el-select>
                <div v-if="isZotrusCA" class="form-help">{{ t('tasks.zotrusDnsAutoHint') }}</div>
                <div v-if="!dnsAccounts.length" class="form-help warn">{{ t('tasks.noDns') }}</div>
                <div v-else-if="dnsResolve.status === 'resolving'" class="form-help">{{ t('tasks.dnsAutoResolving') }}</div>
                <div v-else-if="dnsResolve.status === 'matched' && dnsResolve.routes.length > 1" class="form-help dns-auto-ok">
                  <div v-if="dnsResolvedAccounts.length > 1">
                    {{ t('tasks.dnsAutoMulti', { accounts: dnsResolvedAccounts.length, domains: dnsResolve.routes.length }) }}
                  </div>
                  <div v-else>
                    {{ t('tasks.dnsAutoMultiSame', { domains: dnsResolve.routes.length, account: dnsAccountName(dnsResolvedAccounts[0]) }) }}
                  </div>
                  <div v-for="route in dnsResolve.routes" :key="route.domain">
                    {{ route.domain }} → {{ dnsAccountName(route.dns_account_id) }}<span v-if="route.zone"> ({{ route.zone }})</span>
                  </div>
                </div>
                <div v-else-if="dnsResolve.status === 'matched'" class="form-help dns-auto-ok">
                  {{ t('tasks.dnsAutoMatched', { account: dnsResolve.account, zone: dnsResolve.zone }) }}
                </div>
                <div v-else-if="dnsResolve.status === 'failed'" class="form-help warn">{{ dnsResolve.message }}</div>
              </el-form-item>
              <div v-else class="config-tip" style="margin-bottom: 16px">{{ t('tasks.privateCADnsTip') }}</div>
              <el-form-item :label="t('tasks.caMode')">
                <el-radio-group v-model="form.ca_mode" @change="onCAModeChange">
                  <el-radio-button value="single">{{ t('tasks.caModeSingle') }}</el-radio-button>
                  <el-radio-button value="pool" :disabled="isPrivateCA">{{ t('tasks.caModePool') }}</el-radio-button>
                </el-radio-group>
              </el-form-item>
              <div class="grid grid-2" style="gap: 0 16px">
                <el-form-item v-if="form.ca_mode === 'pool'" :label="t('tasks.caPool')">
                  <el-select v-model="form.ca_pool_id" style="width: 100%">
                    <el-option
                      v-for="pool in meta?.ca_pools || []"
                      :key="pool.id"
                      :label="`${pool.name} · ${caPoolStrategyLabel(pool)}`"
                      :value="pool.id"
                      :disabled="!pool.enabled"
                    />
                  </el-select>
                  <div v-if="selectedCAPool" class="form-help">
                    {{ t('tasks.caPoolHelp', { count: selectedCAPool.count }) }}
                  </div>
                </el-form-item>
                <el-form-item v-else :label="t('tasks.caLabel')">
                  <el-select v-model="form.ca" style="width: 100%" popper-class="ca-select-popper" @change="onCAValueChange">
                    <el-option-group :label="t('tasks.publicCA')">
                      <el-option v-for="ca in meta?.cas || []" :key="ca.value" :label="ca.label" :value="ca.value" />
                    </el-option-group>
                    <el-option-group v-if="meta?.private_cas?.length" :label="t('tasks.privateCA')">
                      <el-option
                        v-for="ca in meta?.private_cas || []"
                        :key="ca.value"
                        :label="ca.not_for_issuing ? `${ca.label} (${t('privateCA.notForIssuingTag')})` : ca.label"
                        :value="ca.value"
                        :disabled="ca.not_for_issuing"
                      />
                    </el-option-group>
                  </el-select>
                </el-form-item>
                <el-form-item :label="t('tasks.keyType')">
                  <el-select v-model="form.key_type" style="width: 100%">
                    <el-option v-for="item in keyTypeOptions" :key="item.value" :label="item.label" :value="item.value" />
                  </el-select>
                  <div v-if="form.key_type === 'sm2'" class="form-help">{{ t('tasks.keyTypeSM2Hint') }}</div>
                  <div v-if="form.key_type === 'sm2'" class="form-help">{{ t('tasks.keyTypeSM2DeployHint') }}</div>
                </el-form-item>
              </div>
              <div class="grid grid-2" style="gap: 0 16px">
                <el-form-item :label="t('tasks.autoRenew')">
                  <div class="flex gap-10">
                    <el-switch v-model="form.auto_renew" />
                    <span class="muted">{{ t('tasks.renewHint', { days: form.renew_days }) }}</span>
                  </div>
                </el-form-item>
                <el-form-item :label="t('tasks.renewDays')">
                  <el-input-number v-model="form.renew_days" :min="1" :max="60" style="width: 100%" />
                </el-form-item>
              </div>
              <el-form-item>
                <div style="width: 100%">
                  <el-checkbox v-model="form.no_key_storage">{{ t('tasks.noKeyStorage') }}</el-checkbox>
                  <div class="form-help" :class="{ warn: form.no_key_storage }">{{ t('tasks.noKeyStorageHelp') }}</div>
                </div>
              </el-form-item>
              <div class="config-tip">{{ isPrivateCA ? t('tasks.privateConfigTip') : t('tasks.configTip') }}</div>
            </template>

            <template v-else-if="selectedNode.type === 'deploy'">
              <el-form-item :label="t('tasks.deployTarget')" required>
                <el-select
                  v-model="deployTargetKey"
                  :placeholder="t('tasks.deployPlaceholder')"
                  style="width: 100%"
                >
                  <el-option :label="localDeployLabel" :value="LOCAL_DEPLOY_KEY" />
                  <el-option
                    v-for="item in deployAccounts"
                    :key="item.id"
                    :label="`${item.name} · ${deployLabel(item.type)}`"
                    :value="`account:${item.id}`"
                  />
                </el-select>
                <div v-if="!deployAccounts.length" class="form-help warn">
                  {{ t('tasks.noDeploy') }}
                </div>
                <div v-else-if="isLocalDeployNode(selectedNode)" class="form-help">
                  {{ t('tasks.localDeployHint') }}
                </div>
              </el-form-item>
              <div v-if="form.key_type === 'sm2'" class="form-help" style="margin-bottom: 12px">
                {{ t('tasks.keyTypeSM2DeployHint') }}
              </div>
              <DeployConfigFields
                v-if="selectedDeployAccount"
                :key="`${selectedNode.id}:${selectedNode.config.deploy_type || 'account'}`"
                :account-type="selectedDeployAccount.type"
                :account-id="selectedDeployAccount.id"
                :match-domains="matchDeployDomains"
                :model-value="selectedNode.config.deploy_config || {}"
                @update:model-value="selectedNode.config.deploy_config = $event"
              />
              <div class="flex gap-10 wrap" style="margin-bottom: 12px">
                <el-button
                  size="small"
                  :loading="verifyingNode"
                  :disabled="!canVerifySelectedNode"
                  @click="verifySelectedNode"
                >
                  {{ t('tasks.verifyTarget') }}
                </el-button>
                <span class="muted" style="align-self: center; font-size: 12px">
                  {{ isLocalDeployNode(selectedNode) ? t('tasks.localVerifyHint') : t('tasks.verifyTargetHint') }}
                </span>
              </div>
              <el-alert
                v-if="nodeVerifyResult"
                :type="nodeVerifyResult.ok ? 'success' : 'warning'"
                :closable="false"
                style="margin-bottom: 12px"
                :title="nodeVerifyResult.ok ? t('tasks.verifyPassed') : t('tasks.verifyFailed')"
              >
                <div v-for="check in nodeVerifyResult.checks" :key="check.key" class="node-verify-check">
                  <el-tag :type="check.status === 'ok' ? 'success' : check.status === 'unsupported' ? 'warning' : check.status === 'skipped' ? 'info' : 'danger'" size="small" effect="light">
                    {{ check.status }}
                  </el-tag>
                  <span class="muted">{{ check.message || check.key }}</span>
                </div>
              </el-alert>
              <el-form-item :label="t('tasks.moduleStatus')">
                <div class="flex gap-10">
                  <el-switch v-model="selectedNode.enabled" />
                  <span class="muted">{{ selectedNode.enabled ? t('tasks.deployEnabledHint') : t('tasks.deployDisabledHint') }}</span>
                </div>
              </el-form-item>
              <div class="config-tip">{{ t('tasks.deployTip') }}</div>
            </template>

            <template v-else-if="selectedNode.type === 'notify'">
              <el-form-item :label="t('tasks.notifyChannel')">
                <el-select
                  v-model="selectedNode.config.notify_channels"
                  multiple
                  collapse-tags
                  collapse-tags-tooltip
                  clearable
                  style="width: 100%"
                  :placeholder="t('tasks.notifyChannelPlaceholder')"
                >
                  <el-option
                    v-for="item in availableNotifyChannels"
                    :key="item.value"
                    :label="item.labelKey ? t(item.labelKey) : item.label || item.value"
                    :value="item.value"
                  />
                </el-select>
                <div class="form-help">
                  {{ availableNotifyChannels.length ? t('tasks.notifyChannelHelp') : t('tasks.notifyChannelEmpty') }}
                </div>
              </el-form-item>
              <el-form-item :label="t('tasks.trigger')">
                <el-radio-group v-model="selectedNode.config.notify_on">
                  <el-radio-button value="always">{{ t('tasks.always') }}</el-radio-button>
                  <el-radio-button value="success">{{ t('tasks.successOnly') }}</el-radio-button>
                  <el-radio-button value="failure">{{ t('tasks.failureOnly') }}</el-radio-button>
                </el-radio-group>
                <div class="form-help">{{ t('tasks.triggerHelp') }}</div>
              </el-form-item>
              <el-form-item :label="t('tasks.subject')">
                <el-input v-model="selectedNode.config.subject" :placeholder="t('tasks.subjectPlaceholder')" maxlength="80" show-word-limit />
              </el-form-item>
              <el-form-item :label="t('tasks.moduleStatus')">
                <div class="flex gap-10">
                  <el-switch v-model="selectedNode.enabled" />
                  <span class="muted">{{ selectedNode.enabled ? t('tasks.notifyEnabledHint') : t('tasks.notifyDisabledHint') }}</span>
                </div>
              </el-form-item>
            </template>

            <div v-if="selectedNode.type !== 'apply'" class="config-danger">
              <el-button text type="danger" :icon="Delete" @click="removeSelectedNode">{{ t('tasks.removeModule') }}</el-button>
            </div>
          </el-form>
        </template>
        <el-empty v-else :description="t('tasks.selectNode')" :image-size="90" />
      </section>
    </div>

    <div v-else class="beta-editor">
      <div class="beta-main">
        <TargetFlowEditor
          ref="targetFlowRef"
          v-model="form.target_flow"
          :deploy-accounts="deployAccounts"
          :public-ca="!isPrivateCA"
          :no-key-storage="form.no_key_storage"
          :key-type="form.key_type"
          :flow-mode="form.flow_mode"
          :challenge="isHTTP01 ? 'http01' : 'dns01'"
          :fullscreen="true"
        />
      </div>

      <aside class="beta-side">
        <div class="beta-side-head">
          <span class="beta-side-step"><el-icon><Setting /></el-icon></span>
          <div>
            <div class="beta-side-title">{{ t('tasks.betaStepSettings') }}</div>
            <div class="beta-side-sub">{{ t('tasks.betaStepSettingsHint') }}</div>
          </div>
        </div>

        <section class="beta-settings">
          <div class="beta-settings-title">{{ t('tasks.betaApplySettings') }}</div>
        <el-form label-position="top" class="config-form">
          <el-form-item v-if="!isHTTP01 && !isPrivateCA" :label="t('tasks.dnsAccount')" :required="!isZotrusCA">
            <el-select v-model="form.dns_account_id" :placeholder="t('tasks.dnsPlaceholder')" style="width: 100%">
              <el-option :label="t('tasks.dnsAutoOption')" :value="0" />
              <el-option v-for="item in dnsAccounts" :key="item.id" :label="`${item.name} · ${dnsLabel(item.provider)}`" :value="item.id" />
            </el-select>
            <div v-if="isZotrusCA" class="form-help">{{ t('tasks.zotrusDnsAutoHint') }}</div>
            <div v-else-if="!dnsAccounts.length" class="form-help warn">{{ t('tasks.noDns') }}</div>
            <div v-else-if="!form.dns_account_id" class="form-help">{{ t('tasks.dnsAutoBetaHint') }}</div>
          </el-form-item>
          <div v-else-if="isHTTP01" class="config-tip" style="margin-bottom: 12px">{{ t('tasks.http01Hint') }}</div>
          <div v-else class="config-tip" style="margin-bottom: 12px">{{ t('tasks.privateCADnsTip') }}</div>
          <el-form-item :label="t('tasks.caMode')">
            <el-radio-group v-model="form.ca_mode" @change="onCAModeChange">
              <el-radio-button value="single">{{ t('tasks.caModeSingle') }}</el-radio-button>
              <el-radio-button value="pool" :disabled="isPrivateCA">{{ t('tasks.caModePool') }}</el-radio-button>
            </el-radio-group>
          </el-form-item>
          <div class="grid grid-2" style="gap: 0 16px">
            <el-form-item v-if="form.ca_mode === 'pool'" :label="t('tasks.caPool')">
              <el-select v-model="form.ca_pool_id" style="width: 100%">
                <el-option
                  v-for="pool in meta?.ca_pools || []"
                  :key="pool.id"
                  :label="`${pool.name} · ${caPoolStrategyLabel(pool)}`"
                  :value="pool.id"
                  :disabled="!pool.enabled"
                />
              </el-select>
              <div v-if="selectedCAPool" class="form-help">
                {{ t('tasks.caPoolHelp', { count: selectedCAPool.count }) }}
              </div>
            </el-form-item>
            <el-form-item v-else :label="t('tasks.caLabel')">
              <el-select v-model="form.ca" style="width: 100%" popper-class="ca-select-popper" @change="onCAValueChange">
                <el-option-group :label="t('tasks.publicCA')">
                  <el-option v-for="ca in meta?.cas || []" :key="ca.value" :label="ca.label" :value="ca.value" />
                </el-option-group>
                <el-option-group v-if="meta?.private_cas?.length" :label="t('tasks.privateCA')">
                  <el-option
                    v-for="ca in meta?.private_cas || []"
                    :key="ca.value"
                    :label="ca.not_for_issuing ? `${ca.label} (${t('privateCA.notForIssuingTag')})` : ca.label"
                    :value="ca.value"
                    :disabled="isHTTP01 || ca.not_for_issuing"
                  />
                </el-option-group>
              </el-select>
            </el-form-item>
            <el-form-item :label="t('tasks.keyType')">
              <el-select v-model="form.key_type" style="width: 100%">
                <el-option v-for="item in keyTypeOptions" :key="item.value" :label="item.label" :value="item.value" />
              </el-select>
              <div v-if="form.key_type === 'sm2'" class="form-help">{{ t('tasks.keyTypeSM2Hint') }}</div>
              <div v-if="form.key_type === 'sm2'" class="form-help">{{ t('tasks.keyTypeSM2DeployHint') }}</div>
            </el-form-item>
          </div>
          <el-form-item v-if="isHTTP01" :label="t('tasks.http01Title')">
            <div class="http01-settings">
              <div class="config-tip" style="margin-bottom: 2px">{{ t('tasks.http01AutoCleanupHint') }}</div>
              <div class="http01-row">
                <div class="http01-row-main">
                  <span>{{ t('tasks.http01Probe') }}</span>
                  <div class="form-help">{{ t('tasks.http01ProbeHint') }}</div>
                </div>
                <el-switch v-model="http01Probe" />
              </div>
            </div>
          </el-form-item>
          <div class="grid grid-2" style="gap: 0 16px">
            <el-form-item :label="t('tasks.autoRenew')">
              <div class="flex gap-10">
                <el-switch v-model="form.auto_renew" />
                <span class="muted">{{ t('tasks.renewHint', { days: form.renew_days }) }}</span>
              </div>
            </el-form-item>
            <el-form-item :label="t('tasks.renewDays')">
              <el-input-number v-model="form.renew_days" :min="1" :max="60" style="width: 100%" />
            </el-form-item>
          </div>
          <el-form-item>
            <div style="width: 100%">
              <el-checkbox v-model="form.no_key_storage">{{ t('tasks.noKeyStorage') }}</el-checkbox>
              <div class="form-help" :class="{ warn: form.no_key_storage }">{{ t('tasks.noKeyStorageHelp') }}</div>
            </div>
          </el-form-item>
          <div class="config-tip">{{ isPrivateCA ? t('tasks.privateConfigTip') : t('tasks.betaConfigTip') }}</div>
        </el-form>
      </section>

      <section class="beta-settings">
        <div class="beta-settings-title">{{ t('tasks.betaNotifySettings') }}</div>
        <el-form v-if="betaNotifyNode" label-position="top" class="config-form">
          <el-form-item :label="t('tasks.notifyChannel')">
            <el-select
              v-model="betaNotifyNode.config.notify_channels"
              multiple
              collapse-tags
              collapse-tags-tooltip
              clearable
              style="width: 100%"
              :placeholder="t('tasks.notifyChannelPlaceholder')"
            >
              <el-option
                v-for="item in availableNotifyChannels"
                :key="item.value"
                :label="item.labelKey ? t(item.labelKey) : item.label || item.value"
                :value="item.value"
              />
            </el-select>
            <div class="form-help">{{ availableNotifyChannels.length ? t('tasks.notifyChannelHelp') : t('tasks.notifyChannelEmpty') }}</div>
          </el-form-item>
          <el-form-item :label="t('tasks.trigger')">
            <el-radio-group v-model="betaNotifyNode.config.notify_on">
              <el-radio-button value="always">{{ t('tasks.always') }}</el-radio-button>
              <el-radio-button value="success">{{ t('tasks.successOnly') }}</el-radio-button>
              <el-radio-button value="failure">{{ t('tasks.failureOnly') }}</el-radio-button>
            </el-radio-group>
          </el-form-item>
        </el-form>
        <div v-else class="beta-empty">
          {{ t('tasks.betaNotifyEmpty') }}
          <el-button link type="primary" size="small" @click="addBetaNotify">{{ t('tasks.betaAddNotify') }}</el-button>
        </div>
        </section>
      </aside>
    </div>

    <template #footer>
      <el-button @click="dialogVisible = false">{{ t('tasks.cancel') }}</el-button>
      <el-button type="primary" :loading="saving || checkingPlan" @click="save">{{ editingId ? t('tasks.saveChanges') : t('tasks.createAndRun') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { computed, nextTick, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { ArrowDown, ArrowUp, Bell, Delete, DocumentAdd, Plus, Rank, Setting, UploadFilled } from '@element-plus/icons-vue'
import { api } from '../../api'
import { loadSettings } from '../../store'
import { enabledNotifyChannels } from '../../notifyChannels'
import DeployConfigFields from '../../components/DeployConfigFields.vue'
import TargetFlowEditor from '../../components/TargetFlowEditor.vue'
import {
  buildCreateDefaults,
  readLastTaskConfig,
  writeLastTaskConfig,
  type CreateDefaults,
  type ReuseContext
} from '../../taskDefaults'
import { apiErrorMessage, fieldVisible, invalidDomainLines, shortDomains, splitLines } from '../../utils'
import { deployLabel as deployLabelOf, deployTypeDef as deployTypeDefOf, isLocalDeployConfig, localDeployAccount, normalizeDeployConfig as normalizeDeployConfigOf } from '../../deployConfig'
import {
  buildTaskPayload,
  clonePipeline,
  createPipelineNode,
  defaultPipeline,
  defaultTargetFlow,
  isTargetFlowMode,
  normalizeTargetFlowConfig,
  taskPipelineForRow
} from '../../composables/useTaskPayload'
import { useTaskDnsRoutes } from '../../composables/useTaskDnsRoutes'
import { usePipelineDrag } from '../../composables/usePipelineDrag'
import type {
  DeployAccount,
  DNSAccount,
  FlowMode,
  Meta,
  PipelineNode,
  PipelineNodeType,
  Settings,
  Task,
  TaskFormState,
  VerifyResult
} from '../../types'

const props = defineProps<{
  meta: Meta | null
  dnsAccounts: DNSAccount[]
  deployAccounts: DeployAccount[]
}>()

const emit = defineEmits<{
  saved: [enabled: boolean]
}>()

const { t } = useI18n()
const meta = computed(() => props.meta)
const dnsAccounts = computed(() => props.dnsAccounts)
const deployAccounts = computed(() => props.deployAccounts)

const dialogVisible = ref(false)
const editingId = ref(0)
const saving = ref(false)
const checkingPlan = ref(false)
const notifySettings = ref<Settings | null>(null)
const availableNotifyChannels = computed(() => enabledNotifyChannels(notifySettings.value))
// 新建任务时是否已应用“上一次配置”快照；点击“使用默认配置”后隐藏提示。
const lastConfigApplied = ref(false)
const selectedNodeId = ref('apply')
const targetFlowRef = ref<{ ensureFresh: () => Promise<boolean> } | null>(null)
const pipelineListRef = ref<HTMLElement | null>(null)
const verifyingNode = ref(false)
const nodeVerifyResult = ref<VerifyResult | null>(null)

const form = reactive<TaskFormState>({
  name: '',
  domainsText: '',
  dns_account_id: 0,
  dns_routes: [],
  ca_mode: 'single',
  ca: 'letsencrypt',
  ca_pool_id: null,
  key_type: 'ecdsa',
  no_key_storage: false,
  auto_renew: true,
  renew_days: 30,
  enabled: true,
  pipeline: [],
  flow_mode: 'standard',
  target_flow: defaultTargetFlow()
})

const isPrivateCA = computed(() => form.ca_mode === 'single' && form.ca.startsWith('private-ca:'))
const isZotrusCA = computed(() => form.ca_mode === 'single' && form.ca === 'zotrus')
const isTargetFlow = computed(() => isTargetFlowMode(form.flow_mode))
const isHTTP01 = computed(() => form.flow_mode === 'target_http01')

const http01Probe = computed({
  get: () => form.target_flow.http01?.probe_before_submit === true,
  set: (value: boolean) => {
    form.target_flow.http01 = { ...(form.target_flow.http01 || {}), probe_before_submit: value }
  }
})

// 域名输入框聚焦时暂不提示单行校验结果，避免还没输入完就被判为不合法。
const domainsEditing = ref(false)
// 单标签域名（如 localhost）仅在私有 CA 下允许。
const domainInvalidLines = computed(() =>
  !isTargetFlow.value ? invalidDomainLines(form.domainsText, isPrivateCA.value) : []
)
const visibleDomainInvalidLines = computed(() => (domainsEditing.value ? [] : domainInvalidLines.value))

// SM2 双证书是零信专属能力：单 CA + zotrus 时展示，标准流程和目标流程
// 都支持完整签发与部署。
const allowSM2 = computed(
  () => form.ca_mode === 'single' && form.ca === 'zotrus'
)
const keyTypeOptions = computed(() => {
  return (meta.value?.key_types || []).filter(
    (item) => item.value !== 'sm2' || allowSM2.value
  )
})

// 切换 CA、改为 CA 调度组或目标流程后，已选中的 SM2 不再可用，
// 回退到默认 ECDSA。
watch([() => form.ca_mode, () => form.ca, () => form.flow_mode], () => {
  if (form.key_type !== 'sm2') return
  if (allowSM2.value) return
  form.key_type = 'ecdsa'
})

// 自动解析失败可能是网络波动，节流提示避免用户输入域名时反复弹出。
let lastDnsErrorAt = 0
const dnsRoutes = useTaskDnsRoutes({
  form,
  dnsAccounts,
  dialogVisible,
  isPrivateCA,
  domainsEditing,
  onError: (message) => {
    const now = Date.now()
    if (now - lastDnsErrorAt < 15000) return
    lastDnsErrorAt = now
    ElMessage.error(message)
  }
})
const {
  dnsResolve,
  dnsResolvedAccounts,
  dnsResolveEnabled,
  dnsAutoApplied,
  dnsManualSelected,
  resetDNSResolve,
  onDNSAccountChange,
  dnsAccountName,
  loadSavedRoutes,
  scheduleDNSResolve,
  ensureDNSAccountForSave
} = dnsRoutes

const { draggingId, settling, itemShiftStyle, selectNode, onHandlePointerDown } = usePipelineDrag({
  form,
  selectedNodeId,
  listRef: pipelineListRef,
  onSelect: (node) => {
    if (selectedNodeId.value !== node.id) resetNodeVerify()
    selectedNodeId.value = node.id
  }
})

const selectedNode = computed(() => form.pipeline.find((node) => node.id === selectedNodeId.value) || null)

// 部署目标下拉用字符串 key 区分“本地文件”和凭据，避免 0 既表示未选择又表示 local。
const LOCAL_DEPLOY_KEY = 'local'
const localDeployLabel = computed(() => deployLabel('local') || t('common.localFile'))

function isLocalDeployNode(node?: PipelineNode | null): boolean {
  return isLocalDeployConfig(node?.config)
}

const deployTargetKey = computed({
  get: () => {
    const config = selectedNode.value?.config
    if (!config) return ''
    if (isLocalDeployConfig(config)) return LOCAL_DEPLOY_KEY
    return config.deploy_account_id ? `account:${config.deploy_account_id}` : ''
  },
  set: (value: string) => {
    if (selectedNode.value) applyDeployTarget(selectedNode.value, value)
  }
})

// 切换目标时重置 deploy_config：本地文件与凭据型目标的字段集合不同。
function applyDeployTarget(node: PipelineNode, key: string): void {
  resetNodeVerify()
  if (key === LOCAL_DEPLOY_KEY) {
    node.config.deploy_type = 'local'
    node.config.deploy_account_id = 0
    node.config.deploy_config = normalizeDeployConfig('local', {})
    return
  }
  const accountID = Number(key.replace(/^account:/, '')) || 0
  const account = deployAccounts.value.find((item) => item.id === accountID)
  node.config.deploy_type = ''
  node.config.deploy_account_id = account?.id || 0
  node.config.deploy_config = normalizeDeployConfig(account?.type, {})
}

const selectedDeployAccount = computed<DeployAccount | null>(() => {
  const config = selectedNode.value?.config
  if (!config) return null
  if (isLocalDeployConfig(config)) return localDeployAccount(localDeployLabel.value)
  return deployAccounts.value.find((item) => item.id === config.deploy_account_id) || null
})
const canVerifySelectedNode = computed(() => {
  const config = selectedNode.value?.config
  if (!config) return false
  return isLocalDeployConfig(config) || !!config.deploy_account_id
})
// 标准流程的证书域名同时用于部署节点自动匹配网站名称；目标流程 Beta 由预览选择站点。
const matchDeployDomains = computed(() =>
  !isTargetFlow.value ? [...new Set(splitLines(form.domainsText))] : []
)
const selectedCAPool = computed(() => (meta.value?.ca_pools || []).find((pool) => pool.id === form.ca_pool_id) || null)
const betaNotifyNode = computed(() => form.pipeline.find((node) => node.type === 'notify') || null)
const reusedDeployCount = computed(() =>
  isTargetFlow.value
    ? 0
    : form.pipeline.filter((node) => node.type === 'deploy').length
)

function onCAModeChange(mode: 'single' | 'pool'): void {
  if (mode === 'pool') {
    form.ca = ''
    if (!form.ca_pool_id) {
      form.ca_pool_id = (meta.value?.ca_pools || []).find((pool) => pool.enabled)?.id || null
    }
    return
  }
  form.ca_pool_id = null
  if (!form.ca) {
    form.ca = notifySettings.value?.acme_ca || 'letsencrypt'
  }
}

function onFlowModeChange(mode: FlowMode): void {
  if (mode !== 'standard') {
    if (!form.pipeline.some((node) => node.type === 'apply')) {
      form.pipeline.unshift({ id: 'apply', type: 'apply', name: '', enabled: true, config: {} })
    }
    if (!form.pipeline.some((node) => node.type === 'notify')) {
      form.pipeline.push(createPipelineNode('notify', deployAccounts.value))
    }
  }
  if (!form.target_flow.http01) {
    form.target_flow.http01 = { keep_challenge: false, retention_days: 0, probe_before_submit: false }
  }
  form.target_flow.challenge = mode === 'target_http01' ? 'http01' : 'dns01'
  if (mode === 'target_http01') {
    form.dns_account_id = 0
    form.dns_routes = []
    resetDNSResolve()
    // HTTP-01 不写 DNS，因此零信可以走标准 ACME 验证；私有 CA 不支持
    // HTTP-01，切到该模式时仍自动回退到公共 CA。
    if (form.ca_mode === 'single' && form.ca.startsWith('private-ca:')) {
      form.ca =
        meta.value?.cas?.find((ca) => ca.value !== 'zotrus')?.value || 'letsencrypt'
    }
  }
  selectedNodeId.value = 'apply'
  resetNodeVerify()
}

function addBetaNotify(): void {
  if (betaNotifyNode.value) return
  form.pipeline.push(createPipelineNode('notify', deployAccounts.value))
}

function onCAValueChange(value: string): void {
  if (value.startsWith('private-ca:')) {
    form.ca_mode = 'single'
    form.ca_pool_id = null
  }
}

function caPoolLabel(id?: number | null): string {
  if (!id) return ''
  return (meta.value?.ca_pools || []).find((pool) => pool.id === id)?.name || String(id)
}

function caPoolStrategyLabel(pool: { strategy?: string } | null): string {
  switch (pool?.strategy) {
    case 'random':
      return t('ca.strategyRandom')
    case 'priority':
      return t('ca.strategyPriority')
    default:
      return t('ca.strategyRoundRobin')
  }
}

function caLabel(value?: string): string {
  if (!value) return ''
  const publicCA = (meta.value?.cas || []).find((item) => item.value === value)
  if (publicCA) return publicCA.label
  return (meta.value?.private_cas || []).find((item) => item.value === value)?.label || value
}

function dnsLabel(value?: string): string {
  return (meta.value?.dns_providers || []).find((item) => item.value === value)?.label || value || ''
}

function deployLabel(value?: string): string {
  return deployLabelOf(value)
}

function deployTypeDef(type?: string) {
  return deployTypeDefOf(type)
}

function normalizeDeployConfig(type: string | undefined, current: Record<string, string> | undefined): Record<string, string> {
  return normalizeDeployConfigOf(type, current)
}

function resetNodeVerify(): void {
  nodeVerifyResult.value = null
}

// 验证具体部署节点：凭据型目标带上 account_id，本地文件走无凭据的 /deploy/verify。
// 两者都把该节点的 deploy_config 一起提交，用于确认路径/站点/目录是否真的可写。
async function verifySelectedNode(): Promise<void> {
  const node = selectedNode.value
  if (!node) return
  const local = isLocalDeployNode(node)
  const accountID = node.config.deploy_account_id
  if (!local && !accountID) {
    ElMessage.warning(t('tasks.verifyTargetRequired'))
    return
  }
  verifyingNode.value = true
  nodeVerifyResult.value = null
  try {
    const data = local
      ? await api.post<VerifyResult>('/deploy/verify', {
          deploy_type: 'local',
          deploy_config: node.config.deploy_config || {},
          mode: 'auto'
        })
      : await api.post<VerifyResult>(`/deploy-accounts/${accountID}/verify`, {
          deploy_config: node.config.deploy_config || {},
          mode: 'auto'
        })
    if (data === null) return
    nodeVerifyResult.value = data
    if (data.ok) ElMessage.success(t('tasks.verifyPassed'))
    else ElMessage.warning(data.message || t('tasks.verifyFailed'))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    verifyingNode.value = false
  }
}

function nodeTypeLabel(type: PipelineNodeType): string {
  if (type === 'apply') return t('tasks.pipelineApply')
  if (type === 'deploy') return t('tasks.pipelineDeploy')
  return t('tasks.pipelineNotify')
}

function nodeStateLabel(node: PipelineNode): string {
  if (node.type === 'apply') return t('tasks.applyModule')
  return node.enabled ? t('tasks.moduleEnabled') : t('tasks.moduleDisabled')
}

function nodeSummary(node: PipelineNode): string {
  if (node.type === 'apply') {
    const domains = splitLines(form.domainsText)
    const ca = form.ca_mode === 'pool' ? caPoolLabel(form.ca_pool_id) : caLabel(form.ca)
    const keyMode = form.no_key_storage ? ` · ${t('tasks.noKeyStorageShort')}` : ''
    return `${domains.length ? shortDomains(domains, 2) : t('tasks.notSetDomains')} · ${ca}${keyMode}`
  }
  if (node.type === 'deploy') {
    if (isLocalDeployNode(node)) {
      const path =
        node.config.deploy_config?.cert_path ||
        node.config.deploy_config?.key_path ||
        node.config.deploy_config?.sm2_sign_cert_path ||
        ''
      return path ? `${localDeployLabel.value} · ${path}` : localDeployLabel.value
    }
    const account = deployAccounts.value.find((item) => item.id === node.config.deploy_account_id)
    if (!account) return t('tasks.notSelected')
    const path = node.config.deploy_config?.cert_path || node.config.deploy_config?.key_path || node.config.deploy_config?.domains || ''
    return path ? `${account.name} · ${path}` : `${account.name} · ${deployLabel(account.type)}`
  }
  const when = node.config.notify_on === 'success' ? t('tasks.successOnly') : node.config.notify_on === 'failure' ? t('tasks.failureOnly') : t('tasks.always')
  return `${t('tasks.email')} · ${when}`
}

function addPipelineNode(type: PipelineNodeType): void {
  if (type === 'apply') return
  const node = createPipelineNode(type, deployAccounts.value)
  form.pipeline.push(node)
  resetNodeVerify()
  selectedNodeId.value = node.id
}

function moveNode(index: number, delta: number): void {
  const target = index + delta
  if (target < 1 || target >= form.pipeline.length) return
  const [node] = form.pipeline.splice(index, 1)
  form.pipeline.splice(target, 0, node)
}

function removeNode(index: number): void {
  if (index <= 0) return
  form.pipeline.splice(index, 1)
  if (!form.pipeline.some((node) => node.id === selectedNodeId.value)) {
    selectedNodeId.value = form.pipeline[0]?.id || ''
  }
}

function removeSelectedNode(): void {
  const index = form.pipeline.findIndex((node) => node.id === selectedNodeId.value)
  removeNode(index)
}

// 全局默认签发参数。优先使用设置页配置，缺少 DNS 账户时回退到私有 CA。
function serverDefaults(settings: Settings | null): CreateDefaults {
  const defaultPoolID = dnsAccounts.value.length ? settings?.acme_ca_pool_id || 0 : 0
  const usePool =
    !!defaultPoolID &&
    (meta.value?.ca_pools || []).some((pool) => pool.id === defaultPoolID && pool.enabled)
  const defaultCA = dnsAccounts.value.length
    ? settings?.acme_ca || 'letsencrypt'
    : meta.value?.private_cas?.[0]?.value || settings?.acme_ca || 'letsencrypt'
  return {
    flow_mode: 'standard',
    ca_mode: usePool ? 'pool' : 'single',
    ca: usePool ? '' : defaultCA,
    ca_pool_id: usePool ? defaultPoolID : null,
    key_type: settings?.acme_key_type || 'ecdsa',
    no_key_storage: false,
    auto_renew: true,
    renew_days: settings?.acme_renew_days || 30,
    dns_account_id: 0,
    pipeline: defaultPipeline(deployAccounts.value)
  }
}

function reuseContext(): ReuseContext {
  return {
    dnsAccounts: dnsAccounts.value,
    deployAccounts: deployAccounts.value,
    meta: meta.value,
    settings: notifySettings.value,
    notifyChannels: availableNotifyChannels.value
  }
}

// 通知设置只影响默认渠道勾选；读取失败时保留其余默认值，但要给出可见提示。
async function loadEditorSettings(): Promise<Settings | null> {
  try {
    return await loadSettings(true)
  } catch (error: unknown) {
    ElMessage.warning(apiErrorMessage(error))
    console.warn('failed to load settings for task editor', error)
    return null
  }
}

async function openCreate(): Promise<void> {
  editingId.value = 0
  dnsResolveEnabled.value = false
  dnsAutoApplied.value = false
  dnsManualSelected.value = false
  resetDNSResolve()
  notifySettings.value = await loadEditorSettings()
  const base = serverDefaults(notifySettings.value)
  const last = readLastTaskConfig()
  const resolved = buildCreateDefaults(base, last, reuseContext())
  lastConfigApplied.value = !!last
  Object.assign(form, resolved, {
    // 一次性字段不进入快照，也不能被上次任务带进来。
    name: '',
    domainsText: '',
    dns_routes: [],
    enabled: true,
    target_flow: defaultTargetFlow()
  })
  form.target_flow.challenge = form.flow_mode === 'target_http01' ? 'http01' : 'dns01'
  // 快照里的 DNS 账户只是软默认值：不标记为手动选择，域名自动匹配仍可覆盖。
  dnsAutoApplied.value = false
  dnsManualSelected.value = false
  resetDNSResolve()
  selectedNodeId.value = 'apply'
  resetNodeVerify()
  dialogVisible.value = true
  void nextTick(() => {
    if (dialogVisible.value) dnsResolveEnabled.value = true
  })
}

// 新建弹窗中的“使用默认配置”：只重置配置，不清空用户已输入的名称和域名。
function useDefaultCreateConfig(): void {
  const mode = form.flow_mode
  Object.assign(form, serverDefaults(notifySettings.value), {
    flow_mode: mode,
    name: form.name,
    domainsText: form.domainsText,
    dns_routes: [],
    enabled: form.enabled,
    target_flow: defaultTargetFlow()
  })
  form.target_flow.challenge = mode === 'target_http01' ? 'http01' : 'dns01'
  lastConfigApplied.value = false
  dnsAutoApplied.value = false
  dnsManualSelected.value = false
  resetDNSResolve()
  selectedNodeId.value = 'apply'
  resetNodeVerify()
  if (dialogVisible.value) scheduleDNSResolve()
}

async function openEdit(row: Task): Promise<void> {
  notifySettings.value = await loadEditorSettings()
  editingId.value = row.id
  lastConfigApplied.value = false
  dnsResolveEnabled.value = false
  dnsAutoApplied.value = false
  dnsManualSelected.value = false
  resetDNSResolve()
  const pipeline = clonePipeline(taskPipelineForRow(row, deployAccounts.value))
  for (const node of pipeline) {
    if (node.type === 'notify' && !Array.isArray(node.config.notify_channels)) {
      node.config.notify_channels = []
    }
    if (node.type === 'deploy') {
      if (isLocalDeployNode(node)) {
        node.config.deploy_account_id = 0
        node.config.deploy_config = normalizeDeployConfig('local', node.config.deploy_config || {})
      } else {
        const account = deployAccounts.value.find((item) => item.id === node.config.deploy_account_id)
        node.config.deploy_config = normalizeDeployConfig(
          account?.type,
          node.config.deploy_config || account?.config
        )
      }
    }
  }
  const applyConfig = pipeline.find((node) => node.type === 'apply')?.config
  const poolID = applyConfig?.ca_pool_id || row.ca_pool_id || 0
  const caValue = applyConfig?.ca || row.ca
  const savedRoutes = row.dns_routes || []
  const flowMode: FlowMode =
    row.flow_mode === 'target_http01'
      ? 'target_http01'
      : row.flow_mode === 'target_beta'
        ? 'target_beta'
        : 'standard'
  const targetFlow = normalizeTargetFlowConfig(row.target_flow)
  targetFlow.challenge = flowMode === 'target_http01' ? 'http01' : 'dns01'
  Object.assign(form, {
    name: row.name,
    domainsText: (row.domains || []).join('\n'),
    dns_account_id: savedRoutes.length > 1 ? 0 : row.dns_account_id || 0,
    dns_routes: savedRoutes,
    ca_mode: poolID ? 'pool' : 'single',
    ca: poolID ? '' : caValue,
    ca_pool_id: poolID || null,
    key_type: row.key_type,
    no_key_storage: !!applyConfig?.no_key_storage || !!row.no_key_storage,
    auto_renew: row.auto_renew,
    renew_days: row.renew_days,
    enabled: row.enabled,
    pipeline,
    flow_mode: flowMode,
    target_flow: targetFlow
  })
  if (savedRoutes.length) {
    loadSavedRoutes(savedRoutes)
    // 多账户快照不应在打开编辑时被当前绑定静默覆盖。
    dnsManualSelected.value = savedRoutes.length > 1
  }
  selectedNodeId.value = 'apply'
  resetNodeVerify()
  dialogVisible.value = true
  void nextTick(() => {
    if (dialogVisible.value) dnsResolveEnabled.value = true
  })
}

async function save(): Promise<void> {
  const domains = splitLines(form.domainsText)
  if (!isTargetFlow.value) {
    // 逐行校验，只提示具体不合法的行，避免整份列表一次性被判失败。
    // 单标签域名（如 localhost）仅在私有 CA 下允许。
    const invalid = invalidDomainLines(form.domainsText, isPrivateCA.value)
    if (invalid.length) {
      ElMessage.warning(
        invalid.map((item) => t('tasks.domainsInvalidLine', item)).join('; ')
      )
      selectedNodeId.value = 'apply'
      return
    }
  }
  if (isZotrusCA.value && domains.some((domain) => domain.trim().startsWith('*.'))) {
    ElMessage.warning(t('tasks.zotrusWildcardUnsupported'))
    selectedNodeId.value = 'apply'
    return
  }
  if (isTargetFlow.value) {
    if (!form.target_flow.sources?.length) {
      ElMessage.warning(t('tasks.betaTargetRequired'))
      return
    }
    if (form.target_flow.sources.some((source) => !source.deploy_account_id)) {
      ElMessage.warning(t('tasks.betaTargetRequired'))
      return
    }
    if (isHTTP01.value) {
      const wildcardExtra = Object.values(form.target_flow.policy?.extra_domains || {})
        .flat()
        .some((domain) => String(domain || '').trim().startsWith('*.'))
      if (wildcardExtra) {
        ElMessage.warning(t('tasks.http01WildcardUnsupported'))
        return
      }
    }
    // 图形化控制模式下，保存前必须有一份与当前配置一致且成功的预览，
    // 避免把执行期才会暴露的分组错误（无站点、单站点超限等）带进任务。
    checkingPlan.value = true
    let fresh = false
    try {
      fresh = targetFlowRef.value ? await targetFlowRef.value.ensureFresh() : true
    } finally {
      checkingPlan.value = false
    }
    if (!fresh) {
      ElMessage.warning(t('tasks.betaPreviewRequired'))
      return
    }
  } else if (!domains.length) {
    ElMessage.warning(t('tasks.domainsRequired'))
    selectedNodeId.value = 'apply'
    return
  }
  await ensureDNSAccountForSave(domains)
  if (!isPrivateCA.value && !isTargetFlow.value && !form.dns_account_id && !form.dns_routes.length) {
    ElMessage.warning(t('tasks.dnsRequired'))
    selectedNodeId.value = 'apply'
    return
  }
  if (form.ca_mode === 'pool' && !form.ca_pool_id) {
    ElMessage.warning(t('tasks.caPoolRequired'))
    selectedNodeId.value = 'apply'
    return
  }
  if (form.ca_mode === 'single' && !form.ca) {
    ElMessage.warning(t('tasks.caRequired'))
    selectedNodeId.value = 'apply'
    return
  }
  if (
    form.no_key_storage &&
    !isTargetFlow.value &&
    !form.pipeline.some((node) => node.type === 'deploy' && node.enabled)
  ) {
    ElMessage.warning(t('tasks.noKeyStorageDeployRequired'))
    selectedNodeId.value = 'apply'
    return
  }
  for (const node of form.pipeline) {
    if (isTargetFlow.value) continue
    if (node.type !== 'deploy' || !node.enabled) continue
    const account = isLocalDeployNode(node)
      ? localDeployAccount(localDeployLabel.value)
      : deployAccounts.value.find((item) => item.id === node.config.deploy_account_id)
    if (!account) {
      ElMessage.warning(t('tasks.deployRequired'))
      selectedNodeId.value = node.id
      return
    }
    const fields = deployTypeDef(account.type)?.deploy_fields || []
    const config = node.config.deploy_config
    const missing = fields.find(
      (field) =>
        field.required &&
        fieldVisible(field, fields, config) &&
        !String(config?.[field.key] || field.default || '').trim()
    )
    if (missing) {
      ElMessage.warning(t('tasks.deployConfigRequired', { field: missing.label }))
      selectedNodeId.value = node.id
      return
    }
  }
  saving.value = true
  try {
    const payload = buildTaskPayload(form)
    const saved = await (editingId.value
      ? api.put(`/tasks/${editingId.value}`, payload)
      : api.post('/tasks', payload))
    if (saved === null) return
    // 只记录 API 保存成功的配置；取消、校验失败和接口报错都不会污染快照。
    // 编辑同样更新快照：它代表用户刚刚确认过的“上一次配置”。
    writeLastTaskConfig(form, reuseContext())
    ElMessage.success(t(editingId.value ? 'tasks.saved' : 'tasks.created'))
    dialogVisible.value = false
    emit('saved', form.enabled)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    saving.value = false
  }
}

defineExpose({ openCreate, openEdit })
</script>

<style scoped>
.form-help {
  font-size: 12px;
  color: #94a3b8;
  line-height: 1.6;
  margin-top: 6px;
}
.form-help.warn {
  color: #d97706;
}
.form-help.dns-auto-ok {
  color: #059669;
}
.dialog-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 18px;
  height: 32px;
  padding: 0px;
  border-bottom: 1px solid #eef2f8;
}
.dialog-head-main {
  flex: 1;
  min-width: 0;
}
.dialog-head-main .el-input {
  max-width: 520px;
}
.dialog-enable {
  display: flex;
  align-items: center;
  gap: 10px;
  flex: none;
  padding-top: 0;
}
.pipeline-editor {
  display: grid;
  grid-template-columns: 390px minmax(0, 1fr);
  gap: 18px;
  margin-top: 18px;
  min-height: 480px;
}
.pipeline-flow {
  background: #f8fafd;
  border: 1px solid #e8eef7;
  border-radius: 14px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  max-height: 560px;
}
.pipeline-flow-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 2px 4px 14px;
}
.pipeline-flow-title {
  font-size: 14px;
  font-weight: 600;
  color: #0f172a;
}
.pipeline-flow-sub {
  margin-top: 3px;
  font-size: 11px;
  color: #94a3b8;
}
.pipeline-list {
  overflow-y: auto;
  padding: 2px 4px 6px;
  overscroll-behavior: contain;
}
.pipeline-track {
  position: relative;
}
.pipeline-item {
  position: relative;
  /* 拖动过程中卡片会实时平移到目标位置，这里负责“让位”的补间动画。 */
  transition: transform 0.18s cubic-bezier(0.22, 0.8, 0.24, 1), opacity 0.18s ease;
}
.pipeline-track.is-dragging .pipeline-item {
  will-change: transform;
}
/* 松手提交顺序的这一帧直接落位，避免和 TransitionGroup 的 FLIP 叠加产生回弹。 */
.pipeline-track.is-settling .pipeline-item {
  transition: none !important;
}
/* 被拖走的卡片在目标空位显示为虚线占位，内容由跟随指针的 ghost 展示。 */
.pipeline-item.is-dragging {
  pointer-events: none;
}
.pipeline-item.is-dragging .pipeline-node {
  background: #f7faff;
  border: 1px dashed #b3c9f2;
  box-shadow: none;
}
.pipeline-item.is-dragging .pipeline-node > * {
  opacity: 0;
}
.pipeline-item.is-dragging .pipeline-connector {
  opacity: 0.4;
}
.pipeline-node {
  position: relative;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 11px 12px;
  background: #fff;
  border: 1px solid #e6ecf5;
  border-radius: 12px;
  cursor: pointer;
  transition: border-color 0.15s ease, box-shadow 0.15s ease, opacity 0.15s ease, background 0.15s ease;
}
.pipeline-node:hover {
  border-color: #bcd0f7;
}
.pipeline-node.active {
  border-color: #2563eb;
  box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.1);
}
.pipeline-node.muted {
  opacity: 0.68;
}
/* 箭头移动、删除节点时由 TransitionGroup 播放 FLIP 位移动画。 */
.pipeline-move,
.pipeline-enter-active,
.pipeline-leave-active {
  transition: transform 0.18s cubic-bezier(0.22, 0.8, 0.24, 1), opacity 0.18s ease;
}
.pipeline-enter-from,
.pipeline-leave-to {
  opacity: 0;
  transform: translateY(-6px);
}
.pipeline-leave-active {
  position: absolute;
  left: 0;
  right: 0;
}
/* 跟随指针的拖动副本。 */
.pipeline-node--ghost {
  position: fixed;
  top: 0;
  left: 0;
  z-index: 3000;
  box-sizing: border-box;
  margin: 0;
  opacity: 1 !important;
  background: #fff;
  border-color: #bcd0f7;
  box-shadow: 0 18px 38px rgba(15, 23, 42, 0.2), 0 4px 10px rgba(15, 23, 42, 0.08);
  pointer-events: none;
  cursor: grabbing;
  transition: none !important;
  will-change: transform;
  transform-origin: center;
}
:global(body.pipeline-dragging),
:global(body.pipeline-dragging *) {
  cursor: grabbing !important;
  user-select: none;
}
.drag-handle {
  flex: none;
  display: flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 30px;
  margin-left: -4px;
  color: #c3cede;
  cursor: grab;
  border-radius: 6px;
  touch-action: none;
  user-select: none;
}
.drag-handle:hover {
  color: #2563eb;
  background: #eef4ff;
}
.drag-handle:active {
  cursor: grabbing;
}
.pipeline-node-icon {
  width: 34px;
  height: 34px;
  border-radius: 10px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
  font-size: 17px;
}
.pipeline-node-icon.type-apply {
  background: #eef4ff;
  color: #2563eb;
}
.pipeline-node-icon.type-deploy {
  background: #ecfdf5;
  color: #059669;
}
.pipeline-node-icon.type-notify {
  background: #fff7ed;
  color: #ea580c;
}
.pipeline-node-main {
  flex: 1;
  min-width: 0;
}
.pipeline-node-title {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  font-weight: 600;
  color: #1e293b;
}
.pipeline-node-summary {
  margin-top: 4px;
  font-size: 11px;
  color: #94a3b8;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.pipeline-node-actions {
  display: flex;
  align-items: center;
  gap: 0;
  flex: none;
}
.pipeline-node-actions .el-switch {
  margin-right: 4px;
}
.pipeline-node-actions :deep(.el-button) {
  margin-left: 0;
  padding: 5px;
  min-height: 22px;
}
.pipeline-connector {
  height: 22px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 2px;
}
.pipeline-connector-line {
  width: 1px;
  height: 12px;
  background: #d8e2f1;
}
.pipeline-connector-dot {
  width: 4px;
  height: 4px;
  border-radius: 50%;
  background: #c3d2e8;
}
.pipeline-add {
  display: flex;
  justify-content: center;
  gap: 6px;
  padding-top: 14px;
}
.pipeline-config {
  border: 1px solid #e8eef7;
  border-radius: 14px;
  padding: 18px 20px;
  min-height: 480px;
  max-height: 560px;
  overflow-y: auto;
}
.config-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 16px;
}
.config-head-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 15px;
  font-weight: 600;
  color: #0f172a;
}
.config-type-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
}
.config-type-dot.type-apply {
  background: #2563eb;
}
.config-type-dot.type-deploy {
  background: #059669;
}
.config-type-dot.type-notify {
  background: #ea580c;
}
.config-form :deep(.el-form-item) {
  margin-bottom: 18px;
}
.config-tip {
  margin-top: 4px;
  padding: 10px 12px;
  border-radius: 10px;
  background: #f7f9fd;
  color: #64748b;
  font-size: 12px;
  line-height: 1.7;
}
.config-danger {
  margin-top: 8px;
  padding-top: 10px;
  border-top: 1px dashed #eef2f8;
}
.node-verify-check {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin-top: 6px;
  font-size: 12px;
  word-break: break-word;
}
@media (max-width: 900px) {
  .pipeline-editor {
    grid-template-columns: 1fr;
    min-height: 0;
  }
  .pipeline-flow,
  .pipeline-config {
    max-height: none;
  }
}
@media (prefers-reduced-motion: reduce) {
  .pipeline-move,
  .pipeline-enter-active,
  .pipeline-leave-active,
  .pipeline-item {
    transition-duration: 0.01ms !important;
  }
  .pipeline-node--ghost {
    transition: none !important;
  }
}
.flow-mode-bar {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  padding: 0;
  margin: 0;
  border-bottom: 1px solid var(--kp-border);
}
/* Element Plus 2.14 用 outline 画单选按钮边框，outline 画在盒子外侧，
   会和输入框（inset 边框）、画布（普通 border）的可见边缘错开 1px。
   把 outline 收进盒子 1px，让三段内容的左边框落在同一条线上。 */
.flow-mode-bar :deep(.el-radio-button__inner) {
  outline-offset: -1px;
}
.last-config-hint {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-left: auto;
  font-size: 12px;
  color: #64748b;
}
.last-config-hint .el-button {
  font-size: 12px;
}
/* Beta 编辑器：左侧为目标/站点/分组主工作区，右侧固定签发与通知设置。 */
.beta-editor {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 360px;
  gap: 16px;
  align-items: start;
  margin: 0;
}
.beta-main {
  min-width: 0;
}
.beta-side {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}
.beta-side-head {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 2px 2px 0;
}
.beta-side-step {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  flex: none;
  border: 1px solid #d7dfec;
  background: #f8fafc;
  font-size: 11px;
  font-weight: 700;
  color: #64748b;
}
.beta-side-title {
  font-size: 14px;
  font-weight: 700;
  color: #0f172a;
  line-height: 1.3;
}
.beta-side-sub {
  margin-top: 3px;
  font-size: 12px;
  color: #64748b;
  line-height: 1.5;
}
.beta-settings {
  border: 1px solid var(--kp-border);
  border-radius: 12px;
  padding: 14px 16px;
  background: #fff;
}
.beta-settings-title {
  font-size: 14px;
  font-weight: 700;
  color: #0f172a;
  margin-bottom: 12px;
}
/* 侧栏宽度有限，双列表单改为单列，避免控件被挤成窄条。 */
.beta-side .grid-2 {
  grid-template-columns: 1fr;
}
.beta-side .config-form :deep(.el-form-item) {
  margin-bottom: 14px;
}
.beta-empty {
  padding: 14px 0;
  text-align: center;
  color: #94a3b8;
  font-size: 13px;
}
/* 任务编辑器固定为工作区全屏：左侧让出固定侧栏，顶部不再保留顶栏。 */
:global(.el-overlay.task-pipeline-modal) {
  left: var(--kp-sidebar-w);
  top: 0;
  right: 0;
  bottom: 0;
  overflow: hidden;
}
/* 内部定位层必须改为绝对定位，否则 fixed 仍会以浏览器视口为参照。 */
:global(.el-overlay.task-pipeline-modal .el-overlay-dialog) {
  position: absolute;
  inset: 0;
  overflow: hidden;
}
@media (max-width: 860px) {
  :global(.el-overlay.task-pipeline-modal) {
    left: 0;
  }
}

/* 弹窗本身改成上中下三段式，标题栏和底部按钮固定，只有编辑器滚动。 */
:global(.el-dialog.task-pipeline-dialog.is-fullscreen) {
  width: 100% !important;
  max-width: none;
  height: 100%;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  border-left: 1px solid var(--kp-border);
  box-shadow: none;
}
:global(.el-dialog.task-pipeline-dialog.is-fullscreen .el-dialog__header) {
  flex: none;
  display: flex;
  align-items: center;
  height: var(--kp-topbar-h);
  margin: 0;
  padding: 0 52px 0 20px;
  border-bottom: 1px solid var(--kp-border);
  box-sizing: border-box;
}
/* 关闭按钮的定位参照是 .el-dialog，按标题栏高度做垂直居中。 */
:global(.el-dialog.task-pipeline-dialog.is-fullscreen .el-dialog__headerbtn) {
  top: calc((var(--kp-topbar-h) - 48px) / 2);
}
:global(.el-dialog.task-pipeline-dialog.is-fullscreen .el-dialog__body) {
  flex: 1 1 auto;
  min-height: 0;
  max-height: none;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  padding: 0 20px;
}
:global(.el-dialog.task-pipeline-dialog.is-fullscreen .el-dialog__footer) {
  flex: none;
  padding: 12px 20px;
  border-top: 1px solid var(--kp-border);
  background: #fff;
}

/* 标题区与模式切换条固定在主体顶部，不随编辑器滚动。 */
:global(.task-pipeline-dialog.is-fullscreen .dialog-head),
:global(.task-pipeline-dialog.is-fullscreen .flow-mode-bar) {
  flex: none;
}
:global(.task-pipeline-dialog.is-fullscreen .beta-editor),
:global(.task-pipeline-dialog.is-fullscreen .pipeline-editor) {
  flex: 1 1 auto;
  min-height: 0;
  margin-top: 0;
}

/* 宽屏：左编辑区与右侧设置各自滚动，流程条在左列内吸顶。 */
@media (min-width: 1441px) {
  :global(.task-pipeline-dialog.is-fullscreen .beta-editor) {
    grid-template-rows: minmax(0, 1fr);
    grid-template-columns: minmax(0, 1fr) clamp(360px, 22vw, 420px);
    align-items: stretch;
    overflow: hidden;
  }
  :global(.task-pipeline-dialog.is-fullscreen .beta-main),
  :global(.task-pipeline-dialog.is-fullscreen .beta-side) {
    min-height: 0;
    overflow-y: auto;
    overscroll-behavior: contain;
    padding-right: 4px;
  }
}

/* 窄屏：两列改单列，只保留编辑器外层一个滚动容器。 */
@media (max-width: 1440px) {
  :global(.task-pipeline-dialog.is-fullscreen .beta-editor) {
    grid-template-columns: 1fr;
    overflow-y: auto;
    overscroll-behavior: contain;
    padding-right: 4px;
  }
  :global(.task-pipeline-dialog.is-fullscreen .beta-main),
  :global(.task-pipeline-dialog.is-fullscreen .beta-side) {
    min-height: auto;
    overflow: visible;
  }
  .beta-side {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    align-items: start;
  }
  .beta-side-head {
    grid-column: 1 / -1;
  }
  .beta-side .grid-2 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

/* 全屏时取消证书组的内层高度限制，交给列级滚动统一处理。 */
:global(.task-pipeline-dialog.is-fullscreen .tf-groups) {
  max-height: none;
}

/* 普通流程同样撑满工作区。 */
:global(.task-pipeline-dialog.is-fullscreen .pipeline-editor) {
  min-height: 0;
  overflow: hidden;
}
:global(.task-pipeline-dialog.is-fullscreen .pipeline-flow) {
  max-height: none;
  min-height: 0;
}
:global(.task-pipeline-dialog.is-fullscreen .pipeline-list) {
  flex: 1 1 auto;
  min-height: 0;
}
:global(.task-pipeline-dialog.is-fullscreen .pipeline-config) {
  max-height: none;
  min-height: 0;
  overflow-y: auto;
}
.http01-settings {
  width: 100%;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.http01-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}
.http01-row-main {
  min-width: 0;
}
.http01-row .form-help {
  margin-top: 2px;
}

@media (max-width: 760px) {
  .http01-row {
    align-items: flex-start;
  }
  .beta-editor {
    gap: 12px;
  }
  .beta-side {
    grid-template-columns: 1fr;
  }
  .beta-side .grid-2 {
    grid-template-columns: 1fr;
  }
}
</style>
