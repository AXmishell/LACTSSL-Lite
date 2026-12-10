<template>
  <div>
    <div class="page-head">
      <div>
        <h1>{{ t('settings.title') }}</h1>
      </div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="loading" @click="reload" />
      </div>
    </div>

    <SettingsCard :title="t('settings.sessionSecurityTitle')" :sub="t('settings.sessionSecuritySub')">
      <SettingRow :title="t('settings.sessionModeLabel')">
        <div>
          <el-radio-group v-model="sessionPolicy.mode" :aria-label="t('settings.sessionModeLabel')">
            <el-radio value="multi">{{ t('settings.sessionModeMulti') }}</el-radio>
            <el-radio value="single">{{ t('settings.sessionModeSingle') }}</el-radio>
          </el-radio-group>
          <div v-if="sessionPolicy.mode === 'single'" class="form-help">
            {{ t('settings.sessionModeSingleHint') }}
          </div>
        </div>
      </SettingRow>

      <SettingRow :title="t('settings.ipPolicyLabel')" stacked>
        <el-radio-group
          v-model="sessionPolicy.ip_policy"
          :aria-label="t('settings.ipPolicyLabel')"
          style="display: flex; flex-direction: column; align-items: flex-start; gap: 8px"
        >
          <div>
            <el-radio value="off">{{ t('settings.ipPolicyOff') }}</el-radio>
          </div>
          <div>
            <el-radio value="strict">{{ t('settings.ipPolicyStrict') }}</el-radio>
            <div class="form-help" style="margin-top: 0">{{ t('settings.ipPolicyStrictHint') }}</div>
          </div>
          <div>
            <el-radio value="guarded">{{ t('settings.ipPolicyGuarded') }}</el-radio>
            <div class="form-help" style="margin-top: 0">{{ t('settings.ipPolicyGuardedHint') }}</div>
          </div>
        </el-radio-group>
      </SettingRow>

      <SettingRow
        v-if="sessionPolicy.ip_policy === 'guarded'"
        :title="t('settings.ipWindowLabel')"
        :hint="t('settings.ipWindowHint')"
      >
        <el-input-number
          v-model="sessionPolicy.ip_window_seconds"
          :min="30"
          :max="86400"
          :step="30"
          style="width: 180px"
        />
      </SettingRow>

      <SettingRow
        v-if="sessionPolicy.ip_policy !== 'off'"
        :title="t('settings.ipv6PrefixLabel')"
        :hint="t('settings.ipv6PrefixHint')"
      >
        <el-input-number v-model="sessionPolicy.ipv6_prefix" :min="32" :max="128" :step="1" style="width: 180px" />
      </SettingRow>

      <SettingRow
        :title="t('settings.clientIPLabel')"
        :hint="t('settings.clientIPSourceLabel') + ': ' + clientIPSourceText"
      >
        <span class="mono">{{ settings?.client_ip || t('common.none') }}</span>
      </SettingRow>

      <el-alert
        v-if="sessionPolicy.ip_policy !== 'off' && !settings?.client_ip"
        :title="t('settings.clientIPMissing')"
        type="warning"
        :closable="false"
        show-icon
      />
      <el-alert
        v-if="sessionPolicy.ip_policy === 'strict' || sessionPolicy.ip_policy === 'guarded'"
        :title="t('settings.ipPolicyWarning')"
        type="warning"
        :closable="false"
        show-icon
      />

      <template #footer>
        <el-button type="primary" :loading="savingSessionPolicy" @click="saveSessionPolicy">
          {{ t('settings.sessionPolicySave') }}
        </el-button>
      </template>
    </SettingsCard>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import SettingsCard from '../../components/settings/SettingsCard.vue'
import SettingRow from '../../components/settings/SettingRow.vue'
import { api } from '../../api'
import { loadSettings } from '../../store'
import { apiErrorMessage } from '../../utils'
import type { Settings as AppSettings } from '../../types'

const { t } = useI18n()

const settings = ref<AppSettings | null>(null)
const loading = ref(false)
const savingSessionPolicy = ref(false)

const sessionPolicy = reactive({
  mode: 'multi' as 'multi' | 'single',
  ip_policy: 'off' as 'off' | 'strict' | 'guarded',
  ip_window_seconds: 300,
  ipv6_prefix: 64
})

// 客户端 IP 来源由反向代理请求头决定，这里只做展示映射。
const clientIPSourceText = computed(() => {
  const source = (settings.value?.client_ip_source || '').trim()
  switch (source.toLowerCase()) {
    case 'remote':
      return t('settings.clientIPSourceRemote')
    case 'x-forwarded-for':
      return t('settings.clientIPSourceXForwardedFor')
    case 'x-real-ip':
      return t('settings.clientIPSourceXRealIP')
    default:
      return source || t('settings.clientIPSourceUnknown')
  }
})

function applySettings(data: AppSettings): void {
  settings.value = data

  const session = data.session_policy
  sessionPolicy.mode = session?.mode === 'single' ? 'single' : 'multi'
  sessionPolicy.ip_policy = session?.ip_policy === 'strict' || session?.ip_policy === 'guarded' ? session.ip_policy : 'off'
  sessionPolicy.ip_window_seconds = session?.ip_window_seconds || 300
  sessionPolicy.ipv6_prefix = session?.ipv6_prefix || 64
}

async function load(force: boolean): Promise<void> {
  loading.value = true
  try {
    applySettings(await loadSettings(force))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

function reload(): void {
  void load(true)
}

async function saveSessionPolicy(): Promise<void> {
  savingSessionPolicy.value = true
  try {
    await api.put('/settings', { session_policy: { ...sessionPolicy } })
    ElMessage.success(t('settings.sessionPolicySaved'))
    applySettings(await loadSettings(true))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    savingSessionPolicy.value = false
  }
}

onMounted(() => {
  void load(false)
})
</script>
