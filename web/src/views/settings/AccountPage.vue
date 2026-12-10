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

    <SettingsCard :title="t('settings.loginAccount')" :sub="t('settings.loginAccountSub')">
      <SettingRow
        :title="user?.email ?? ''"
        :hint="t('settings.adminCreated', { date: formatDate(user?.created_at, false) })"
      >
        <div class="flex gap-10 wrap">
          <el-button @click="openEmailDialog">{{ t('settings.changeEmail') }}</el-button>
          <el-button @click="openPasswordDialog">{{ t('settings.changePassword') }}</el-button>
        </div>
      </SettingRow>

      <SettingRow :title="t('settings.totp')" :hint="t('settings.totpSub')">
        <div class="flex gap-10">
          <span class="tag-soft" :class="user?.totp_enabled ? 'tag-green' : 'tag-gray'">
            {{ user?.totp_enabled ? t('settings.enabled') : t('settings.disabled') }}
          </span>
          <el-button v-if="!user?.totp_enabled" type="primary" plain @click="startTOTP">{{ t('settings.enable') }}</el-button>
          <el-button v-else type="danger" plain @click="openDisableTOTP">{{ t('settings.disable') }}</el-button>
        </div>
      </SettingRow>

      <SettingRow :title="t('settings.passkeys')" :hint="t('settings.passkeysSub')">
        <div class="flex gap-10 wrap" style="align-items: center">
          <span class="tag-soft" :class="passkeys.length ? 'tag-green' : 'tag-gray'">
            {{ passkeys.length ? t('settings.passkeyCount', { count: passkeys.length }) : t('settings.disabled') }}
          </span>
          <el-button type="primary" plain :disabled="!passkeyUsable" @click="openPasskeyDialog">
            {{ t('settings.addPasskey') }}
          </el-button>
        </div>
      </SettingRow>

      <div v-if="passkeys.length" class="passkey-list">
        <div v-for="item in passkeys" :key="item.id" class="passkey-item">
          <div style="min-width: 0">
            <div class="passkey-name">{{ item.name }}</div>
            <div class="muted" style="margin-top: 4px; font-size: 12px">
              {{ t('settings.passkeyCreated', { date: formatDate(item.created_at, false) }) }}
              <template v-if="item.last_used_at">
                · {{ t('settings.passkeyLastUsed', { date: formatDate(item.last_used_at, false) }) }}
              </template>
            </div>
          </div>
          <el-button text type="danger" @click="openDeletePasskey(item)">{{ t('common.delete') }}</el-button>
        </div>
      </div>
      <el-alert
        v-if="passkeysError"
        :title="passkeysError"
        type="error"
        :closable="false"
        show-icon
      />
      <div v-if="!passkeyUsable" class="form-help">{{ t('settings.passkeyUnavailable') }}</div>
    </SettingsCard>

    <!-- 修改邮箱 -->
    <el-dialog v-model="emailVisible" :title="t('settings.changeEmailTitle')" width="440px">
      <el-form label-position="top">
        <el-form-item :label="t('settings.newEmail')">
          <el-input v-model="emailForm.email" placeholder="name@example.com" />
        </el-form-item>
        <ReauthFields
          v-model:password="emailForm.password"
        />
      </el-form>
      <template #footer>
        <el-button @click="emailVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button type="primary" :loading="savingAccount" @click="saveEmail">{{ t('settings.save') }}</el-button>
      </template>
    </el-dialog>

    <!-- 修改密码 -->
    <el-dialog v-model="passwordVisible" :title="t('settings.changePasswordTitle')" width="440px">
      <el-form label-position="top">
        <ReauthFields
          v-model:password="passwordForm.password"
        />
        <el-form-item :label="t('settings.newPassword')">
          <el-input v-model="passwordForm.new_password" type="password" show-password :placeholder="t('settings.passwordMinPlaceholder')" />
        </el-form-item>
        <el-form-item :label="t('settings.confirmNewPassword')">
          <el-input v-model="passwordForm.confirm" type="password" show-password />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="passwordVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button type="primary" :loading="savingAccount" @click="savePassword">{{ t('settings.save') }}</el-button>
      </template>
    </el-dialog>

    <!-- 启用 TOTP -->
    <el-dialog v-model="totpVisible" :title="t('settings.enableTotpTitle')" width="460px" @closed="totpSetup = null">
      <div v-loading="totpLoading">
        <p class="muted" style="margin-top: 0">{{ t('settings.totpDesc') }}</p>
        <el-form label-position="top">
          <ReauthFields
            v-model:password="totpReauth.password"
          />
        </el-form>
        <template v-if="totpSetup">
          <div style="text-align: center; padding: 8px 0 16px">
            <img v-if="totpQr" :src="totpQr" alt="TOTP QR" style="width: 190px; height: 190px; border-radius: 12px; border: 1px solid #eef1f6" />
          </div>
          <div class="totp-secret">
            <span class="mono">{{ totpSetup?.secret }}</span>
            <el-button text type="primary" size="small" @click="copySecret">{{ t('settings.copy') }}</el-button>
          </div>
          <el-form label-position="top" style="margin-top: 18px">
            <el-form-item :label="t('settings.totpCodeLabel')">
              <el-input v-model="totpCode" maxlength="6" :placeholder="t('settings.totpCodePlaceholder')" @keyup.enter="enableTOTP" />
            </el-form-item>
          </el-form>
        </template>
        <div v-else class="form-help">{{ t('settings.totpLoadHint') }}</div>
      </div>
      <template #footer>
        <el-button @click="totpVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button v-if="!totpSetup" type="primary" :loading="totpLoading" @click="loadTOTPSecret">{{ t('settings.totpLoadSecret') }}</el-button>
        <el-button v-else type="primary" :loading="savingAccount" @click="enableTOTP">{{ t('settings.confirmEnable') }}</el-button>
      </template>
    </el-dialog>

    <!-- 关闭 TOTP -->
    <el-dialog v-model="disableVisible" :title="t('settings.disableTotpTitle')" width="420px">
      <el-form label-position="top">
        <ReauthFields
          v-model:password="totpDisableForm.password"
          v-model:totp="totpDisableForm.totp"
          :totp-enabled="!!user?.totp_enabled"
          allow-totp
        />
      </el-form>
      <template #footer>
        <el-button @click="disableVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button type="danger" :loading="savingAccount" @click="disableTOTP">{{ t('settings.confirmDisable') }}</el-button>
      </template>
    </el-dialog>

    <!-- 添加通行密钥 -->
    <el-dialog v-model="passkeyVisible" :title="t('settings.addPasskeyTitle')" width="460px">
      <p class="muted" style="margin-top: 0">{{ t('settings.addPasskeyDesc') }}</p>
      <el-form label-position="top">
        <el-form-item :label="t('settings.passkeyName')">
          <el-input v-model="passkeyForm.name" maxlength="64" :placeholder="t('settings.passkeyNamePlaceholder')" />
        </el-form-item>
        <ReauthFields
          v-model:password="passkeyReauth.password"
        />
      </el-form>
      <template #footer>
        <el-button @click="passkeyVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button type="primary" :loading="passkeyLoading" @click="addPasskey">{{ t('settings.addPasskey') }}</el-button>
      </template>
    </el-dialog>

    <!-- 删除通行密钥 -->
    <el-dialog v-model="passkeyDeleteVisible" :title="t('settings.deletePasskeyTitle')" width="420px">
      <p class="muted" style="margin-top: 0">
        {{ t('settings.deletePasskeyDesc', { name: passkeyDeleteTarget?.name || '' }) }}
      </p>
      <el-form label-position="top">
        <ReauthFields
          v-model:password="passkeyReauth.password"
          v-model:totp="passkeyReauth.totp"
          :totp-enabled="!!user?.totp_enabled"
          allow-totp
        />
      </el-form>
      <template #footer>
        <el-button @click="passkeyDeleteVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button type="danger" :loading="passkeyLoading" @click="deletePasskey">{{ t('common.delete') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import QRCode from 'qrcode'
import ReauthFields from '../../components/ReauthFields.vue'
import SettingsCard from '../../components/settings/SettingsCard.vue'
import SettingRow from '../../components/settings/SettingRow.vue'
import { api, copyText, errorText } from '../../api'
import { isPasskeyCancelled, passkeySecureContext, passkeySupported, registerPasskey } from '../../passkeys'
import { loadSettings, loadUser, logout, state } from '../../store'
import { apiErrorMessage, formatDate } from '../../utils'
import type { AuthResult, PasskeyInfo, TOTPSetup } from '../../types'

const { t } = useI18n()
const router = useRouter()

const loading = ref(false)
const user = computed(() => state.user)
const passkeys = ref<PasskeyInfo[]>([])
const passkeysError = ref('')
const passkeyLoading = ref(false)
const passkeyUsable = computed(() => passkeySupported() && passkeySecureContext())

const savingAccount = ref(false)

const emailVisible = ref(false)
const emailForm = reactive({ email: '', password: '' })
const passwordVisible = ref(false)
const passwordForm = reactive({ new_password: '', confirm: '', password: '' })

const totpVisible = ref(false)
const totpLoading = ref(false)
const totpSetup = ref<TOTPSetup | null>(null)
const totpQr = ref('')
const totpCode = ref('')
const totpReauth = reactive({ password: '' })
const disableVisible = ref(false)
const totpDisableForm = reactive({ password: '', totp: '' })

const passkeyVisible = ref(false)
const passkeyForm = reactive({ name: '' })
const passkeyDeleteVisible = ref(false)
const passkeyDeleteTarget = ref<PasskeyInfo | null>(null)
const passkeyReauth = reactive({ password: '', totp: '' })

async function loadPasskeys(): Promise<void> {
  try {
    passkeys.value = await api.get<PasskeyInfo[]>('/auth/passkeys')
    passkeysError.value = ''
  } catch (error: unknown) {
    passkeys.value = []
    passkeysError.value = apiErrorMessage(error, t('common.loadFailed'))
    ElMessage.error(passkeysError.value)
    console.warn('failed to load passkeys', error)
  }
}

async function reload(): Promise<void> {
  loading.value = true
  try {
    await Promise.all([loadUser(true), loadPasskeys()])
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  void reload()
})

function openEmailDialog(): void {
  emailForm.email = ''
  emailForm.password = ''
  emailVisible.value = true
}

// 修改邮箱、密码、TOTP 与新增通行密钥只校验当前密码，TOTP 仅用于登录。
function validReauth(form: { password: string }): boolean {
  if (!form.password) {
    ElMessage.warning(t('settings.reauthPasswordRequired'))
    return false
  }
  return true
}

// 关闭 TOTP 与删除通行密钥允许输入密码或动态验证码，任一正确即可。
function validCredential(form: { password: string; totp: string }): boolean {
  if (form.password) return true
  if (user.value?.totp_enabled && /^\d{6}$/.test(form.totp.trim())) return true
  ElMessage.warning(t('settings.reauthCredentialRequired'))
  return false
}

async function saveEmail(): Promise<void> {
  if (!emailForm.email) {
    ElMessage.warning(t('settings.emailRequired'))
    return
  }
  if (!validReauth(emailForm)) return
  savingAccount.value = true
  try {
    const data = await api.post<AuthResult>('/auth/change-email', {
      email: emailForm.email,
      password: emailForm.password
    })
    state.user = data.user
    emailVisible.value = false
    ElMessage.success(t('settings.emailUpdated'))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    savingAccount.value = false
  }
}

function openPasswordDialog(): void {
  passwordForm.new_password = ''
  passwordForm.confirm = ''
  passwordForm.password = ''
  passwordVisible.value = true
}

async function savePassword(): Promise<void> {
  if (!validReauth(passwordForm)) return
  if ((passwordForm.new_password || '').length < 8) {
    ElMessage.warning(t('settings.passwordMin'))
    return
  }
  if (passwordForm.new_password !== passwordForm.confirm) {
    ElMessage.warning(t('settings.passwordMismatch'))
    return
  }
  savingAccount.value = true
  try {
    await api.post('/auth/change-password', {
      new_password: passwordForm.new_password,
      password: passwordForm.password
    })
    passwordVisible.value = false
    // 服务端已使全部会话失效并清除 Cookie，本机也回到登录页重新认证。
    logout()
    ElMessage.success(t('settings.passwordUpdated'))
    await router.replace('/login')
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    savingAccount.value = false
  }
}

function openPasskeyDialog(): void {
  passkeyForm.name = ''
  passkeyReauth.password = ''
  passkeyReauth.totp = ''
  passkeyVisible.value = true
}

async function addPasskey(): Promise<void> {
  if (!passkeyUsable.value) {
    ElMessage.warning(t('settings.passkeyUnavailable'))
    return
  }
  if (!validReauth(passkeyReauth)) return
  passkeyLoading.value = true
  try {
    await registerPasskey(passkeyForm.name.trim(), {
      password: passkeyReauth.password
    })
    passkeyVisible.value = false
    await Promise.all([loadPasskeys(), loadSettings(true), loadUser(true)])
    ElMessage.success(t('settings.passkeyAdded'))
  } catch (error: unknown) {
    ElMessage.error(isPasskeyCancelled(error) ? t('settings.passkeyCancelled') : errorText(error))
  } finally {
    passkeyLoading.value = false
  }
}

function openDeletePasskey(item: PasskeyInfo): void {
  passkeyDeleteTarget.value = item
  passkeyReauth.password = ''
  passkeyReauth.totp = ''
  passkeyDeleteVisible.value = true
}

async function deletePasskey(): Promise<void> {
  const item = passkeyDeleteTarget.value
  if (!item) return
  if (!validCredential(passkeyReauth)) return
  passkeyLoading.value = true
  try {
    await api.post(`/auth/passkeys/${item.id}/delete`, {
      password: passkeyReauth.password,
      totp: passkeyReauth.totp
    })
    passkeyDeleteVisible.value = false
    passkeyDeleteTarget.value = null
    await Promise.all([loadPasskeys(), loadSettings(true)])
    ElMessage.success(t('settings.passkeyDeleted'))
  } catch (error: unknown) {
    ElMessage.error(errorText(error))
  } finally {
    passkeyLoading.value = false
  }
}

async function startTOTP(): Promise<void> {
  totpVisible.value = true
  totpSetup.value = null
  totpQr.value = ''
  totpCode.value = ''
  totpReauth.password = ''
}

async function loadTOTPSecret(): Promise<void> {
  if (!validReauth(totpReauth)) return
  totpLoading.value = true
  try {
    const data = await api.post<TOTPSetup>('/auth/totp/setup', {
      password: totpReauth.password
    })
    totpSetup.value = data
    totpQr.value = await QRCode.toDataURL(data.url, { width: 380, margin: 1, color: { dark: '#0f172a', light: '#ffffff' } })
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    totpLoading.value = false
  }
}

async function enableTOTP(): Promise<void> {
  if (!/^\d{6}$/.test(totpCode.value)) {
    ElMessage.warning(t('settings.totpCodeInvalid'))
    return
  }
  if (!validReauth(totpReauth)) return
  savingAccount.value = true
  try {
    await api.post('/auth/totp/enable', {
      code: totpCode.value,
      password: totpReauth.password
    })
    await loadUser(true)
    totpVisible.value = false
    ElMessage.success(t('settings.totpEnabled'))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    savingAccount.value = false
  }
}

function openDisableTOTP(): void {
  totpDisableForm.password = ''
  totpDisableForm.totp = ''
  disableVisible.value = true
}

async function disableTOTP(): Promise<void> {
  if (!validCredential(totpDisableForm)) return
  savingAccount.value = true
  try {
    await api.post('/auth/totp/disable', {
      password: totpDisableForm.password,
      totp: totpDisableForm.totp
    })
    await loadUser(true)
    disableVisible.value = false
    ElMessage.success(t('settings.totpDisabled'))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    savingAccount.value = false
  }
}

async function copySecret(): Promise<void> {
  const ok = await copyText(totpSetup.value?.secret || '')
  if (ok) ElMessage.success(t('settings.secretCopied'))
}
</script>

<style scoped>
.passkey-list {
  display: grid;
  gap: 8px;
  padding: 6px 2px 14px;
  border-bottom: 1px dashed #eef1f6;
}

.passkey-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 10px 12px;
  border: 1px solid #eef1f6;
  border-radius: 10px;
  background: #fbfcfe;
}

.passkey-name {
  font-weight: 600;
  font-size: 13px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.totp-secret {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  background: #f8fafc;
  border-radius: 10px;
  padding: 10px 14px;
  font-size: 13px;
}
</style>
