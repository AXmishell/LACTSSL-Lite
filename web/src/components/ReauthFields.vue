<template>
  <el-form-item :label="t('settings.reauthPasswordLabel')">
    <el-input
      v-model="passwordValue"
      type="password"
      show-password
      autocomplete="current-password"
      :placeholder="t('settings.reauthPasswordPlaceholder')"
    />
  </el-form-item>
  <el-form-item v-if="allowTotp && totpEnabled" :label="t('settings.reauthTotpLabel')">
    <el-input
      v-model="totpValue"
      maxlength="6"
      inputmode="numeric"
      autocomplete="one-time-code"
      :placeholder="t('settings.reauthTotpPlaceholder')"
    />
    <div class="form-help">{{ t('settings.reauthEitherHint') }}</div>
  </el-form-item>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

const props = defineProps<{
  password: string
  totp?: string
  totpEnabled?: boolean
  /** allowTotp 为 true 时，启用两步验证后额外展示动态验证码输入框。 */
  allowTotp?: boolean
}>()

const emit = defineEmits<{
  'update:password': [value: string]
  'update:totp': [value: string]
}>()

const passwordValue = computed({
  get: () => props.password,
  set: (value: string) => emit('update:password', value)
})
const totpValue = computed({
  get: () => props.totp ?? '',
  set: (value: string) => emit('update:totp', value)
})

const { t } = useI18n()
</script>
