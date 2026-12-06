<template>
  <div class="page-size-select">
    <el-input
      ref="inputRef"
      :model-value="draft"
      class="page-size-select__control"
      size="small"
      inputmode="numeric"
      :disabled="disabled"
      :aria-label="t('common.pageSize')"
      @input="onInput"
      @focus="onFocus"
      @blur="commitDraft"
      @keyup.enter="commitDraft"
      @keyup.esc="restore"
    >
      <template #suffix>
        <span class="page-size-select__suffix">
          <span class="page-size-select__unit">{{ t('common.perPage') }}</span>
          <el-dropdown
            trigger="click"
            placement="bottom-end"
            :disabled="disabled"
            @command="onPreset"
          >
            <span
              class="page-size-select__trigger"
              :class="{ 'is-disabled': disabled }"
              role="button"
              :aria-label="t('common.pageSize')"
            >
              <el-icon><ArrowDown /></el-icon>
            </span>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item v-for="size in mergedOptions" :key="size" :command="size">
                  {{ size }} {{ t('common.perPage') }}
                </el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </span>
      </template>
    </el-input>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ArrowDown } from '@element-plus/icons-vue'
import type { InputInstance } from 'element-plus'
import { PAGE_SIZE_OPTIONS } from '../pageSize'

const props = withDefaults(
  defineProps<{
    modelValue: number
    min?: number
    max?: number
    options?: number[]
    disabled?: boolean
  }>(),
  {
    min: 1,
    // 默认不设上限；需要局部分页上限的调用方（如插件表）显式传 max。
    max: Number.POSITIVE_INFINITY,
    options: () => PAGE_SIZE_OPTIONS,
    disabled: false
  }
)

const emit = defineEmits<{
  'update:modelValue': [value: number]
  change: [value: number]
}>()

const { t } = useI18n()
const inputRef = ref<InputInstance>()
const draft = ref(String(props.modelValue))
// 记录最近一次提交（或外部同步）的值，避免 blur 与预设点击在同一轮里重复 emit。
let lastCommitted = props.modelValue

watch(
  () => props.modelValue,
  (value) => {
    draft.value = String(value)
    lastCommitted = value
  }
)

// 只展示不超过 max 的预设；当前自定义值不在预设中时也纳入，避免显示空白。
const mergedOptions = computed(() => {
  const list = props.options.filter((size) => size <= props.max)
  if (!list.includes(props.modelValue)) list.push(props.modelValue)
  return [...new Set(list)].sort((left, right) => left - right)
})

function clamp(value: number): number {
  if (!Number.isFinite(value)) return props.modelValue
  return Math.min(props.max, Math.max(props.min, Math.floor(value)))
}

function commit(value: number): void {
  const size = clamp(value)
  draft.value = String(size)
  if (size === props.modelValue || size === lastCommitted) return
  lastCommitted = size
  emit('update:modelValue', size)
  emit('change', size)
}

function commitDraft(): void {
  const value = Number.parseInt(draft.value, 10)
  if (!Number.isFinite(value)) {
    draft.value = String(props.modelValue)
    return
  }
  commit(value)
}

function onInput(value: string): void {
  draft.value = value.replace(/\D/g, '')
}

function onFocus(): void {
  inputRef.value?.select()
}

function onPreset(command: string | number | object): void {
  const size = Number(command)
  if (Number.isFinite(size)) commit(size)
}

function restore(): void {
  draft.value = String(props.modelValue)
}
</script>

<style scoped>
.page-size-select {
  display: inline-flex;
  align-items: center;
}

/* 宽度跟随内容收缩，不再保留固定 140px 的空白。 */
.page-size-select__control {
  width: auto;
}

/* 收紧左右内边距，整体更紧凑。 */
.page-size-select__control :deep(.el-input__wrapper) {
  padding: 1px 4px;
}

/* 数字输入区固定 40px、移除外边距并右对齐。 */
.page-size-select__control :deep(.el-input__inner) {
  flex: 0 0 40px;
  width: 40px;
  margin: 0;
  text-align: right;
}

.page-size-select__suffix {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  min-width: 0;
}

.page-size-select__unit {
  max-width: 64px;
  overflow: hidden;
  font-size: 12px;
  color: var(--el-text-color-secondary);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.page-size-select__trigger {
  display: inline-flex;
  flex-shrink: 0;
  align-items: center;
  justify-content: center;
  padding: 0 2px;
  color: var(--el-text-color-secondary);
  cursor: pointer;
  transition: color var(--el-transition-duration);
}

.page-size-select__trigger:hover {
  color: var(--el-color-primary);
}

.page-size-select__trigger.is-disabled {
  color: var(--el-text-color-disabled);
  cursor: not-allowed;
}

.page-size-select__trigger .el-icon {
  font-size: 12px;
}
</style>
