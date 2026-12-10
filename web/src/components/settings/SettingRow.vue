<template>
  <div class="sc-row" :class="{ 'sc-row--stacked': stacked }">
    <div class="sc-row__label">
      <div class="sc-row__title">{{ title }}</div>
      <div v-if="hint" class="sc-row__hint">{{ hint }}</div>
    </div>
    <div class="sc-row__control">
      <slot />
    </div>
  </div>
</template>

<script setup lang="ts">
withDefaults(
  defineProps<{
    title: string
    hint?: string
    stacked?: boolean
  }>(),
  {
    hint: '',
    stacked: false
  }
)
</script>

<style scoped>
.sc-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 24px;
  padding: 14px 0;
}

/* 相邻行之间用顶边虚线分隔，不依赖 :first-of-type / :last-child */
.sc-row + .sc-row {
  border-top: 1px dashed #eef1f6;
}

.sc-row--stacked {
  grid-template-columns: minmax(0, 1fr);
  align-items: start;
  gap: 10px;
}

.sc-row__label {
  min-width: 0;
}

.sc-row__title {
  font-size: 14px;
  font-weight: 600;
}

.sc-row__hint {
  margin-top: 4px;
  font-size: 12px;
  color: #64748b;
  line-height: 1.6;
}

.sc-row__control {
  min-width: 0;
}

@media (max-width: 640px) {
  .sc-row {
    grid-template-columns: minmax(0, 1fr);
    align-items: start;
    gap: 8px;
  }
}
</style>
