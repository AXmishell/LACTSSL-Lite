<template>
  <section class="sc-card" :class="{ 'sc-card--no-foot': !$slots.footer }">
    <div class="sc-card__head">
      <div class="sc-card__lead">
        <div v-if="$slots.icon" class="sc-card__icon">
          <slot name="icon" />
        </div>
        <div class="sc-card__heading">
          <h3 class="sc-card__title">{{ title }}</h3>
          <div v-if="sub" class="sc-card__sub">{{ sub }}</div>
        </div>
      </div>
      <div v-if="$slots.status" class="sc-card__status">
        <slot name="status" />
      </div>
    </div>

    <div class="sc-card__body">
      <slot />
    </div>

    <div v-if="$slots.footer" class="sc-card__foot">
      <slot name="footer" />
    </div>
  </section>
</template>

<script setup lang="ts">
defineProps<{
  title: string
  sub?: string
}>()
</script>

<style scoped>
.sc-card {
  background: var(--kp-card);
  border: 1px solid var(--kp-border);
  border-radius: 14px;
}

.sc-card__head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  padding: 16px 20px 4px;
}

.sc-card__lead {
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 0;
}

.sc-card__icon {
  flex: none;
  display: flex;
  align-items: center;
  justify-content: center;
}

.sc-card__heading {
  min-width: 0;
}

.sc-card__title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
}

.sc-card__sub {
  margin-top: 4px;
  font-size: 12px;
  color: var(--kp-muted);
}

.sc-card__body {
  padding: 0 20px;
}

/* 无底栏时补一点底部留白，避免内容贴住卡片下边框 */
.sc-card--no-foot .sc-card__body {
  padding-bottom: 16px;
}

.sc-card__foot {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
  padding: 14px 20px;
  border-top: 1px solid var(--kp-border);
}
</style>
