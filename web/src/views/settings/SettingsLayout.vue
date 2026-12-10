<template>
  <div class="page settings-page">
    <div class="settings-layout">
      <nav class="settings-nav" :aria-label="t('settings.title')">
        <div class="settings-nav__group">
          <div class="settings-nav__label">{{ t('settings.navAccount') }}</div>
          <RouterLink class="settings-nav__link" to="/settings/account" exact-active-class="is-active">
            {{ t('settings.loginAccount') }}
          </RouterLink>
        </div>

        <div class="settings-nav__group">
          <div class="settings-nav__label">{{ t('settings.navSecurity') }}</div>
          <RouterLink class="settings-nav__link" to="/settings/crypto" exact-active-class="is-active">
            {{ t('settings.cryptoTitle') }}
          </RouterLink>
          <RouterLink class="settings-nav__link" to="/settings/session" exact-active-class="is-active">
            {{ t('settings.sessionSecurityTitle') }}
          </RouterLink>
          <RouterLink class="settings-nav__link" to="/settings/client-ip" exact-active-class="is-active">
            {{ t('settings.clientIPTitle') }}
          </RouterLink>
          <RouterLink class="settings-nav__link" to="/settings/entry" exact-active-class="is-active">
            {{ t('settings.entryTitle') }}
          </RouterLink>
          <RouterLink class="settings-nav__link" to="/settings/security-alerts" exact-active-class="is-active">
            {{ t('notifications.securityTitle') }}
          </RouterLink>
        </div>

        <div class="settings-nav__group">
          <div class="settings-nav__label">{{ t('settings.navService') }}</div>
          <RouterLink class="settings-nav__link" to="/settings/site" exact-active-class="is-active">
            {{ t('settings.siteTitle') }}
          </RouterLink>
          <RouterLink class="settings-nav__link" to="/settings/panel-tls" exact-active-class="is-active">
            {{ t('settings.tabPanelTLS') }}
          </RouterLink>
          <RouterLink class="settings-nav__link" to="/settings/trust" exact-active-class="is-active">
            {{ t('settings.tabTrust') }}
          </RouterLink>
        </div>

        <div class="settings-nav__group">
          <div class="settings-nav__label">{{ t('settings.navSystem') }}</div>
          <RouterLink class="settings-nav__link" to="/settings/runtime" exact-active-class="is-active">
            {{ t('settings.runtimeConfigTitle') }}
          </RouterLink>
          <RouterLink class="settings-nav__link" to="/settings/backup" exact-active-class="is-active">
            {{ t('settings.tabBackup') }}
          </RouterLink>
          <RouterLink class="settings-nav__link" to="/settings/about" exact-active-class="is-active">
            {{ t('settings.tabAbout') }}
          </RouterLink>
        </div>
      </nav>
      <div class="settings-main">
        <RouterView />
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { useI18n } from 'vue-i18n'

const { t } = useI18n()
</script>

<style src="./settings-shared.css"></style>
