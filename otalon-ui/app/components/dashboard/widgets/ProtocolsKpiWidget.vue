<template>
  <div style="position: relative; height: 100%">
    <SharedKpiCard
      :value="displayValue"
      label="Protocols"
      :icon="DOMAIN_ICONS.protocols"
      to="/proto-timeseries"
    />
  </div>
</template>

<script setup lang="ts">
import { useDashboardStore } from '~/stores/dashboardStore'
import { DOMAIN_ICONS } from '~/composables/useNavigation'

const dashboardStore = useDashboardStore()

const displayValue = computed(() => {
  if (dashboardStore.kpisLoading) return 'Loading...'
  return dashboardStore.kpis ? dashboardStore.protocolCount : 'Unavailable'
})
</script>
