<template>
  <div style="position: relative; height: 100%">
    <SharedKpiCard
      :value="displayValue"
      label="Connections"
      :icon="DOMAIN_ICONS.connections"
      to="/connections"
    />
  </div>
</template>

<script setup lang="ts">
import { useDashboardStore } from '~/stores/dashboardStore'
import { DOMAIN_ICONS } from '~/composables/useNavigation'

const dashboardStore = useDashboardStore()

const displayValue = computed(() => {
  if (dashboardStore.kpisLoading) return 'Loading...'
  return dashboardStore.kpis ? dashboardStore.connectionCount : 'Unavailable'
})
</script>
