<template>
  <div class="mac-selector">
    <div class="filter-row row q-gutter-sm q-mb-sm">
      <q-input v-model="filterText" dense outlined placeholder="Search Name / IP / MAC…" clearable class="col">
        <template #prepend>
          <q-icon name="search" size="18px" />
        </template>
      </q-input>
      <q-toggle
        :model-value="showSilentProfiled"
        dense
        color="amber-8"
        label="SILENT"
        @update:model-value="emit('update:showSilentProfiled', $event)"
      />
      <q-badge v-if="silentProfiledCount > 0" color="amber-8" :label="silentProfiledCount" />
    </div>

    <q-table
      v-model:selected="selectedRows"
      flat
      bordered
      dense
      virtual-scroll
      :virtual-scroll-sticky-size-start="28"
      :rows="serverMode ? macs : filteredMacs"
      :columns="columns"
      row-key="mac"
      :rows-per-page-options="serverMode ? [25, 50, 100, 250] : [0]"
      :pagination="tablePagination"
      :loading="loading"
      :hide-pagination="!serverMode"
      @update:pagination="(value) => serverMode && value.rowsPerPage !== pageSize && requestPage(offset, value.rowsPerPage)"
      selection="single"
      no-data-label="No MAC addresses available"
      no-results-label="No matching MAC addresses"
      class="selector-table"
      :table-row-class-fn="(row) => (row.presence === 'silent' ? 'silent-profiled-row' : '')"
      @row-click="onRowClick"
      @request="onTableRequest"
    >
      <template #no-data="{ message }">
        <div class="full-width column items-center q-pa-xl text-grey">
          <q-icon :name="DOMAIN_ICONS.assets" size="48px" class="q-mb-sm" />
          <div class="text-subtitle1">{{ message }}</div>
        </div>
      </template>

      <template #body-cell-state="props">
        <q-td :props="props" class="cell-state">
          <q-icon
            :name="props.row.presence === 'silent' ? 'notifications_paused' : 'circle'"
            size="10px"
            :color="props.row.presence === 'silent' ? 'amber-8' : props.row.state === 'anomaly' ? 'red' : 'green'"
          />
        </q-td>
      </template>

      <template #body-cell-name="props">
        <q-td :props="props">
          <span class="asset-name" :class="props.row.name ? '' : 'text-grey-6'">
            {{ props.row.name || '—' }}
          </span>
          <q-tooltip v-if="props.row.name">{{ props.row.name }}</q-tooltip>
        </q-td>
      </template>

      <template #body-cell-ip="props">
        <q-td :props="props">
          <span class="text-mono" :class="props.row.ip ? '' : 'text-grey-6'">
            {{ props.row.ip || '—' }}
          </span>
        </q-td>
      </template>

      <template #body-cell-mac="props">
        <q-td :props="props">
          <span class="text-mono">{{ props.row.mac }}</span>
        </q-td>
      </template>
    </q-table>
    <div v-if="serverMode" class="row items-center q-gutter-xs q-pa-xs">
      <span v-if="selectedKey && !macs.some((row) => row.mac === selectedKey)" class="text-caption text-muted">
        Selected MAC is outside this page: {{ selectedKey }}
      </span>
      <span v-else class="text-caption text-muted">{{ totalRows }} MAC addresses</span>
      <span class="col" />
      <q-btn flat dense label="Previous" :disable="offset <= 0 || loading" @click="requestPage(Math.max(0, offset - pageSize))" />
      <q-btn flat dense label="Next" :disable="offset + pageSize >= totalRows || loading" @click="requestPage(offset + pageSize)" />
    </div>
  </div>
</template>

<script setup lang="ts">
import type { QTableColumn } from 'quasar'
import type { MacSourceItem } from '~/stores/macSourcesStore'
import { DOMAIN_ICONS } from '~/composables/useNavigation'

interface Props {
  macs: MacSourceItem[]
  initialMac?: string
  visibleColumns?: string[]
  showSilentProfiled?: boolean
  silentProfiledCount?: number
  serverMode?: boolean
  totalRows?: number
  offset?: number
  pageSize?: number
  sortBy?: string
  descending?: boolean
  loading?: boolean
  selectedKey?: string | null
}

const props = withDefaults(defineProps<Props>(), {
  initialMac: '',
  visibleColumns: () => ['state', 'name', 'ip', 'mac'],
  showSilentProfiled: false,
  silentProfiledCount: 0,
  serverMode: false,
  totalRows: 0,
  offset: 0,
  pageSize: 50,
  sortBy: 'identity',
  descending: false,
  loading: false,
  selectedKey: null,
})

const emit = defineEmits<{
  select: [mac: MacSourceItem | null]
  'update:showSilentProfiled': [value: boolean]
  'query-change': [query: { q: string }]
  'page-request': [request: { offset: number; limit: number; sortBy?: string; descending?: boolean }]
}>()

const filterText = ref('')
const selectedRows = ref<MacSourceItem[]>([])

const pagination = ref({
  rowsPerPage: 0,
  page: 1,
})
const tablePagination = computed(() => props.serverMode
  ? {
      page: Math.floor(props.offset / props.pageSize) + 1,
      rowsPerPage: props.pageSize,
      sortBy: props.sortBy === 'identity' ? 'mac' : props.sortBy,
      descending: props.descending,
      rowsNumber: props.totalRows,
    }
  : pagination.value)
let filterTimer: ReturnType<typeof setTimeout> | undefined
watch(filterText, (text) => {
  if (!props.serverMode) return
  clearTimeout(filterTimer)
  filterTimer = setTimeout(() => emit('query-change', { q: text || '' }), 250)
})
onUnmounted(() => clearTimeout(filterTimer))

const baseColumns: QTableColumn[] = [
  {
    name: 'state',
    label: '',
    field: 'state',
    align: 'center',
    style: 'width: 30px',
    headerStyle: 'width: 30px',
    sortable: true,
  },
  {
    name: 'name',
    label: 'Name',
    field: 'name',
    align: 'left',
    sortable: true,
    style: 'width: clamp(140px, 28cqw, 300px)',
    headerStyle: 'width: clamp(140px, 28cqw, 300px)',
  },
  {
    name: 'ip',
    label: 'IP',
    field: 'ip',
    align: 'left',
    sortable: true,
  },
  {
    name: 'mac',
    label: 'MAC',
    field: 'mac',
    align: 'left',
    sortable: true,
  },
]

const columns = computed<QTableColumn[]>(() => {
  const visible = new Set(props.visibleColumns)
  const result = baseColumns.filter((c) => visible.has(c.name))
  return props.serverMode ? result.map((column) => ({ ...column, sortable: false })) : result
})

const filteredMacs = computed<MacSourceItem[]>(() => {
  if (props.serverMode) return props.macs
  const result = props.macs
  const text = (filterText.value || '').toLowerCase()
  if (!text) return result
  return result.filter(
    (m) =>
      m.mac.toLowerCase().includes(text) ||
      (m.name && m.name.toLowerCase().includes(text)) ||
      (m.ip && m.ip.toLowerCase().includes(text)),
  )
})

function onRowClick(_event: Event, row: MacSourceItem): void {
  selectedRows.value = [row]
  emit('select', row)
}

function requestPage(offset: number, limit = props.pageSize): void {
  emit('page-request', { offset, limit })
}

function onTableRequest(request: { pagination: { page: number; rowsPerPage: number; sortBy?: string; descending?: boolean } }): void {
  if (!props.serverMode) return
  const page = request.pagination
  const sortBy = page.sortBy && ['state', 'name', 'ip', 'mac'].includes(page.sortBy) ? page.sortBy : 'identity'
  emit('page-request', {
    offset: Math.max(0, (page.page - 1) * page.rowsPerPage),
    limit: Math.min(250, Math.max(25, page.rowsPerPage)),
    sortBy,
    descending: page.descending,
  })
}

let deliberatelyDeselected = false

function autoSelectFirst(): void {
  if (selectedRows.value.length > 0) return
  if (props.serverMode && deliberatelyDeselected) return
  if (props.serverMode && props.selectedKey) return
  if (props.macs.length === 0) return

  if (props.initialMac) {
    const match = props.macs.find((m) => m.mac.toLowerCase() === props.initialMac.toLowerCase())
    if (match) {
      selectedRows.value = [match]
      emit('select', match)
      return
    }
    if (props.serverMode) return
  }
  if (props.serverMode && props.selectedKey) return

  const first = props.macs[0]
  if (!first) return
  selectedRows.value = [first]
  emit('select', first)
}

watch(
  () => props.macs,
  (newMacs) => {
    if (props.serverMode) return
    const current = selectedRows.value[0]
    if (current) {
      const currentMac = current.mac
      const freshMatch = newMacs.find((m) => m.mac === currentMac)
      if (freshMatch) {
        selectedRows.value = [freshMatch]
      } else {
        selectedRows.value = []
      }
      return
    }
    autoSelectFirst()
  },
)

watch([() => props.macs, () => props.selectedKey], ([rows, key], previous) => {
  if (!props.serverMode) return
  const selected = key ? rows.find((row) => row.mac === key) : undefined
  selectedRows.value = selected ? [selected] : []
  if (key) {
    deliberatelyDeselected = false
    return
  }
  // A real selection that becomes null is a deliberate deselection: never reselect the first row.
  if (previous?.[1]) deliberatelyDeselected = true
  if (!props.initialMac) autoSelectFirst()
}, { immediate: true })

onMounted(() => {
  autoSelectFirst()
})
</script>

<style scoped lang="scss">
.mac-selector {
  height: 100%;
  display: flex;
  flex-direction: column;
}

.filter-row {
  flex-shrink: 0;
}

.selector-table {
  flex: 1;
  overflow: auto;
  container-type: inline-size;

  :deep(table) {
    table-layout: fixed;
    width: 100%;
  }

  .asset-name {
    display: block;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .text-mono {
    font-family: $font-family-mono;
    font-size: $font-size-sm;
  }

  :deep(thead th) {
    font-weight: 600;
    background-color: var(--cd-surface);
    position: sticky;
    top: 0;
    z-index: 1;
  }

  :deep(tbody tr) {
    cursor: pointer;
    transition: background-color 0.15s ease;

    &:hover {
      background-color: var(--cd-surface);
    }
  }

  :deep(tbody tr.selected) {
    background-color: rgba(var(--cd-primary-rgb), 0.12) !important;
  }

  :deep(th:first-child),
  :deep(td:first-child) {
    display: none;
  }
}
</style>
