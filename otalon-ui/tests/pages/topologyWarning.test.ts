/**
 * Topology truncation-notice dismissal contract.
 *
 * The real `app/pages/topology.vue` is read from the node filesystem and parsed
 * with the Vue SFC compiler. Template assertions walk the real template AST;
 * behavioural assertions execute the real `<script setup>` statements
 * (extracted verbatim, TypeScript-transpiled) with real Vue `ref`/`watch` and
 * mocked stores. No implementation is copied into this test.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { computed, nextTick, reactive, ref, shallowRef, toRaw, watch, type Ref } from 'vue'
import { parse } from 'vue/compiler-sfc'
import ts from 'typescript'

const source = readFileSync(resolve(process.cwd(), 'app/pages/topology.vue'), 'utf8')
const { descriptor, errors } = parse(source, { filename: 'topology.vue' })
const script = descriptor.scriptSetup?.content ?? ''

// ---------------------------------------------------------------- template AST

interface AstNode {
  type: number
  tag?: string
  props?: Array<{
    type: number
    name: string
    value?: { content: string }
    arg?: { content: string }
    exp?: { content: string }
  }>
  children?: AstNode[]
  content?: unknown
}

const ELEMENT = 1
const TEXT = 2
const ATTRIBUTE = 6
const DIRECTIVE = 7

function elements(node: AstNode, out: AstNode[] = []): AstNode[] {
  if (node.type === ELEMENT) out.push(node)
  for (const child of node.children ?? []) elements(child, out)
  return out
}

function attr(node: AstNode, name: string): string | undefined {
  return node.props?.find((p) => p.type === ATTRIBUTE && p.name === name)?.value?.content
}

function directive(node: AstNode, name: string, arg?: string): string | undefined {
  return node.props?.find((p) => p.type === DIRECTIVE && p.name === name && (arg === undefined || p.arg?.content === arg))
    ?.exp?.content
}

function text(node: AstNode): string {
  return (node.children ?? [])
    .map((c) => (c.type === TEXT ? String(c.content) : ''))
    .join('')
    .trim()
}

const templateRoot = descriptor.template?.ast as unknown as AstNode
const allElements = templateRoot ? elements(templateRoot) : []
const banner = allElements.find((n) => n.tag === 'q-banner' && directive(n, 'if')?.includes('topologyNoticeDismissed'))
const dismissButton = allElements.find((n) => attr(n, 'aria-label') === 'Dismiss topology notice')
const tooltip = dismissButton ? elements(dismissButton).find((n) => n.tag === 'q-tooltip') : undefined
const toolbarRow = allElements.find((n) => n.tag === 'SharedTimeToolbarRow')
const errorBanner = allElements.find((n) => n.tag === 'SharedErrorBanner')

// ------------------------------------------------------ script statement slices

/** Return the real source text starting at `start` and ending just before `end`. */
function between(start: string, end: string): string {
  const from = script.indexOf(start)
  if (from < 0) throw new Error(`topology.vue script no longer contains: ${start}`)
  const to = script.indexOf(end, from)
  if (to < 0) throw new Error(`topology.vue script no longer contains: ${end}`)
  return script.slice(from, to)
}

/** Return the real source text from `start` through the first following `end` (inclusive). */
function through(start: string, end: string): string {
  return between(start, end) + end
}

function loadRealTopologyScript() {
  const body = [
    between('const DEFAULT_NODE_LIMIT', 'onMounted(() => {'),
    through('onMounted(() => {', '\n})'),
    between('const liveModeEnabled = computed', 'watch(\n  () => appStore.liveIntervalSeconds'),
    through('watch(\n  () => appStore.liveIntervalSeconds', '\n)'),
    through('function onTimeUpdate', '\n}'),
  ].join('\n\n')
  const js = ts.transpileModule(body, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  }).outputText

  const mounted: Array<() => void> = []
  const pollCallbacks: Array<() => unknown> = []
  const fetchGraph = vi.fn().mockResolvedValue(undefined)
  const fetchDevices = vi.fn().mockResolvedValue(undefined)
  const appStore = reactive({
    liveMode: false,
    liveIntervalSeconds: 30,
    freshApiTimeParams: vi.fn(() => ({ start: '2026-12-01T00:00:00Z', stop: '2026-12-02T00:00:00Z' })),
  })
  type Graph = { nodes: unknown[]; edges: unknown[] }
  const topologyStore = reactive({ fetchGraph, graph: null as Graph | null, error: null as string | null, isLoading: false,
    handleTopologyUpdate(graph: Graph) { this.graph = graph },
  })
  const subscriptions: { topic: string; enabled: Ref<boolean>; onEvent: (topic: string, graph: Graph) => void }[] = []
  const devicesStore = { fetchDevices }

  const factory = new Function(
    'ref',
    'computed',
    'shallowRef',
    'toRaw',
    'onMounted',
    'usePolling',
    'watch',
    'appStore',
    'topologyStore',
    'devicesStore',
    'useSse',
    `${js}\nreturn { topologyNoticeDismissed, nodeLimit, reload, showMoreNodes, onTimeUpdate, showGraphLoading, showGraphFailure, showStaleGraphNotice, graphFailureMessage }`,
  )
  const exposed = factory(
    ref,
    computed,
    shallowRef,
    toRaw,
    (cb: () => void) => mounted.push(cb),
    (cb: () => unknown) => pollCallbacks.push(cb),
    watch,
    appStore,
    topologyStore,
    devicesStore,
    (topic: string, options: Omit<(typeof subscriptions)[number], 'topic'>) => subscriptions.push({ topic, ...options }),
  ) as {
    showGraphLoading: Ref<boolean>
    showGraphFailure: Ref<boolean>
    showStaleGraphNotice: Ref<boolean>
    graphFailureMessage: Ref<string | null>
    topologyNoticeDismissed: Ref<boolean>
    nodeLimit: Ref<number>
    reload: (reset?: boolean) => Promise<void>
    showMoreNodes: () => Promise<void>
    onTimeUpdate: () => void
  }

  // Template scope: refs unwrap on read and assign through `.value`, as in compiled templates.
  const scope: Record<string, unknown> = {
    topologyNoticeDismissed: exposed.topologyNoticeDismissed,
    reload: exposed.reload,
    onTimeUpdate: exposed.onTimeUpdate,
    showMoreNodes: exposed.showMoreNodes,
    topologyStore: reactive({ error: 'boom', isLoading: false, isTruncated: true }),
  }
  const proxy = new Proxy(scope, {
    has: (target, key) => key in target,
    get: (target, key) => {
      const value = target[key as string]
      return value !== null && typeof value === 'object' && 'value' in (value as object) && key === 'topologyNoticeDismissed'
        ? (value as Ref).value
        : value
    },
    set: (target, key, value) => {
      const current = target[key as string]
      if (key === 'topologyNoticeDismissed') (current as Ref<boolean>).value = value as boolean
      else target[key as string] = value
      return true
    },
  })
  const evaluate = new Function('scope', 'expression', 'with (scope) { return eval(expression) }') as (
    scope: unknown,
    expression: string,
  ) => unknown

  return {
    ...exposed, topologyStore, subscriptions, setLiveMode: (enabled: boolean) => { appStore.liveMode = enabled },
    dismissed: exposed.topologyNoticeDismissed,
    nodeLimit: exposed.nodeLimit,
    reload: exposed.reload,
    showMoreNodes: exposed.showMoreNodes,
    onTimeUpdate: exposed.onTimeUpdate,
    mounted,
    pollCallbacks,
    appStore,
    fetchGraph,
    fetchDevices,
    evaluate: (expression) => evaluate(proxy, expression),
  }
}

const flush = async (): Promise<void> => {
  await new Promise((r) => setTimeout(r, 0))
  await nextTick()
}

describe('topology.vue real source: truncation notice dismissal', () => {
  it('parses the real SFC with template and script setup', () => {
    expect(errors).toEqual([])
    expect(descriptor.template).not.toBeNull()
    expect(descriptor.scriptSetup).not.toBeNull()
    expect(script).toContain('const topologyNoticeDismissed = ref(false)')
  })

  it('renders the banner only while truncated and not locally dismissed', () => {
    expect(banner).toBeDefined()
    const condition = directive(banner!, 'if')!
    expect(condition.replace(/\s+/g, ' ')).toBe('topologyStore.isTruncated && !topologyNoticeDismissed')
  })

  it('offers a dismiss action with click handler, aria-label and tooltip', () => {
    expect(dismissButton).toBeDefined()
    expect(dismissButton!.tag).toBe('q-btn')
    expect(attr(dismissButton!, 'aria-label')).toBe('Dismiss topology notice')
    expect(attr(dismissButton!, 'icon')).toBe('close')
    expect(directive(dismissButton!, 'on', 'click')).toBe('topologyNoticeDismissed = true')
    expect(tooltip).toBeDefined()
    expect(text(tooltip!)).toBe('Dismiss topology notice')
    // The dismiss button lives in the banner action slot, beside "Show more nodes".
    expect(elements(banner!)).toContain(dismissButton)
    const showMore = elements(banner!).find((n) => attr(n, 'label') === 'Show more nodes')
    expect(directive(showMore!, 'on', 'click')).toBe('showMoreNodes()')
  })

  it('wires explicit toolbar refresh, error retry and time update to restoring paths', () => {
    expect(directive(toolbarRow!, 'on', 'refresh')).toBeUndefined()
    expect(directive(toolbarRow!, 'on', 'update')).toBe('onTimeUpdate')
    expect(directive(errorBanner!, 'on', 'retry')).toBe('reload(true)')
    const toolbarSource = readFileSync(resolve(process.cwd(), 'app/components/shared/TimeToolbarRow.vue'), 'utf8')
    expect(toolbarSource).toContain("emit('update')")
  })

  it('keeps dismissal as local page state initialised to not-dismissed', () => {
    const fx = loadRealTopologyScript()
    expect(fx.dismissed.value).toBe(false)
    expect(fx.nodeLimit.value).toBe(100)
    expect(fx.mounted).toHaveLength(1)
    expect(fx.pollCallbacks).toHaveLength(1)
  })

  it('dismisses through the real template click expression without any fetch', async () => {
    const fx = loadRealTopologyScript()
    fx.evaluate(directive(dismissButton!, 'on', 'click')!)

    expect(fx.dismissed.value).toBe(true)
    await flush()
    expect(fx.fetchGraph).not.toHaveBeenCalled()
    expect(fx.fetchDevices).not.toHaveBeenCalled()
  })

  it('restores the notice on mount', async () => {
    const fx = loadRealTopologyScript()
    fx.dismissed.value = true
    fx.mounted[0]!()
    expect(fx.dismissed.value).toBe(false)
    await flush()
    expect(fx.fetchGraph).toHaveBeenCalledWith('2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', 100)
  })

  it('restores the notice on explicit reload(true) from toolbar refresh and error retry', async () => {
    const fx = loadRealTopologyScript()
    for (const owner of [toolbarRow!, errorBanner!]) {
      const event = owner === toolbarRow ? 'update' : 'retry'
      fx.dismissed.value = true
      const expression = directive(owner, 'on', event)!
      fx.evaluate(owner === toolbarRow ? `${expression}()` : expression)
      expect(fx.dismissed.value).toBe(false)
      await flush()
    }
    expect(fx.fetchGraph).toHaveBeenCalledTimes(2)
    expect(fx.fetchDevices).toHaveBeenCalledTimes(2)
  })

  it('restores the notice on explicit reset reload and on time-toolbar updates', async () => {
    const fx = loadRealTopologyScript()
    fx.dismissed.value = true
    await fx.reload(true)
    expect(fx.dismissed.value).toBe(false)

    fx.dismissed.value = true
    fx.onTimeUpdate()
    expect(fx.dismissed.value).toBe(false)
    await flush()

    fx.dismissed.value = true
    fx.evaluate(`${directive(toolbarRow!, 'on', 'update')!}()`)
    expect(fx.dismissed.value).toBe(false)
    await flush()
  })

  it('restores the notice on show-more and requests a larger node cap', async () => {
    const fx = loadRealTopologyScript()
    fx.dismissed.value = true
    await fx.showMoreNodes()

    expect(fx.dismissed.value).toBe(false)
    expect(fx.nodeLimit.value).toBe(300)
    expect(fx.fetchGraph).toHaveBeenLastCalledWith('2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', 300)
  })

  it('restores the notice when the live interval changes', async () => {
    const fx = loadRealTopologyScript()
    fx.dismissed.value = true
    fx.appStore.liveIntervalSeconds = 10
    await flush()

    expect(fx.dismissed.value).toBe(false)
    expect(fx.fetchGraph).toHaveBeenCalledTimes(1)
  })

  it('does not restore the notice on a background poll or when reload is called without reset', async () => {
    const fx = loadRealTopologyScript()
    fx.dismissed.value = true

    await fx.pollCallbacks[0]!()
    expect(fx.fetchGraph).toHaveBeenCalledTimes(1)
    expect(fx.dismissed.value).toBe(true)

    await fx.reload()
    expect(fx.fetchGraph).toHaveBeenCalledTimes(2)
    expect(fx.dismissed.value).toBe(true)
  })
})


describe('topology.vue real source: graph request lifecycle', () => {
  it('distinguishes first timeout from a successful empty response even after dismissal', async () => {
    const fx = loadRealTopologyScript()
    const failure = allElements.find((node) => attr(node, 'data-testid') === 'topology-load-failed')!
    const canvas = allElements.find((node) => node.tag === 'TopologyNetworkGraph')!
    expect(directive(failure, 'if')).toBe('showGraphFailure')
    expect(canvas.props?.some((prop) => prop.type === DIRECTIVE && prop.name === 'else')).toBe(true)
    expect(fx.showGraphLoading.value).toBe(true)
    fx.fetchGraph.mockImplementationOnce(async () => { fx.topologyStore.error = 'Timed out' })
    await fx.reload()
    fx.topologyStore.error = null
    expect(fx.showGraphLoading.value).toBe(false)
    expect(fx.showGraphFailure.value).toBe(true)
    expect(fx.graphFailureMessage.value).toBe('Timed out')
    fx.fetchGraph.mockImplementationOnce(async () => { fx.topologyStore.graph = { nodes: [], edges: [] } })
    await fx.reload()
    expect(fx.showGraphFailure.value).toBe(false)
    expect(fx.showStaleGraphNotice.value).toBe(false)
    expect(fx.topologyStore.graph).toEqual({ nodes: [], edges: [] })
  })

  it('keeps stale state for the same graph, and clears it for a fresh graph from the live-only subscription', async () => {
    const fx = loadRealTopologyScript()
    expect(fx.subscriptions).toHaveLength(1)
    const sub = fx.subscriptions[0]!
    expect(sub.topic).toBe('topology')
    expect(sub.enabled.value).toBe(false)
    const earlier = { nodes: [{ id: 'retained' }], edges: [] }
    fx.topologyStore.graph = earlier
    fx.fetchGraph.mockImplementationOnce(async () => { fx.topologyStore.error = 'Timed out' })
    await fx.reload()
    expect(fx.showGraphFailure.value).toBe(false)
    expect(fx.showStaleGraphNotice.value).toBe(true)
    fx.setLiveMode(true)
    expect(sub.enabled.value).toBe(true)
    sub.onEvent('topology', earlier)
    expect(fx.showStaleGraphNotice.value).toBe(true)
    sub.onEvent('topology', { ...earlier })
    expect(fx.showStaleGraphNotice.value).toBe(false)
  })

  it('serializes rapid reloads and reads only the latest queued window', async () => {
    const fx = loadRealTopologyScript()
    let settle!: () => void
    fx.fetchGraph.mockImplementationOnce(() => new Promise<void>((resolve) => { settle = resolve }))
    const first = fx.reload()
    fx.appStore.freshApiTimeParams.mockReturnValue({ start: 'middle-start', stop: 'middle-stop' })
    const middle = fx.reload()
    fx.appStore.freshApiTimeParams.mockReturnValue({ start: '2026-12-03T00:00:00Z', stop: '2026-12-04T00:00:00Z' })
    const last = fx.showMoreNodes()
    expect(fx.fetchGraph).toHaveBeenCalledTimes(1)
    expect(fx.showGraphLoading.value).toBe(true)
    settle()
    await Promise.all([first, middle, last])
    expect(fx.fetchGraph.mock.calls).toEqual([
      ['2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', 100],
      ['2026-12-03T00:00:00Z', '2026-12-04T00:00:00Z', 300],
    ])
    expect(fx.showGraphLoading.value).toBe(false)
  })
})
