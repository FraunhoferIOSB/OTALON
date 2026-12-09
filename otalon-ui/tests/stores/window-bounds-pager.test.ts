import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { runInNewContext } from 'node:vm'
import { parse } from '@vue/compiler-sfc'
import { createPinia, setActivePinia } from 'pinia'
import { computed } from 'vue'
import * as ts from 'typescript'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useDetectionStore } from '~/stores/detectionStore'
import type { BoundReviewSeriesPage } from '~/types/api'

const get = vi.fn()
vi.mock('~/composables/useApi', () => ({ useApi: () => ({ get }) }))
const page: BoundReviewSeriesPage = {
  items: [], total: 120, offset: 0, limit: 50, has_more: true,
}

function actualPagination(store: ReturnType<typeof useDetectionStore>, name = 'boundPagination') {
  const filename = resolve(process.cwd(), 'app/pages/operations/detection.vue')
  const { descriptor } = parse(readFileSync(filename, 'utf8'), { filename })
  const source = ts.createSourceFile(filename, descriptor.scriptSetup!.content, ts.ScriptTarget.Latest, true)
  const statements = source.statements.filter(statement => ts.isVariableStatement(statement) &&
    statement.declarationList.declarations.some(d => ts.isIdentifier(d.name) && d.name.text === name))
  if (statements.length !== 1) throw new Error('Actual bounded pagination declaration missing')
  const code = ts.transpileModule(statements[0]!.getText(source) + `\nresult = ${name}.value`, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText
  const context = { computed, store, Math, result: null }
  runInNewContext(code, context)
  return context.result as unknown as { page: number; rowsPerPage: number; rowsNumber: number }
}

beforeEach(() => {
  setActivePinia(createPinia())
  get.mockReset()
})

describe('Bound Review labels the retained successful page', () => {
  it('keeps page one over old rows while a native Next request is pending', async () => {
    const store = useDetectionStore()
    store.boundedReviewPage = page
    let resolvePage!: (value: BoundReviewSeriesPage) => void
    get.mockReturnValueOnce(new Promise(resolve => { resolvePage = resolve }))
    const request = store.loadBoundedReviewPage(50)
    expect(store.boundedReviewQuery.offset).toBe(50)
    const during = actualPagination(store)
    resolvePage({ ...page, offset: 50 })
    await request
    expect(during.page).toBe(1)
    expect(actualPagination(store).page).toBe(2)
  })

  it('keeps the old page after failed Next and permits explicit same-offset Retry', async () => {
    const store = useDetectionStore()
    store.boundedReviewPage = page
    get.mockRejectedValueOnce(new Error('isolated page failure'))
    await store.loadBoundedReviewPage(50)
    expect(store.boundedReviewPageError).toContain('isolated page failure')
    const failed = actualPagination(store)
    get.mockResolvedValueOnce({ ...page, offset: 50 })
    await store.loadBoundedReviewPage(50)
    expect(get).toHaveBeenCalledTimes(2)
    expect(actualPagination(store).page).toBe(2)
    expect(failed.page).toBe(1)
  })

  it('keeps the child page label on returned offset and page size, not the requested offset', () => {
    const store = useDetectionStore()
    store.boundedReviewChildPage = { ...page, offset: 0, limit: 25 }
    store.boundedReviewChildOffset = 50
    store.boundedReviewQuery.limit = 50
    const pagination = actualPagination(store, 'childBoundPagination')
    expect(pagination).toEqual({ sortBy: 'state', descending: false, page: 1, rowsPerPage: 25, rowsNumber: 120 })
  })
})
