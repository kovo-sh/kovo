// Class-level guard (run-scale): WorldState sizing scales with the discovered surface instead of fixed micro-caps.
// The wire catalog keeps one exemplar per (persona, op) for 500+-op monorepos (0 evictions) up to a 2,048 ceiling;
// the stored-exchange backfill fans out past the store's page clamp.
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  resolveWireCatalogExemplarBudget,
  STORED_EXCHANGE_BACKFILL_BUDGET,
  WIRE_CATALOG_EXEMPLAR_BUDGET,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import {
  hydrateWireCatalogFromStoredExchanges,
  type WorldStateStore,
} from '../src/server/engine/run-world-state.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const LOCAL = 'http://127.0.0.1:4791'

/** Digit-free distinct path segment (digits would template to `:id` and collapse ops). */
const tag = (n: number): string => {
  let s = ''
  let v = n
  do {
    s = String.fromCharCode(97 + (v % 26)) + s
    v = Math.floor(v / 26)
  } while (v > 0)
  return `op${s}`
}

const recordOps = (
  catalog: WireTemplateCatalog,
  ops: number,
  personas: readonly string[],
): void => {
  for (let i = 0; i < ops; i++) {
    for (const personaLabel of personas) {
      catalog.record({
        origin: LOCAL,
        method: 'GET',
        path: `/api/${tag(i)}`,
        responseStatus: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{}',
        personaLabel,
      })
    }
  }
}

test('wire catalog keeps every (persona, op) exemplar for a 500-op surface: 0 evictions, no truncation event', () => {
  assert.equal(resolveWireCatalogExemplarBudget(0), WIRE_CATALOG_EXEMPLAR_BUDGET.floor)
  assert.equal(resolveWireCatalogExemplarBudget(500), 1000)
  assert.equal(resolveWireCatalogExemplarBudget(5000), WIRE_CATALOG_EXEMPLAR_BUDGET.hardMax)
  const catalog = new WireTemplateCatalog()
  const truncations: unknown[] = []
  catalog.onTruncated(s => truncations.push(s))
  recordOps(catalog, 500, ['org-a:owner', 'org-b:owner'])
  const stats = catalog.stats()
  assert.deepEqual(stats, {
    size: 1000,
    maxExemplars: 1000,
    observedOps: 500,
    evicted: 0,
    rejected: 0,
  })
  assert.deepEqual(truncations, [])
})

test('wire catalog retains 2,048 exemplars at its hard ceiling and reports the first truncation once', () => {
  const catalog = new WireTemplateCatalog()
  const truncations: Array<{ maxExemplars: number }> = []
  catalog.onTruncated(s => truncations.push(s))
  recordOps(catalog, 1040, ['org-a:owner', 'org-b:owner'])
  const stats = catalog.stats()
  assert.equal(stats.size, WIRE_CATALOG_EXEMPLAR_BUDGET.hardMax)
  assert.equal(stats.maxExemplars, 2048)
  assert.equal(stats.evicted + stats.rejected, 2080 - 2048, 'every dropped exemplar is counted')
  assert.equal(truncations.length, 1)
  assert.equal(truncations[0]!.maxExemplars, 2048)
  const late: unknown[] = []
  catalog.onTruncated(s => late.push(s))
  assert.equal(late.length, 1, 'a subscriber after the first truncation still receives it')
  assert.equal(
    new WireTemplateCatalog({ maxExemplars: 16 }).stats().maxExemplars,
    16,
    'explicit ceiling stays pinned',
  )
})

test('stored-exchange backfill requests the 600-row budget and fans out per origin past the store page clamp', t => {
  const origins = [LOCAL, 'http://127.0.0.1:4792']
  const { store, addRun, events } = realRunStore(close => t.after(close))
  addRun('r1')
  const run = store.run('r1')
  const { id: assignmentId } = store.makeWorker(run, 'investigation', undefined, 'Test', 'Test')
  for (let i = 0; i < 150; i += 1)
    for (const [o, origin] of origins.entries())
      store.recordExchange({
        ...{ runId: run.id, assignmentId, scopeRevision: run.scopeRevision },
        ...{ origin, finalOrigin: origin, redirectOrigins: [], method: 'GET' },
        ...{ pathAndQuery: `/api/${tag(o * 1000 + i)}`, personaHandle: 'org-a:owner', status: 200 },
        ...{ mediaType: 'application/json', reqHeaders: {}, respHeaders: {} },
        ...{ body: '{}', extent: 'whole', durationMs: 1 },
      })
  const limits: number[] = []
  const searchExchanges = store.searchExchanges.bind(store)
  const storage: WorldStateStore = {
    searchExchanges: (runId, query, opts) => {
      limits.push(opts?.limit ?? 0)
      return searchExchanges(runId, query, opts)
    },
    readBlobBytes: store.readBlobBytes.bind(store),
    event: store.event.bind(store),
  }
  const catalog = new WireTemplateCatalog()
  const recorded = hydrateWireCatalogFromStoredExchanges(catalog, storage, 'r1', origins, [])
  assert.deepEqual(limits, [600, 600, 600], 'run-wide page, then one page per approved origin')
  assert.ok(recorded > STORED_EXCHANGE_BACKFILL_BUDGET.storePageRows, `recorded=${recorded}`)
  assert.equal(recorded, 200)
  const reported = events().filter(({ kind }) => kind.startsWith('v9.'))
  assert.deepEqual(
    reported.map(e => e.kind),
    ['v9.worldstate.backfill_truncated', 'v9.worldstate.sealed_blob_hydrated'],
  )
  assert.deepEqual(reported[0]!.detail, {
    rows: 200,
    maxRows: 600,
    storePageRows: 100,
    saturatedScopes: 2,
    pagesRead: 3,
  })
})
