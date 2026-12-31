// Class-level guard (run-scale): WorldState sizing scales with the discovered surface instead of fixed micro-caps.
// The wire catalog keeps one exemplar per (persona, op) for 500+-op monorepos (0 evictions) up to a 2,048 ceiling;
// the stored-exchange backfill fans out past the store's page clamp.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import {
  resolveWireCatalogExemplarBudget,
  STORED_EXCHANGE_BACKFILL_BUDGET,
  WIRE_CATALOG_EXEMPLAR_BUDGET,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { hydrateWireCatalogFromStoredExchanges } from '../src/server/engine/run-world-state.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'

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

test('stored-exchange backfill requests the 600-row budget and fans out per origin past the store page clamp', () => {
  const origins = [LOCAL, 'http://127.0.0.1:4792']
  const rows = origins.flatMap((origin, o) =>
    Array.from({ length: 150 }, (_, i) => ({
      id: `row-${o}-${i}`,
      origin,
      method: 'GET',
      pathAndQuery: `/api/${tag(o * 1000 + i)}`,
      personaHandle: 'org-a:owner',
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      bodyPreview: '{}',
      bodyArtifactId: 'blob-obj',
      bodySha256: createHash('sha256').update('{}').digest('hex'),
      extent: 'whole',
      createdAt: i * 2 + o,
    })),
  )
  const limits: number[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage = {
    searchExchanges: (_run: string, _q: string, opts: { limit?: number; origin?: string } = {}) => {
      limits.push(opts.limit ?? 0)
      const page = Math.min(opts.limit ?? 30, STORED_EXCHANGE_BACKFILL_BUDGET.storePageRows)
      return rows
        .filter(r => !opts.origin || r.origin === opts.origin)
        .sort((a, b) => b.createdAt - a.createdAt)
        .slice(0, page)
    },
    readBlobBytes: () => Buffer.from('{}'),
    event: (
      _run: string | null,
      kind: string,
      _m: string,
      detail: Record<string, unknown> = {},
    ) => {
      events.push({ kind, detail })
    },
  } as never
  const catalog = new WireTemplateCatalog()
  const recorded = hydrateWireCatalogFromStoredExchanges(catalog, storage, 'r1', origins, [])
  assert.deepEqual(limits, [600, 600, 600], 'run-wide page, then one page per approved origin')
  assert.ok(recorded > STORED_EXCHANGE_BACKFILL_BUDGET.storePageRows, `recorded=${recorded}`)
  assert.equal(recorded, 200)
  assert.deepEqual(
    events.map(e => e.kind),
    ['v9.worldstate.backfill_truncated', 'v9.worldstate.sealed_blob_hydrated'],
  )
  assert.deepEqual(events[0]!.detail, {
    rows: 200,
    maxRows: 600,
    storePageRows: 100,
    saturatedScopes: 2,
    pagesRead: 3,
  })
})
