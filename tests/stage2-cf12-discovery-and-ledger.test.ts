/**
 * Discovery + coverage-ledger unification (<5s, unmocked):
 *   (a) a declared operation keeps every request-body key, however many it declares;
 *   (b) captured REST operations seed the host ledger on the empty parameter shape; a parameterless attempt settles that
 *       exact key, a parameterized one retires the unattempted seed, and only for its own operation, actor and family;
 *       Each operation is owed under the approved origin that served it, the origin its attempts key on;
 *   (c) the ledger, its summary and its snapshot carry no trace of the removed sink / family-rank / witness helpers.
 * Attempts are recorded in a real `HostFactLog` and settled through the production coverage binding.
 */
import assert from 'node:assert/strict'
import { after, describe, test } from 'node:test'

import { HostCoverageLedger } from '../src/server/core/coverage/host-coverage-ledger.ts'
import type {
  ProofScriptOutcome,
  RuntimeWireTemplate,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { declaredSpecDocumentOperations } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { createRuntimeCoverageBinding } from '../src/server/engine/runtime-coverage-binding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'

const ORIGIN = 'http://app.test'
const SECONDARY = 'http://api.app.test'
const JSON_TYPE = { 'content-type': 'application/json' }
const WRITE_REFUTED: ProofScriptOutcome = {
  confirmed: false,
  oracle: 'cross_tenant_write',
  round: 1,
  failedStage: 'x',
  reasonCode: 'control_blocked_cleanly',
}
const READ_REFUTED: ProofScriptOutcome = { ...WRITE_REFUTED, oracle: 'cross_tenant_read' }

function harness(actors: readonly string[] = ['alice'], resume?: unknown) {
  const counters: Record<string, number> = {}
  const factLog = new HostFactLog()
  const binding = createRuntimeCoverageBinding({
    personas: actors.map(id => ({ id, authenticated: true })),
    whiteBox: true,
    factLog,
    bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
    ...(resume === undefined ? {} : { resume }),
  })
  after(() => binding.dispose())
  const seed = (...templates: (RuntimeWireTemplate & { readonly origin?: string })[]) =>
    binding.seedFromProjection(
      { dir: '/unused', sourceModules: null },
      { templates: templates.map(t => ({ origin: ORIGIN, ...t, sources: ['captured' as const] })) },
    )
  let n = 0
  const attempt = (
    method: string,
    pathAndQuery: string,
    body: string | null,
    outcome: ProofScriptOutcome,
    actor = 'alice',
    origin = ORIGIN,
  ) => {
    const exchangeId = `ex-${++n}`
    factLog.recordExchange({
      exchangeId,
      actor,
      url: `${origin}${pathAndQuery}`,
      pathAndQuery,
      origin,
      method,
      status: 403,
      requestHeaders: body === null ? {} : JSON_TYPE,
      responseHeaders: JSON_TYPE,
      rawRequestBody: body,
      rawResponseBody: '{}',
    })
    binding.observeProofScript(outcome, exchangeId)
  }
  const rows = () =>
    binding.port
      .exportSnapshot()
      .obligations.map(
        o => `${o.actorRole} ${o.method} ${o.pathTemplate} ${o.outcome} x${o.attempts}`,
      )
      .sort()
  const owed = () =>
    binding.port
      .frontier()
      .pending.map(o => `${o.actorRole} ${o.method} ${o.pathTemplate}`)
      .sort()
  return { binding, counters, seed, attempt, rows, owed }
}

describe('declared request bodies are never truncated', () => {
  const names = (prefix: string, n: number) => Array.from({ length: n }, (_, i) => `${prefix}${i}`)
  const schemaOf = (keys: readonly string[]) => ({
    type: 'object',
    properties: Object.fromEntries(keys.map(k => [k, { type: 'string' }])),
  })
  const keysOf = (schema: object) =>
    declaredSpecDocumentOperations({
      openapi: '3.0.0',
      paths: {
        '/items': { post: { requestBody: { content: { 'application/json': { schema } } } } },
      },
    })[0]?.bodyKeys

  test('direct properties', () => {
    const keys = names('field', 37)
    assert.deepEqual(keysOf(schemaOf(keys)), keys)
  })

  test('properties merged across allOf, deduplicated in declaration order', () => {
    const own = names('own', 12)
    const base = names('base', 12)
    assert.deepEqual(
      keysOf({ ...schemaOf(own), allOf: [schemaOf(base), schemaOf([own[0]!, 'last'])] }),
      [...own, ...base, 'last'],
    )
  })
})

describe('captured REST operations settle against observed attempts', () => {
  test('a zero-parameter attempt settles the seeded key itself', () => {
    const h = harness()
    h.seed(
      { method: 'get', pathTemplate: '/api/items', provenance: 'captured' },
      { method: 'POST', pathTemplate: '/api/items/{itemId}/archive', provenance: 'captured' },
    )
    assert.deepEqual(h.owed(), ['alice GET /api/items', 'alice POST /api/items/:id/archive'])
    h.attempt('GET', '/api/items', null, READ_REFUTED)
    h.attempt('POST', '/api/items/42/archive', '{}', WRITE_REFUTED)
    assert.deepEqual(h.rows(), [
      'alice GET /api/items enforced_control x1',
      'alice POST /api/items/:id/archive enforced_control x1',
    ])
    assert.equal(h.binding.port.yieldDecision(), 'coverage_converged')
  })

  test('a parameterized attempt retires the seed; its own row carries the outcome', () => {
    const h = harness()
    h.seed({ method: 'POST', pathTemplate: '/api/items', provenance: 'captured' })
    h.attempt('POST', '/api/items', '{"name":"x"}', WRITE_REFUTED)
    assert.deepEqual(h.rows(), [
      'alice POST /api/items enforced_control x1',
      'alice POST /api/items not_applicable x0',
    ])
    assert.equal(h.binding.port.yieldDecision(), 'coverage_converged')
  })

  test('an unresolved parameterized attempt stays owed on its own row', () => {
    const h = harness()
    h.seed({ method: 'POST', pathTemplate: '/api/items', provenance: 'captured' })
    h.attempt('POST', '/api/items', '{"name":"x"}', { ...WRITE_REFUTED, reasonCode: 'no_diff' })
    assert.deepEqual(h.owed(), ['alice POST /api/items'])
    assert.equal(h.binding.port.frontier().pending[0]?.attempts, 1)
  })

  test('another method, path, actor or oracle family stays owed', () => {
    const h = harness(['alice', 'bob'])
    h.seed(
      { method: 'POST', pathTemplate: '/api/items', provenance: 'captured' },
      { method: 'PUT', pathTemplate: '/api/items', provenance: 'captured' },
      { method: 'POST', pathTemplate: '/api/orders', provenance: 'captured' },
    )
    h.attempt('POST', '/api/items', '{"name":"x"}', READ_REFUTED)
    assert.equal(h.owed().length, 6, 'a read-family verdict retires no write-family seed')
    h.attempt('POST', '/api/items', '{"name":"x"}', WRITE_REFUTED)
    assert.deepEqual(h.owed(), [
      'alice POST /api/orders',
      'alice PUT /api/items',
      'bob POST /api/items',
      'bob POST /api/orders',
      'bob PUT /api/items',
    ])
  })

  test('a multiplexed operation, whose body always carries fields, is retired the same way', () => {
    const h = harness()
    h.seed(
      {
        method: 'POST',
        pathTemplate: '/graphql',
        opId: 'gql:mutation:deleteItem',
        provenance: 'captured',
      },
      {
        method: 'POST',
        pathTemplate: '/graphql',
        opId: 'gql:mutation:renameItem',
        provenance: 'captured',
      },
    )
    const query = 'mutation { deleteItem(id: 1) { id } }'
    h.attempt('POST', '/graphql', JSON.stringify({ query }), WRITE_REFUTED)
    assert.deepEqual(h.owed(), ['alice POST /graphql#gql:mutation:renameItem'])
  })

  test('a secondary-origin operation is owed and retired on its own origin, never the primary one', () => {
    const h = harness()
    h.seed(
      { origin: SECONDARY, method: 'POST', pathTemplate: '/v1/items', provenance: 'captured' },
      { method: 'POST', pathTemplate: '/api/items', provenance: 'captured' },
    )
    const origins = () =>
      h.binding.port
        .frontier()
        .pending.map(o => `${o.origin} ${o.method} ${o.pathTemplate}`)
        .sort()
    assert.deepEqual(origins(), [`${SECONDARY} POST /v1/items`, `${ORIGIN} POST /api/items`])
    h.attempt('POST', '/v1/items', '{"name":"x"}', WRITE_REFUTED, 'alice', SECONDARY)
    assert.deepEqual(origins(), [`${ORIGIN} POST /api/items`])
    h.attempt('POST', '/api/items', '{"name":"x"}', WRITE_REFUTED)
    assert.deepEqual(h.owed(), [])
  })

  test('re-seeding never re-owes an attempted operation, live or resumed; static assets are skipped', () => {
    const op = { method: 'POST', pathTemplate: '/api/items', provenance: 'captured' as const }
    const h = harness()
    h.attempt('POST', '/api/items', '{"name":"x"}', WRITE_REFUTED)
    h.seed(op, { method: 'GET', pathTemplate: '/assets/app.css', provenance: 'captured' })
    assert.deepEqual(h.owed(), [])
    assert.equal(h.counters['coverage.seeded.wire_templates'], 0)
    assert.equal(h.binding.port.getSummary().staticAssetSeedsSkipped, 1)

    const saved: unknown = JSON.parse(JSON.stringify(h.binding.port.exportSnapshot()))
    const resumed = harness(['alice'], saved)
    resumed.seed(op)
    assert.deepEqual(resumed.owed(), [])
  })
})

describe('removed priority scaffolding leaves reporting clean and deterministic', () => {
  test('no rank / witness API survives and a sink_hypothesis row is refused on resume', () => {
    for (const gone of ['setFamilyPriorityRanks', 'witnessFor'])
      assert.equal(gone in HostCoverageLedger.prototype, false, gone)
    const h = harness()
    h.seed({ method: 'GET', pathTemplate: '/api/items', provenance: 'captured' })
    const snapshot = JSON.parse(JSON.stringify(h.binding.port.exportSnapshot()))
    snapshot.obligations[0].kind = 'sink_hypothesis'
    assert.throws(() => harness(['alice'], snapshot), /unknown obligation kind/)
  })

  test('summary and snapshot do not depend on seed order', () => {
    const ops = ['/api/a', '/api/b/{id}', '/api/c'].flatMap(pathTemplate =>
      ['GET', 'DELETE'].map(method => ({ method, pathTemplate, provenance: 'captured' as const })),
    )
    const run = (templates: readonly RuntimeWireTemplate[]) => {
      const h = harness(['alice', 'bob'])
      h.seed(...templates)
      h.attempt('DELETE', '/api/b/7', null, WRITE_REFUTED)
      return { summary: h.binding.port.getSummary(), snapshot: h.binding.port.exportSnapshot() }
    }
    const forward = run(ops)
    assert.deepEqual(run([...ops].reverse()), forward)
    assert.equal(forward.summary.obligations, 12)
    assert.equal(forward.summary.byOutcome.open, 11)
    assert.equal(forward.summary.byOutcome.enforced_control, 1)
  })
})
