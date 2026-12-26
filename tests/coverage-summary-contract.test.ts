/**
 * Coverage-summary contract: the versioned reader refuses every summary that breaks an integrity invariant, the
 * portable projection carries only its listed fields, a corrupt prior summary never hydrates a resumed run, and the two
 * stores behind it (the shared surface walk and the durable frontier) reuse work only while it is still valid.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { extractCodeRoutesDelta } from '../src/server/discovery/providers/code-routes.ts'
import { routeTemplateOf } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import { buildSurfaceTopology } from '../src/server/discovery/surface-topology.ts'
import { buildRunCoverageSummary } from '../src/server/orchestration/run-coverage-summary.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'
import {
  portableCoverageSummary,
  readRunCoverageSummary,
  type CoverageSummaryViolation,
  type RunCoverageSummary,
  type RunCoverageSummaryV1,
  type RunCoverageSummaryV2,
} from '../src/shared/coverage-summary.ts'

const settlement = {
  settledByTier: { tier0: 1, tier1: 2, tier2: 0, unattributed: 0 },
  outcomes: {
    confirmed: 1,
    enforced_control: 2,
    not_applicable: 0,
    blocked_missing_prereq: 0,
    transient_error: 0,
    open: 1,
  },
  stopReason: 'completed',
  gtC: 0.5,
  openFrontierSnapshot: [
    {
      itemKey: 'coverage:k',
      lane: 'lead',
      origin: 'http://app.test',
      classSig: 'c',
      status: 'open',
      tieKey: 'k',
      features: { depth: 1 },
      payloadJson: '{"path":"/private"}',
      attempts: 0,
    },
  ],
} as const
const v1: RunCoverageSummaryV1 = {
  schemaVersion: 1,
  routes: { known: 4, inspected: 3 },
  modules: { known: 2, inspected: 2 },
  hasUninspectedModules: false,
  ...settlement,
}
const v2: RunCoverageSummaryV2 = {
  schemaVersion: 2,
  strata: [
    { label: 'routes', known: 4, observed: 3 },
    { label: 'modules', known: 2, observed: 2 },
  ],
  complete: false,
  ...settlement,
}
/** What a report body holds after its JSON round trip. */
const persisted = (coverageSummary: unknown): unknown =>
  JSON.parse(JSON.stringify({ coverageSummary }))

test('both versions round-trip through a persisted report body', () => {
  for (const summary of [v1, v2])
    assert.deepEqual(readRunCoverageSummary(persisted(summary)), { kind: 'valid', summary })
  const { openFrontierSnapshot: _none, ...closed } = v1
  assert.deepEqual(readRunCoverageSummary(persisted(closed)), { kind: 'valid', summary: closed })
  for (const body of [null, {}, { coverageSummary: null }])
    assert.deepEqual(readRunCoverageSummary(body), { kind: 'absent' })
})

test('the live producer always satisfies the reader', () => {
  const route = { origin: 'http://app.test', method: 'GET' }
  const built = buildRunCoverageSummary({
    routes: [
      { ...route, pathTemplate: '/a' },
      { ...route, pathTemplate: '/b' },
    ],
    moduleRoutes: [
      { method: 'GET', pathTemplate: routeTemplateOf('/b'), sourceFile: 'openapi.json' },
    ],
    observed: [{ ...route, pathAndQuery: '/a', count: 2 }],
    operations: [],
    stopReason: 'completed',
  })
  assert.deepEqual(readRunCoverageSummary(persisted(built)), { kind: 'valid', summary: built })
})

test('each integrity invariant refuses the summary that breaks it', () => {
  const routes = { label: 'routes', known: 4, observed: 3 }
  const cases: [string, unknown, CoverageSummaryViolation][] = [
    ['v1 unsafe', { ...v1, routes: { known: 2 ** 53, inspected: 0 } }, 'unsafe_count'],
    ['v1 fraction', { ...v1, outcomes: { ...v1.outcomes, open: 0.5 } }, 'unsafe_count'],
    ['v1 negative', { ...v1, settledByTier: { ...v1.settledByTier, tier0: -1 } }, 'negative_count'],
    ['v1 excess', { ...v1, routes: { known: 1, inspected: 2 } }, 'observed_exceeds_known'],
    ['v1 completeness', { ...v1, hasUninspectedModules: true }, 'completeness_mismatch'],
    ['v2 unsafe', { ...v2, strata: [{ ...routes, known: 2 ** 53 }] }, 'unsafe_count'],
    ['v2 negative', { ...v2, strata: [{ ...routes, observed: -1 }] }, 'negative_count'],
    ['v2 excess', { ...v2, strata: [{ ...routes, observed: 5 }] }, 'observed_exceeds_known'],
    ['v2 completeness', { ...v2, complete: true }, 'completeness_mismatch'],
    ['v2 vacuous completeness', { ...v2, strata: [], complete: true }, 'completeness_mismatch'],
    ['v2 duplicate', { ...v2, strata: [routes, routes] }, 'duplicate_label'],
    ['v2 open label', { ...v2, strata: [{ ...routes, label: '/api/private' }] }, 'malformed'],
    ['version', { ...v2, schemaVersion: 3 }, 'unsupported_version'],
    ['not a record', 'summary', 'malformed'],
    [
      'unknown lane',
      { ...v1, openFrontierSnapshot: [{ ...settlement.openFrontierSnapshot[0], lane: 'x' }] },
      'malformed',
    ],
  ]
  for (const [name, summary, violation] of cases)
    assert.deepEqual(
      readRunCoverageSummary(persisted(summary)),
      { kind: 'invalid', violation },
      name,
    )
})

test('the portable summary carries exactly its listed fields, at every depth', () => {
  for (const summary of [v1, v2] satisfies RunCoverageSummary[]) {
    const { openFrontierSnapshot: _resumeOnly, ...expected } = summary
    const leaky = {
      ...summary,
      internalNote: 'PRIVATE',
      settledByTier: { ...summary.settledByTier, note: 'PRIVATE' },
      outcomes: { ...summary.outcomes, note: 'PRIVATE' },
    }
    assert.deepEqual(portableCoverageSummary(leaky), expected)
  }
})

const SPEC = (path: string) =>
  JSON.stringify({ openapi: '3.0.0', paths: { [path]: { get: { responses: {} } } } })

test('the surface walk is reused only while the settled tree is unchanged', async t => {
  const root = tempDir(t)
  mkdirSync(join(root, 'api'))
  writeFileSync(join(root, '.gitignore'), '.gitignore\nskipped/\n')
  writeFileSync(join(root, 'api', 'openapi.json'), SPEC('/a'))
  const build = () => buildSurfaceTopology(root, null)
  const routes = () => build().openapiRoutes.records.map(r => r.pathTemplate)
  const settle = () => delay(250) // past the window in which a fresh write is never memoized

  assert.notEqual(build(), build(), 'a tree written just now is walked again')
  await settle()
  const settled = build()
  assert.equal(build(), settled, 'an unchanged settled tree is walked once')

  writeFileSync(join(root, 'api', 'openapi.json'), SPEC('/b')) // same byte length
  assert.deepEqual(routes(), ['/b'])
  await settle()
  build()
  writeFileSync(join(root, 'api', 'extra.json'), SPEC('/c'))
  assert.deepEqual(routes().sort(), ['/b', '/c'], 'an added file is seen')
  await settle()
  build()
  // The ignore file ignores itself, so only its own stamp can show the edit.
  writeFileSync(join(root, '.gitignore'), '.gitignore\napi/\n')
  assert.deepEqual(routes(), [], 'an edited ignore file is applied')
})

test('an aborted walk throws and an unreadable root stays one reported truncation for Phase-0', t => {
  const root = tempDir(t)
  const stop = new Error('stop')
  assert.throws(
    () => buildSurfaceTopology(root, AbortSignal.abort(stop)),
    err => err === stop,
  )
  const signal = new AbortController().signal
  const delta = extractCodeRoutesDelta(
    { root: join(root, 'gone') },
    ['http://app.test'],
    { canRead: () => true },
    signal,
  )
  assert.deepEqual(delta.endpoints, [])
  assert.deepEqual(
    delta.truncations.map(x => [x.dropped, x.reason]),
    [[1, 'unreadable:ENOENT']],
  )
})

test('frontier DDL runs once per connection, and rolled-back DDL is never remembered', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  db.exec('BEGIN')
  new FrontierStore({ db, runId: 'run' })
  db.exec('ROLLBACK')
  const store = new FrontierStore({ db, runId: 'run' })
  assert.equal(store.count(), 0, 'the table exists again after the rollback')

  const ddl: string[] = []
  const exec = db.exec.bind(db)
  t.mock.method(db, 'exec', (sql: string) => {
    ddl.push(sql)
    exec(sql)
  })
  new FrontierStore({ db, runId: 'other' })
  assert.deepEqual(ddl, [], 'a reopened store runs no DDL')
})

test('frontier lanes are closed: a meta checkpoint round-trips, a foreign lane fails closed', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  const store = new FrontierStore({ db, runId: 'run' })
  const checkpoint = {
    itemKey: 'meta:cursor',
    lane: 'meta' as const,
    origin: '',
    classSig: '',
    status: 'open',
    tieKey: '',
    features: {},
    payload: { cursor: 7 },
    attempts: 0,
  }
  store.put(checkpoint)
  const resumed = new FrontierStore({ db, runId: 'run' })
  assert.deepEqual([...resumed.scan({ lane: 'meta' })], [checkpoint])
  assert.equal(resumed.count({ lane: 'lead' }), 0)
  db.exec("UPDATE frontier_items SET lane = 'foreign'")
  assert.throws(() => resumed.get('meta:cursor'), /frontier_items\.lane has an invalid value/)
})

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-coverage-contract-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
