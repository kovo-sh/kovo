/**
 * Coverage-summary contract: the versioned reader refuses every summary that breaks an integrity invariant, the
 * portable projection carries only its listed fields, a corrupt prior summary never hydrates a resumed run, and the two
 * stores behind it (the shared surface walk and the durable frontier) reuse work only while it is still valid. Its
 * `surface` says which routes the run found, requested and proved, and names each one it never requested.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type {
  ProofSettlementState,
  SurfaceDiscoverySource,
} from '../src/server/core/coverage/surface-ledger-types.ts'
import { extractCodeRoutesDelta } from '../src/server/discovery/providers/code-routes.ts'
import { routeTemplateOf } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import { buildSurfaceTopology } from '../src/server/discovery/surface-topology.ts'
import {
  asPriorRun,
  type RestorableSurface,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { buildRunCoverageSummary } from '../src/server/orchestration/run-coverage-summary.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'
import {
  portableCoverageSummary,
  readRunCoverageSummary,
  type CoverageSummaryViolation,
  type RunCoverageSummary,
  type RunCoverageSurface,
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
  surface: {
    kind: 'recorded',
    found: 3,
    requested: 2,
    proved: 1,
    notRequested: ['GET /billing/export'],
  },
  sensorHealth: {
    kind: 'recorded',
    planes: {
      oob: { provisioned: true, hits: 2, unavailable: 0, degraded: false },
      browser_exec: { provisioned: false, hits: 0, unavailable: 0, degraded: false },
      fs_sentinel: { provisioned: false, hits: 0, unavailable: 0, degraded: false },
      db_diff: { provisioned: true, hits: 1, unavailable: 3, degraded: true },
      statement_journal: { provisioned: false, hits: 0, unavailable: 0, degraded: false },
    },
    degradedPlanes: ['db_diff'],
  },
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
    sensorHealth: { kind: 'not_recorded' },
    routes: [
      { ...route, pathTemplate: '/a' },
      { ...route, pathTemplate: '/b' },
    ],
    moduleRoutes: [
      { method: 'GET', pathTemplate: routeTemplateOf('/b'), sourceFile: 'openapi.json' },
    ],
    observed: [{ ...route, pathAndQuery: '/a', count: 2 }],
    checkpoint: { kind: 'absent' },
    secrets: [],
    stopReason: 'completed',
  })
  assert.deepEqual(
    built.surface,
    { kind: 'not_recorded' },
    'no saved route list is not zero routes',
  )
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
    const {
      openFrontierSnapshot: _resumeOnly,
      surface: _routeNames,
      sensorHealth: _hostOnly,
      ...expected
    } = summary
    const leaky = {
      ...summary,
      internalNote: 'PRIVATE',
      settledByTier: { ...summary.settledByTier, note: 'PRIVATE' },
      outcomes: { ...summary.outcomes, note: 'PRIVATE' },
    }
    assert.deepEqual(portableCoverageSummary(leaky), expected)
  }
})

test('a report saved before routes were recorded reads as not recorded, never as zero', () => {
  for (const summary of [v1, v2]) {
    const { surface: _later, ...old } = summary
    assert.deepEqual(readRunCoverageSummary(persisted(old)), {
      kind: 'valid',
      summary: { ...old, surface: { kind: 'not_recorded' } },
    })
  }
})

test('sensor health an older report lacks reads as not recorded, and a torn one is refused', () => {
  const { sensorHealth, ...old } = v1
  assert.deepEqual(readRunCoverageSummary(persisted(old)), {
    kind: 'valid',
    summary: { ...old, sensorHealth: { kind: 'not_recorded' } },
  })
  const cases: [unknown, CoverageSummaryViolation][] = [
    [{ ...sensorHealth, degradedPlanes: [] }, 'completeness_mismatch'],
    [{ ...sensorHealth, planes: {} }, 'malformed'],
    [{ kind: 'healthy' }, 'malformed'],
  ]
  for (const [torn, violation] of cases)
    assert.deepEqual(readRunCoverageSummary(persisted({ ...v1, sensorHealth: torn })), {
      kind: 'invalid',
      violation,
    })
})

test('route counts that do not add up are refused', () => {
  const { surface } = settlement
  const cases: [string, unknown, CoverageSummaryViolation][] = [
    ['more requested than found', { ...surface, requested: 4 }, 'observed_exceeds_known'],
    ['more proved than requested', { ...surface, proved: 3 }, 'observed_exceeds_known'],
    ['a route left out of the list', { ...surface, notRequested: [] }, 'completeness_mismatch'],
    ['a negative count', { ...surface, proved: -1 }, 'negative_count'],
    ['a name that is no text', { ...surface, notRequested: [7] }, 'malformed'],
    ['another kind', { kind: 'zero' }, 'malformed'],
    ['null', null, 'malformed'],
  ]
  for (const [name, broken, violation] of cases)
    assert.deepEqual(
      readRunCoverageSummary(persisted({ ...v1, surface: broken })),
      { kind: 'invalid', violation },
      name,
    )
})

const APP = 'http://app.test'

/** A ledger with short spellings of what a run records on it. */
function surfaceLedger() {
  const ledger = new RunSurfaceLedger()
  let exchanges = 0
  return {
    ledger,
    find: (source: SurfaceDiscoverySource, path: string, origin = APP) =>
      ledger.recordDiscovery({ source, origin, method: 'GET', path }),
    send: (path: string, status = 200, locationTemplate: string | null = null) =>
      ledger.recordExchange({
        ...{
          origin: APP,
          method: 'GET',
          path,
          status,
          locationTemplate,
          credentialBearing: { kind: 'none' } as const,
          wireObservedServedIdParams: [],
          attestedOwners: [],
        },
        exchangeId: `ex-${++exchanges}`,
        universe: { kind: 'canonical' },
        ...{ persona: 'alice', authenticated: true, workerId: 'w', roundId: 'r' },
        liveExemplar: null,
      }),
    prove: (path: string, verdict: ProofSettlementState) =>
      ledger.recordProve({
        ...{ origin: APP, method: 'GET', path, verdict },
        ...{
          oracle: 'cross_tenant_read',
          persona: 'alice',
          attestedOwners: [],
          wireObservedServedIdParams: [],
          reasonCode: null,
        },
      }),
  }
}

/** The `surface` a run reports that saved `saved`, after the round trip through its report body. */
function reported(
  saved: RestorableSurface,
  given: Partial<Parameters<typeof buildRunCoverageSummary>[0]> = {},
): Extract<RunCoverageSurface, { kind: 'recorded' }> {
  const summary = buildRunCoverageSummary({
    sensorHealth: { kind: 'not_recorded' },
    ...{ routes: [], moduleRoutes: [], observed: [], secrets: [], stopReason: 'completed' },
    checkpoint: { kind: 'loaded', surface: saved },
    ...given,
  })
  assert.deepEqual(readRunCoverageSummary(persisted(summary)), { kind: 'valid', summary })
  assert.ok(summary.surface.kind === 'recorded')
  return summary.surface
}

test('found is what a spec, the source or the browser named, never an address an agent guessed', () => {
  const { ledger, find, send } = surfaceLedger()
  find('declared_spec', '/declared')
  find('served_spec', '/served')
  find('source_attested', '/billing/export')
  find('wire_index', '/opened')
  send('/opened')
  send('/guessed')
  find('wire_index', '/guessed-in-browser')
  send('/guessed-in-browser', 404)
  assert.deepEqual(reported(ledger.snapshot()), {
    kind: 'recorded',
    found: 4,
    requested: 1,
    proved: 0,
    notRequested: ['GET /billing/export', 'GET /declared', 'GET /served'],
  })
})

test("requested is this run's own requests: a prior run's answers and proofs never count", () => {
  const { ledger, find, send, prove } = surfaceLedger()
  for (const path of ['/a', '/b/{id}', '/c']) find('declared_spec', path)
  send('/a', 500)
  prove('/c', { kind: 'kernel_judged', outcome: 'enforced_control' })
  const saved = ledger.snapshot()
  assert.deepEqual(reported(saved).notRequested, ['GET /b/:id'])
  const copied = asPriorRun(saved)
  const { requested, proved, found } = reported(copied)
  assert.deepEqual([found, requested, proved], [3, 0, 0])
  // An exchange the run recorded is a request, also where the ledger holds no answer to it.
  const observed = [{ origin: APP, method: 'GET', pathAndQuery: '/b/42?full=1', count: 1 }]
  assert.deepEqual(reported(copied, { observed }).notRequested, ['GET /a', 'GET /c'])
})

test('proved is a proof that came to a judgment, whatever it was', () => {
  const { ledger, find, send, prove } = surfaceLedger()
  const verdicts: [string, ProofSettlementState][] = [
    ['/confirmed', { kind: 'confirmed', receiptId: 'rc-1' }],
    ['/enforced', { kind: 'kernel_judged', outcome: 'enforced_control' }],
    ['/left-open', { kind: 'kernel_judged', outcome: 'open' }],
    ['/unarmed', { kind: 'host_unarmed', outcome: 'open' }],
    ['/failed', { kind: 'host_unarmed', outcome: 'transient_error' }],
  ]
  for (const [path, verdict] of verdicts) {
    find('declared_spec', path)
    send(path)
    prove(path, verdict)
  }
  const { found, requested, proved } = reported(ledger.snapshot())
  assert.deepEqual([found, requested, proved], [5, 5, 3])
})

test('a route known with and without its path prefix counts once, by the prefixed address', () => {
  const byRedirect = surfaceLedger()
  byRedirect.find('source_attested', '/home')
  byRedirect.send('/home', 302, '/en/home') // the app's own word that `/en` is a prefix
  byRedirect.send('/en/home')
  for (const path of ['/users', '/orders', '/en/orders', '/plans'])
    byRedirect.find('source_attested', path)
  byRedirect.send('/en/users')
  byRedirect.send('/orders', 404) // the wrong address: the route itself was never requested
  byRedirect.send('/users', 404)
  assert.deepEqual(reported(byRedirect.ledger.snapshot()), {
    kind: 'recorded',
    found: 5,
    requested: 3,
    proved: 0,
    // No answer says yet that `/en/orders` is where `/orders` is served, so both are listed: one was requested.
    notRequested: ['GET /en/orders', 'GET /plans'],
  })

  const bySpec = surfaceLedger()
  bySpec.ledger.recordMount({ kind: 'served_spec', origin: APP, path: '/api' })
  bySpec.find('served_spec', '/api/users')
  bySpec.find('source_attested', '/users')
  bySpec.send('/api/users')
  bySpec.send('/users', 404)
  const { found, notRequested } = reported(bySpec.ledger.snapshot())
  assert.deepEqual([found, notRequested], [1, []])
})

test('a route with and without its prefix still counts once after a pause, and a copied answer never joins them', () => {
  const { ledger, find, send, prove } = surfaceLedger()
  ledger.recordMount({ kind: 'served_spec', origin: APP, path: '/api' })
  find('served_spec', '/api/users')
  find('source_attested', '/users')
  send('/api/users')
  send('/users', 404)
  find('source_attested', '/home')
  send('/home', 302, '/en/home') // the app's own redirect
  find('source_attested', '/en/home')
  send('/en/home')
  prove('/api/users', { kind: 'kernel_judged', outcome: 'enforced_control' })
  const once = { kind: 'recorded', found: 2, requested: 2, proved: 1, notRequested: [] }
  let saved: RestorableSurface = ledger.snapshot()
  assert.deepEqual(reported(saved), once, 'the run never paused')

  /** The run paused, and goes on in a new session. */
  const resume = (from: RestorableSurface) => {
    const next = new RunSurfaceLedger()
    next.restore(from)
    return next.snapshot()
  }
  for (const pauses of [1, 2]) {
    saved = resume(saved)
    assert.deepEqual(reported(saved), once, `after pause ${pauses}`)
  }
  // Another run's answers do not say what this run's app serves, however often this run pauses.
  const copied = asPriorRun(ledger.snapshot())
  for (const surface of [copied, resume(resume(copied))])
    assert.deepEqual(reported(surface), {
      ...{ kind: 'recorded', found: 4, requested: 0, proved: 0 },
      notRequested: ['GET /api/users', 'GET /en/home', 'GET /home', 'GET /users'],
    })
})

test('a page nobody requested is listed, also where an API route under a prefix has its name', () => {
  const { ledger, find, send, prove } = surfaceLedger()
  ledger.recordMount({ kind: 'served_spec', origin: APP, path: '/api' })
  find('served_spec', '/api/users')
  find('source_attested', '/users')
  assert.deepEqual(reported(ledger.snapshot()).notRequested, ['GET /api/users', 'GET /users'])
  send('/api/users')
  prove('/api/users', { kind: 'kernel_judged', outcome: 'enforced_control' })
  assert.deepEqual(reported(ledger.snapshot()), {
    ...{ kind: 'recorded', found: 2, requested: 1, proved: 1 },
    notRequested: ['GET /users'],
  })
})

test('two routes that only look alike stay two', () => {
  const { ledger, find, send } = surfaceLedger()
  find('source_attested', '/users')
  find('source_attested', '/admin/users')
  send('/admin/users')
  assert.deepEqual(reported(ledger.snapshot()).notRequested, ['GET /users'], 'no app word on it')

  const served = surfaceLedger()
  served.ledger.recordMount({ kind: 'served_spec', origin: APP, path: '/api' })
  for (const path of ['/health', '/api/health']) served.find('source_attested', path)
  served.send('/health')
  const { found, notRequested } = reported(served.ledger.snapshot())
  assert.deepEqual([found, notRequested], [2, ['GET /api/health']], 'served at the root too')
})

test('secrets are removed from the names, and two origins are told apart', () => {
  const { ledger, find } = surfaceLedger()
  const key = `sk_live_${'a1'.repeat(12)}`
  find('declared_spec', `/hooks/${key}`)
  find('declared_spec', '/invite/orchid-lantern')
  const secrets = [{ value: 'orchid-lantern', placeholder: '[persona:alice:secret]' }]
  const text = JSON.stringify(reported(ledger.snapshot(), { secrets }))
  assert.ok(!text.includes(key) && !text.includes('orchid-lantern'), text)
  assert.match(text, /GET \/hooks\//)

  find('declared_spec', '/hooks', 'http://other.test')
  assert.ok(reported(ledger.snapshot()).notRequested.includes('GET http://other.test/hooks'))
})

test('a long list is saved whole', () => {
  const { ledger, find } = surfaceLedger()
  const words = Array.from({ length: 1500 }, (_, i) =>
    [...String(i)].map(digit => 'abcdefghij'[Number(digit)]).join(''),
  )
  for (const word of words) find('source_attested', `/${word}/list`)
  const { found, notRequested } = reported(ledger.snapshot())
  assert.deepEqual([found, new Set(notRequested).size], [1500, 1500])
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
