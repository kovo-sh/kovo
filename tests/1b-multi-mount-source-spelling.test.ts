/**
 * A route the source spells without its mount, on an app that serves it under one mount or several (Rung 1, hermetic,
 * `$0`, < 5s), over the real surface ledger. Each mount is a route of its own in all three readers: the unsent writes, the
 * unproved operations and the run's coverage report.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ObservedMountKind } from '../src/server/core/coverage/surface-ledger-types.ts'
import { freezeObservedAuthCustodyFacts } from '../src/server/core/http/auth-custody-facts.ts'
import { MethodSiblingFrontier } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import {
  mountedSpellingsOf,
  seedAuthCustodyRoutes,
} from '../src/server/engine/coding-swarm/mounted-source-spelling.ts'
import { ParamFrontier } from '../src/server/engine/coding-swarm/param-frontier.ts'
import { openOperationsOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { buildRunCoverageSummary } from '../src/server/orchestration/run-coverage-summary.ts'
import { accessFactsOn, accessOpenOps } from './helpers/open-rows.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const APP = 'http://app-a.localhost'
const SPELLED = 'DELETE /items/:id'
const ON_A = 'DELETE /a/items/:id'
const ON_B = 'DELETE /b/items/:id'

const splitOp = (op: string) => {
  const [method, path] = op.split(' ') as [string, string]
  return { method, path }
}

/** Source spells `DELETE /items/{id}`; the app answers `404` there and serves the item under each of `mounts`. */
function appServing(...mounts: string[]) {
  const ledger = new RunSurfaceLedger()
  let exchanges = 0
  const send = (op: string, persona: string, status: number) => {
    const id = `x${++exchanges}`
    const out = ledger.recordExchange({
      ...{ origin: APP, ...splitOp(op), persona, status, authenticated: true },
      ...{
        locationTemplate: null,
        credentialBearing: { kind: 'none' } as const,
        wireObservedServedIdParams: [],
        attestedOwners: [],
      },
      ...{ exchangeId: id, workerId: 'w1', roundId: id, liveExemplar: null },
      universe: { kind: 'canonical' },
    })
    assert.equal(out.kind, 'recorded')
  }
  const judge = (op: string, persona: string) => {
    const out = ledger.recordProve({
      ...{ origin: APP, ...splitOp(op), persona, oracle: 'intra_tenant_rbac' },
      ...{ wireObservedServedIdParams: [], attestedOwners: [] },
      verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
      reasonCode: 'public_operation_veto',
    })
    assert.equal(out.kind, 'recorded')
  }
  ledger.recordDiscovery({ source: 'source_attested', origin: APP, ...splitOp(SPELLED) })
  send('GET /items/7', 'mia', 404)
  for (const path of mounts) {
    assert.equal(ledger.recordMount({ kind: 'served_spec', origin: APP, path }).kind, 'recorded')
    send(`GET ${path}/items/7`, 'mia', 200)
  }
  return {
    send,
    /** A spec the app serves names `op`: on record, though nobody sent it. */
    name: (op: string) => {
      const out = ledger.recordDiscovery({ source: 'served_spec', origin: APP, ...splitOp(op) })
      assert.equal(out.kind, 'recorded')
    },
    judge,
    spellings: () => {
      const { operations, mounts: observed } = ledger.snapshot()
      const source = operations.find(o => o.identity.operation.key === SPELLED)
      assert.ok(source !== undefined)
      return mountedSpellingsOf(operations, observed)(source).map(m => m.operation.key)
    },
    unsent: () => {
      const { operations, mounts: observed } = ledger.snapshot()
      return new MethodSiblingFrontier().read(operations, observed).unsentMutating
    },
    /** The open operations, and the `DELETE`s among them whose access claim is open: the source route alone names any. */
    unproved: () => {
      const { operations, mounts: observed } = ledger.snapshot()
      const open = openOperationsOf(operations, observed, new ParamFrontier(ledger), [])
      return { open, deletes: accessOpenOps(open).filter(op => op.startsWith('DELETE ')) }
    },
    /** The routes the report found: the source one, under each mount it counts at. */
    report: () => {
      const { surface } = buildRunCoverageSummary({
        sensorHealth: { kind: 'not_recorded' },
        ...{ routes: [], moduleRoutes: [], observed: [], secrets: [], stopReason: 'completed' },
        checkpoint: { kind: 'loaded', surface: ledger.snapshot() },
      })
      assert.ok(surface.kind === 'recorded')
      const { found, requested, proved, notRequested } = surface
      return { found, requested, proved, notRequested }
    },
  }
}

const opsOf = (rows: readonly { readonly op: string }[]): string[] => rows.map(r => r.op)

describe('(a) one mount', () => {
  it('spells the route under it, open until sent there', () => {
    const app = appServing('/a')
    assert.deepEqual(app.spellings(), [ON_A])
    assert.deepEqual(opsOf(app.unsent()), [ON_A])
    assert.deepEqual(app.unproved().deletes, [ON_A])
    // No mount has the `DELETE` on record yet: the report lists it as spelled.
    assert.deepEqual(app.report().notRequested, [SPELLED])

    app.send('DELETE /a/items/7', 'mia', 204)
    assert.deepEqual(app.unsent(), [])
    assert.deepEqual(app.report(), { found: 1, requested: 1, proved: 0, notRequested: [] })
  })

  it('leaves the route as spelled where no mount serves it, or the app serves it unmounted too', () => {
    assert.deepEqual(appServing().spellings(), [])
    assert.deepEqual(opsOf(appServing().unsent()), [SPELLED])
    const both = appServing('/a', '/b')
    both.send('GET /items/8', 'max', 200)
    assert.deepEqual(both.spellings(), [])
    assert.deepEqual(opsOf(both.unsent()), [SPELLED])
  })
})

describe('(b) two mounts, sent under one', () => {
  it('lists only the mount it was not sent under, and never counts the route as done', () => {
    const app = appServing('/a', '/b')
    assert.deepEqual(app.spellings(), [ON_A, ON_B])
    // Neither mount has the `DELETE` on record yet: one open route, as spelled.
    assert.deepEqual(opsOf(app.unsent()), [SPELLED])
    assert.deepEqual(app.unproved().deletes, [SPELLED])
    assert.deepEqual(app.report().notRequested, [SPELLED])

    app.send('DELETE /a/items/7', 'mia', 204)
    assert.deepEqual(opsOf(app.unsent()), [ON_B])
    assert.deepEqual(app.report(), { found: 2, requested: 1, proved: 0, notRequested: [ON_B] })
  })

  it('a verdict under one mount settles nothing under the other', () => {
    const app = appServing('/a', '/b')
    app.send('DELETE /a/items/7', 'mia', 204)
    app.judge('DELETE /a/items/7', 'mia')
    assert.deepEqual(app.unproved().deletes, [ON_B])
    assert.deepEqual(app.report(), { found: 2, requested: 1, proved: 1, notRequested: [ON_B] })
  })
})

it('(c) two mounts, sent under both: nothing is left unsent and both count', () => {
  const app = appServing('/a', '/b')
  app.send('DELETE /a/items/7', 'mia', 204)
  app.send('DELETE /b/items/7', 'mia', 403)
  assert.deepEqual(app.unsent(), [])
  assert.deepEqual(app.report(), { found: 2, requested: 2, proved: 0, notRequested: [] })
})

describe('(d) each mount keeps its own personas', () => {
  it('an unsent write names who its own mount served', () => {
    const app = appServing('/a', '/b')
    app.name(ON_A)
    app.send('GET /b/items/7', 'max', 200)
    assert.deepEqual(
      app.unsent().map(r => [r.op, r.siblingActedPersonas]),
      [
        [ON_A, ['mia']],
        [ON_B, ['mia', 'max']],
      ],
    )
  })

  it('an open operation holds the answers and verdicts of its own mount', () => {
    const app = appServing('/a', '/b')
    app.send('DELETE /a/items/7', 'mia', 204)
    app.send('DELETE /b/items/7', 'max', 204)
    app.judge('DELETE /a/items/7', 'mia')
    const { open, deletes } = app.unproved()
    const rows = open.filter(r => r.method === 'DELETE')
    assert.deepEqual(
      rows.map(r => [r.pathTemplate, r.answeringPersonas, r.proveAttempts]),
      [
        ['/a/items/:id', { mia: [204] }, 1],
        ['/b/items/:id', { max: [204] }, 0],
      ],
    )
    assert.deepEqual(deletes, [ON_B])

    // `mia`'s verdict closes the row under `/a`, where `max` stays a fact, and nothing under `/b`.
    app.send('DELETE /a/items/7', 'max', 204)
    assert.deepEqual(app.unproved().deletes, [ON_B])
    assert.deepEqual(accessFactsOn(app.unproved().open, ON_A), ['max:unjudged'])
    const { found, requested, proved } = app.report()
    assert.deepEqual([found, requested, proved], [2, 2, 1])
  })
})

/** Source spells `GET /items`, `404` as spelled and `200` under `/ctx`; `path` is all the run saw of a mount. */
function sightedAt(kind: ObservedMountKind, path: string, mountedStatus = 200): string[] {
  const ledger = new RunSurfaceLedger()
  ledger.recordDiscovery({ source: 'source_attested', origin: APP, method: 'GET', path: '/items' })
  for (const [at, status] of [
    ['/items', 404],
    ['/ctx/items', mountedStatus],
  ] as const)
    ledger.recordExchange({
      ...{ origin: APP, method: 'GET', path: at, persona: 'mia', status, authenticated: true },
      ...{
        locationTemplate: null,
        credentialBearing: { kind: 'none' } as const,
        wireObservedServedIdParams: [],
        attestedOwners: [],
      },
      ...{ exchangeId: at, workerId: 'w1', roundId: at, liveExemplar: null },
      universe: { kind: 'canonical' },
    })
  assert.equal(ledger.recordMount({ kind, origin: APP, path }).kind, 'recorded')
  const { operations, mounts } = ledger.snapshot()
  return mountedSpellingsOf(operations, mounts)(operations[0]!).map(m => m.operation.key)
}

describe('(e) a root redirect or a sign-in path as a mount', () => {
  it('mounts a route once the app answered beneath that very path', () => {
    for (const kind of ['root_redirect', 'auth_path'] as const) {
      assert.deepEqual(sightedAt(kind, '/ctx/'), ['GET /ctx/items'], kind)
      assert.deepEqual(sightedAt(kind, '/ctx/', 404), [], kind)
      // A page under a mount never names the mount.
      assert.deepEqual(sightedAt(kind, '/ctx/login'), [], kind)
    }
  })
})

describe('(f) the sign-in routes the host used before the run', () => {
  const SECRET = 'eyJhbGciOiJIUzI1NiJ9_abc123'
  const factLog = () =>
    new HostFactLog({
      authCustodyFacts: freezeObservedAuthCustodyFacts({
        verifiedLoginTargets: [
          { origin: APP, method: 'POST', path: '/api/auth/login' },
          { origin: APP, method: 'POST', path: `/magic/${SECRET}` },
          { origin: 'http://idp.test', method: 'POST', path: '/token' },
        ],
        idpOrigins: ['http://idp.test'],
        attestedPrincipalValues: [],
        authLifecycleNamespaces: ['cookie:sid'],
        publicRoutes: [],
      }),
    })
  const OPENED = ['POST /api/auth/login', 'POST /magic/:id']

  it("open on the run's own origins, method and path alone, and survive a checkpoint", () => {
    const ledger = new RunSurfaceLedger()
    assert.equal(seedAuthCustodyRoutes(ledger, factLog().authCustody(), [], [APP]), 2)
    const { operations, mounts } = ledger.snapshot()
    assert.deepEqual(
      operations.map(o => [o.identity.operation.key, o.sources, o.answers]),
      OPENED.map(op => [op, ['auth_custody'], []]),
    )
    assert.deepEqual(
      mounts.map(m => [m.kind, m.path]),
      [
        ['auth_path', '/api/auth/login'],
        ['auth_path', '/magic/:id'],
      ],
    )
    const saved = surfaceCheckpointOf(ledger.snapshot())
    assert.doesNotMatch(JSON.stringify(saved), new RegExp(`${SECRET}|idp\\.test`))
    const read = parseSurfaceCheckpoint(saved)
    assert.ok(read.kind === 'loaded')
    assert.deepEqual(read.surface.operations[0]!.sources, ['auth_custody'])
  })

  it('open nothing when the run observed no sign-in', () => {
    const ledger = new RunSurfaceLedger()
    assert.equal(seedAuthCustodyRoutes(ledger, new HostFactLog({}).authCustody(), [], [APP]), 0)
    assert.deepEqual(ledger.snapshot().operations, [])
  })

  it('are in the real run ledger at session start', async t => {
    const rt = await createSeamScanRuntime({
      target: APP,
      personas: { bob: { headers: { 'x-persona': 'bob' }, tenant: 't1', role: 'member' } },
      seedTemplates: [],
    })
    let closeBridge = async (): Promise<void> => {}
    t.after(async () => {
      await closeBridge()
      await rt.dispose()
    })
    const { seam, run } = rt.cell
    assert.ok(seam.swarmRuntime)
    const swarmRuntime = { ...seam.swarmRuntime, factLog: factLog() }
    const bridge = buildCodingSwarmRuntimeFromSeam({ ...seam, swarmRuntime }, { id: run.id })
    closeBridge = async () => void (await bridge.close())
    assert.deepEqual(
      bridge.runtime.surfaceLedger.snapshot().operations.map(o => o.identity.operation.key),
      OPENED,
    )
    assert.equal(bridge.snapshot().counters['surface.auth_custody_routes_seeded'], 2)
  })
})
