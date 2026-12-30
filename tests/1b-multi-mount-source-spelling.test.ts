/**
 * A route the source spells without its mount, on an app that serves it under one mount or several (Rung 1, hermetic,
 * `$0`, < 5s), over the real surface ledger. Each mount is a route of its own in all three readers: the unsent writes, the
 * unproved operations and the run's coverage report.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { MethodSiblingFrontier } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import { mountedSpellingsOf } from '../src/server/engine/coding-swarm/mounted-source-spelling.ts'
import { ParamFrontier } from '../src/server/engine/coding-swarm/param-frontier.ts'
import { unprovedOperationsOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { buildRunCoverageSummary } from '../src/server/orchestration/run-coverage-summary.ts'

const APP = 'http://app-a.test'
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
      ...{ locationTemplate: null, wireObservedServedIdParams: [], attestedOwners: [] },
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
  const personas = ['mia', 'max'].map(id => ({ id, authenticated: true }))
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
      return new MethodSiblingFrontier(personas).read(operations, observed).unsentMutating
    },
    unproved: () => {
      const { operations, mounts: observed } = ledger.snapshot()
      return unprovedOperationsOf(operations, observed, new ParamFrontier(ledger))
    },
    /** The routes the report found: the source one, under each mount it counts at. */
    report: () => {
      const { surface } = buildRunCoverageSummary({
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
    assert.deepEqual(opsOf(app.unproved().sourceRoutes), [ON_A])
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
    assert.deepEqual(opsOf(app.unproved().sourceRoutes), [SPELLED])
    assert.deepEqual(app.report().notRequested, [SPELLED])

    app.send('DELETE /a/items/7', 'mia', 204)
    assert.deepEqual(opsOf(app.unsent()), [ON_B])
    assert.deepEqual(app.report(), { found: 2, requested: 1, proved: 0, notRequested: [ON_B] })
  })

  it('a verdict under one mount settles nothing under the other', () => {
    const app = appServing('/a', '/b')
    app.send('DELETE /a/items/7', 'mia', 204)
    app.judge('DELETE /a/items/7', 'mia')
    assert.deepEqual(opsOf(app.unproved().sourceRoutes), [ON_B])
    assert.deepEqual(app.report(), { found: 2, requested: 1, proved: 1, notRequested: [ON_B] })
  })

  it('a refused collection opens the item of its own mount alone', () => {
    const app = appServing('/a', '/b')
    app.name(ON_A)
    app.send('GET /a/items', 'max', 403)
    const rows = app.unproved().deleteBesideCollection403
    assert.deepEqual(
      rows.map(r => [r.op, r.collection, r.refusedPersonas]),
      [[ON_A, '/a/items', ['max']]],
    )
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
      app.unsent().map(r => [r.op, r.sibling2xxPersonas]),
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
    const { open, sourceRoutes } = app.unproved()
    const deletes = open.filter(r => r.method === 'DELETE')
    assert.deepEqual(
      deletes.map(r => [r.pathTemplate, r.answeringPersonas, r.proveAttempts]),
      [
        ['/a/items/:id', { mia: [204] }, 1],
        ['/b/items/:id', { max: [204] }, 0],
      ],
    )
    assert.deepEqual(opsOf(sourceRoutes), [ON_B])

    // `mia`'s verdict under `/a` answers neither for `max` there nor for anyone under `/b`.
    app.send('DELETE /a/items/7', 'max', 204)
    assert.deepEqual(opsOf(app.unproved().sourceRoutes), [ON_A, ON_B])
    const { found, requested, proved } = app.report()
    assert.deepEqual([found, requested, proved], [2, 2, 1])
  })
})
