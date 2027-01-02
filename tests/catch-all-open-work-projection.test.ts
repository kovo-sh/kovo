/**
 * A declared catch-all route leaves the open work once a concrete path beneath it showed a route, and only then
 * (Rung 1, hermetic, `$0`), over the real surface ledger and both open-work readers.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type {
  ProofSettlementState,
  SurfaceOperationRecord,
} from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  catchAllProjectionOf,
  isMatchableCatchAllTemplate,
} from '../src/server/engine/coding-swarm/catch-all-projection.ts'
import { MethodSiblingFrontier } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import { ParamFrontier } from '../src/server/engine/coding-swarm/param-frontier.ts'
import {
  openOperationsOf,
  openOpOf,
} from '../src/server/engine/coding-swarm/unproved-operations.ts'

const APP = 'http://app-a.test'
const OTHER_APP = 'http://app-b.test'
/** As the ledger keys them, whatever the source calls the parameter. */
const [READ, WRITE] = ['GET /dav/*', 'POST /files/*']

const splitOp = (op: string) => {
  const [method, path] = op.split(' ') as [string, string]
  return { method, path }
}

function appDeclaring(...ops: string[]) {
  const ledger = new RunSurfaceLedger()
  let exchanges = 0
  for (const op of ops) {
    const out = ledger.recordDiscovery({ source: 'source_attested', origin: APP, ...splitOp(op) })
    assert.equal(out.kind, 'recorded')
  }
  const records = () => ledger.snapshot().operations
  /** The open operations and the unsent ones, read over `operations`. */
  const listed = (operations: readonly SurfaceOperationRecord[] = records()) => {
    const siblings = new MethodSiblingFrontier().read(operations, [])
    return {
      open: openOperationsOf(operations, [], new ParamFrontier(ledger), ['mia', 'max']).map(
        openOpOf,
      ),
      unsent: [...siblings.unsentMutating, ...siblings.unsentSourceReads].map(r => r.op),
    }
  }
  return {
    records,
    listed,
    send: (op: string, status: number, origin = APP) => {
      const id = `x${++exchanges}`
      const out = ledger.recordExchange({
        ...{ origin, ...splitOp(op), persona: 'mia', status, authenticated: true },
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
    },
    prove: (op: string, verdict: ProofSettlementState) => {
      const out = ledger.recordProve({
        ...{ origin: APP, ...splitOp(op), persona: 'mia', oracle: 'intra_tenant_rbac' },
        ...{ wireObservedServedIdParams: [], attestedOwners: [], verdict, reasonCode: null },
      })
      assert.equal(out.kind, 'recorded')
    },
    isListed: (op: string, operations?: readonly SurfaceOperationRecord[]) => {
      const { open, unsent } = listed(operations)
      assert.equal(open.includes(op), unsent.includes(op), `both lists agree on ${op}`)
      return open.includes(op)
    },
  }
}

describe('a declared catch-all nobody sent', () => {
  it('leaves both lists once a concrete path beneath it is served or refused; the ledger keeps it', () => {
    const app = appDeclaring('GET /dav/*path', 'POST /files/[...path]')
    assert.deepEqual(app.listed(), { open: [READ, WRITE], unsent: [WRITE, READ] })
    app.send('GET /dav/a/b.txt', 200)
    app.send('POST /files/doc/1', 403)
    assert.deepEqual(app.listed(), {
      open: ['GET /dav/a/b.txt', 'POST /files/doc/:id'],
      unsent: [],
    })
    const kept = app.records().filter(o => o.sources.length > 0)
    assert.deepEqual(
      kept.map(o => [o.identity.operation.key, o.answers.length]),
      [
        [READ, 0],
        [WRITE, 0],
      ],
    )
  })

  for (const status of [204, 302, 400, 401, 405, 422])
    it(`leaves them on a ${status}`, () => {
      const app = appDeclaring(WRITE)
      app.send('POST /files/foo/bar', status)
      assert.equal(app.isListed(WRITE), false)
      assert.ok(app.listed().open.includes('POST /files/foo/bar'))
    })

  for (const status of [404, 429, 500, 502, 503])
    it(`stays on a ${status}, which shows no route`, () => {
      const app = appDeclaring(WRITE)
      app.send('POST /files/foo/bar', status)
      assert.equal(app.isListed(WRITE), true)
    })

  it('leaves them on a settled proof, never on one left open or unarmed', () => {
    const app = appDeclaring(WRITE)
    app.send('POST /files/foo/bar', 500)
    app.prove('POST /files/foo/bar', { kind: 'host_unarmed', outcome: 'transient_error' })
    app.prove('POST /files/foo/bar', { kind: 'kernel_judged', outcome: 'open' })
    assert.equal(app.isListed(WRITE), true)
    app.prove('POST /files/foo/bar', { kind: 'confirmed', receiptId: 'r1' })
    assert.equal(app.isListed(WRITE), false)
  })

  it('stays when only another run reached the concrete path', () => {
    const app = appDeclaring(WRITE)
    app.send('POST /files/foo/bar', 200)
    app.prove('POST /files/foo/bar', { kind: 'confirmed', receiptId: 'r1' })
    const earlier = app.records().map(o => ({
      ...o,
      answers: o.answers.map(a => ({ ...a, phase: 'prior_run' as const })),
      proofs: o.proofs.map(p => ({ ...p, phase: 'prior_run' as const })),
    }))
    assert.equal(app.isListed(WRITE, earlier), true)
  })

  it('stays on another prefix, method or origin, and on its bare prefix', () => {
    const app = appDeclaring(READ)
    app.send('GET /other/a', 200)
    app.send('GET /davx/a', 200)
    app.send('GET /dav', 200)
    app.send('POST /dav/a', 200)
    app.send('GET /dav/a', 200, OTHER_APP)
    assert.equal(app.isListed(READ), true)
  })

  it('stays when a more specific declared route is what answered', () => {
    const app = appDeclaring('GET /files/*', 'GET /files/health', 'GET /files/private/*')
    app.send('GET /files/health', 200)
    app.send('GET /files/private/a', 200)
    assert.equal(app.isListed('GET /files/*'), true)
    assert.equal(app.isListed('GET /files/private/*'), false)
    app.send('GET /files/a', 200)
    assert.equal(app.isListed('GET /files/*'), false)
  })

  it('stays when the path is another declared route below a mount', () => {
    const app = appDeclaring('GET /api/*', 'GET /users')
    app.send('GET /api/users', 200)
    assert.equal(app.isListed('GET /api/*'), true)
    app.send('GET /api/proxy/x', 200)
    assert.equal(app.isListed('GET /api/*'), false)
  })

  it('stays when it takes the whole site', () => {
    const app = appDeclaring('GET /*')
    app.send('GET /dav/a', 200)
    assert.equal(app.isListed('GET /*'), true)
  })

  it('keeps its own row once a request or a proof named it as spelled', () => {
    const app = appDeclaring(READ)
    app.send('GET /dav/a', 200)
    app.prove(READ, { kind: 'kernel_judged', outcome: 'open' })
    const own = app.records().find(o => o.identity.operation.key === READ)
    assert.ok(own !== undefined)
    assert.equal(catchAllProjectionOf(app.records()).hides(own), false)
    assert.ok(app.listed().open.includes(READ))
  })
})

it('tells a catch-all with a literal prefix from any other template', () => {
  for (const template of ['/dav/*path', '/dav/*', '/orgs/:id/files/*path'])
    assert.equal(isMatchableCatchAllTemplate(template), true, template)
  for (const template of ['/', '/*', '/*path', '/:id/*path', '/dav', '/dav/:id', '/dav/*path/meta'])
    assert.equal(isMatchableCatchAllTemplate(template), false, template)
})

describe('a declared WebSocket catch-all', () => {
  it('leaves the lists once a concrete socket beneath it opened, and stays while none did', () => {
    const app = appDeclaring('WS /live/*path')
    const hides = () => {
      const records = app.records()
      const { hides } = catchAllProjectionOf(records)
      return records.filter(hides).map(o => o.identity.operation.template)
    }
    app.send('WS /live/a', 404)
    assert.deepEqual(hides(), [])
    app.send('WS /live/a', 101)
    assert.deepEqual(hides(), ['/live/*'])
  })
})
