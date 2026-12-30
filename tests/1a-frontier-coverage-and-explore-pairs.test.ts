/**
 * What the open-work list reads off the wire (Rung 1, `$0`, no internal mocks): a signed-out redirect is no coverage of a
 * route, and an explored answer that showed another persona's canary names its owner, on the row and in the row's place.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { redirectTargetOf } from '../src/server/core/http/redirect-location.ts'
import type { ExploreForeignCanaryHit } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  renderFrontierItem,
  wireStateOf,
  type FrontierItem,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import {
  foreignCanaryHitsOf,
  ownedPersonaCanariesOf,
  ownedPlantedCanariesOf,
} from '../src/server/verify/coding-prove/prove-explore-foreign-canary.ts'

const ORIGIN = 'https://app-a.test'
const redirectTo = (location: string, status: number) =>
  redirectTargetOf({ status, headers: { location }, requestUrl: ORIGIN }, part => part)
const SEED = 'planted-seed-4be1'
const MINT = 'round-mint-77aa'

const PERSONAS = [
  { id: 'ada', role: 'admin', seedMarkers: [SEED] },
  { id: 'abe', role: 'admin', seedMarkers: [SEED] },
  { id: 'bob', role: 'member' },
  { id: 'cy', role: 'member' },
  { id: 'opal', role: 'Billing Wizard' }, // no declared rank
].map(p => ({ ...p, tenant: 'tenant-a', authenticated: true }))
const ROSTER = [
  ...PERSONAS,
  { id: 'anonymous', role: null, tenant: null, authenticated: false },
] as const

type OperationItem = Extract<FrontierItem, { kind: 'operation' }>

function surface(t: TestContext, ledger = new RunSurfaceLedger()) {
  const plane = mkdtempSync(join(tmpdir(), 'kovo-p81-1a-'))
  t.after(() => rmSync(plane, { recursive: true, force: true }))
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, personas: ROSTER },
    ...{ counter: () => {}, onAnomaly: () => {} },
  })
  let n = 0
  const spelled = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { method, path }
  }
  /** One explored exchange, its canary hits read off the body by the production matcher. */
  const explore = (
    op: string,
    persona: string,
    status: number,
    o: { body?: string; to?: string; mintedBy?: string } = {},
  ): readonly ExploreForeignCanaryHit[] => {
    const id = `x${++n}`
    const { method, path } = spelled(op)
    const responseBody = o.body ?? ''
    const actorTenant = ROSTER.find(p => p.id === persona)?.tenant ?? null
    const mints =
      o.mintedBy === undefined
        ? []
        : [{ handle: '[canary]', plaintext: MINT, ownerPersona: o.mintedBy }]
    const foreignCanaryHits = foreignCanaryHitsOf(
      { actorPersona: persona, actorTenant, pathAndQuery: path, responseBody, requestBody: '' },
      responseBody,
      [...ownedPlantedCanariesOf(PERSONAS), ...ownedPersonaCanariesOf(mints, PERSONAS)],
    )
    adapter.foldExplore({
      ...{ plane, workerId: 'w1', roundId: id, personaCount: ROSTER.length },
      exchanges: [
        {
          ...{ method, path, persona, status, exchangeId: id, foreignCanaryHits },
          ...{ bodyDigest: id, bytes: responseBody.length, previewBytes: responseBody },
          ...(o.to === undefined ? {} : { redirectTarget: redirectTo(o.to, status) }),
        },
      ],
    } as unknown as Parameters<RunSurfaceAdapter['foldExplore']>[0])
    return foreignCanaryHits
  }
  const prove = (op: string, persona: string, attestedOwners: string[], settles: boolean) =>
    ledger.recordProve({
      ...{ origin: ORIGIN, ...spelled(op), oracle: 'intra_tenant_rbac', persona, attestedOwners },
      wireObservedServedIdParams: [],
      verdict: { kind: 'kernel_judged', outcome: settles ? 'enforced_control' : 'open' },
      reasonCode: settles ? 'public_operation_veto' : null,
    })
  const items = () => adapter.frontier().filter((i): i is OperationItem => i.kind === 'operation')
  const nameOf = (i: OperationItem) => `${i.row.method} ${i.row.pathTemplate}`
  const item = (op: string): OperationItem => {
    const found = items().find(i => nameOf(i) === op)
    assert.ok(found !== undefined, op)
    return found
  }
  return {
    ...{ adapter, ledger, explore, prove, item },
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(op => ({ method: spelled(op).method, pathTemplate: spelled(op).path })),
      ),
    order: () => items().map(nameOf),
    cells: (op: string) => renderFrontierItem(item(op), 'open').split('\t'),
  }
}

describe('a signed-out redirect', () => {
  it('never marks an operation redirect-only, and stays listed as the raw answer it is', t => {
    const s = surface(t)
    s.explore('POST /orders', 'anonymous', 302, { to: '/welcome' })
    const { row } = s.item('POST /orders')
    assert.equal(row.personaCoverage, 'unserved')
    assert.deepEqual(row.answeringPersonas, { anonymous: [302] })
    assert.deepEqual(row.redirectLocations, ['/welcome'])
    assert.deepEqual(s.adapter.coverage().unproved_redirect_only, [], 'both reads agree')
  })

  it('never moves a write behind the others beside a served sibling', t => {
    const s = surface(t)
    s.source('DELETE /orders/{id}', 'PATCH /orders/{id}')
    s.explore('GET /orders/7', 'bob', 200)
    s.explore('PUT /profile', 'bob', 200)
    s.explore('DELETE /orders/7', 'anonymous', 302, { to: '/welcome' })
    assert.equal(wireStateOf(s.item('DELETE /orders/:id')), 'unsent_write_beside_2xx')
    assert.deepEqual(s.order(), [
      'PUT /profile',
      'DELETE /orders/:id',
      'GET /orders/:id',
      'PATCH /orders/:id',
    ])
  })

  it('leaves a signed-in redirect the coverage it was', t => {
    const s = surface(t)
    s.explore('POST /orders', 'anonymous', 302, { to: '/welcome' })
    s.explore('POST /orders', 'bob', 303, { to: '/orders/:id' })
    assert.equal(s.item('POST /orders').row.personaCoverage, 'redirect_only')
    const [row] = s.adapter.coverage().unproved_redirect_only
    assert.deepEqual(row?.personas, ['anonymous', 'bob'])
  })
})

describe('the owners explored answers name', () => {
  it('are paired beside the ones prove rounds name, each pair once', t => {
    const s = surface(t)
    s.explore('GET /notes/7', 'bob', 200, { body: MINT, mintedBy: 'cy' })
    s.prove('GET /notes/7', 'bob', ['cy'], false)
    s.prove('GET /notes/7', 'bob', ['ada'], false)
    assert.deepEqual(s.item('GET /notes/:id').row.proberOwnerPairs, [
      { prober: 'bob', attestedOwner: 'cy' },
      { prober: 'bob', attestedOwner: 'ada' },
    ])
  })

  it('survive an earlier plain answer of the same status, and a checkpoint', t => {
    const s = surface(t)
    s.explore('GET /notes/7', 'bob', 200)
    s.explore('GET /notes/8', 'bob', 200, { body: SEED })
    const saved: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot())))
    const read = parseSurfaceCheckpoint(saved)
    assert.ok(read.kind === 'loaded')
    const resumed = new RunSurfaceLedger()
    resumed.restore(read.surface)
    for (const at of [s, surface(t, resumed)])
      assert.deepEqual(at.item('GET /notes/:id').crossRankServed, [
        { prober: 'bob', attestedOwner: 'ada' },
        { prober: 'bob', attestedOwner: 'abe' },
      ])
  })
})

describe("a lower-ranked persona served a higher-ranked owner's object", () => {
  it('comes first, get-only object path or not, until a round as that persona settles it', t => {
    const s = surface(t)
    for (const persona of ['bob', 'cy']) s.explore('GET /shared', persona, 200)
    s.explore('PUT /profile', 'bob', 200)
    const [hit] = s.explore('GET /payroll/7', 'bob', 200, { body: SEED })
    assert.equal(hit?.relation, 'vertical_canary')
    s.explore('GET /payroll/7', 'cy', 200)
    assert.equal(s.order()[0], 'GET /payroll/:id')
    const cells = s.cells('GET /payroll/:id')
    assert.ok(cells.includes('servedOwners=(bob,ada),(bob,abe),(cy,?)'), cells.join('\n'))
    assert.ok(cells.includes('crossRankServed=(bob,ada),(bob,abe)'), cells.join('\n'))

    s.prove('GET /payroll/7', 'bob', ['ada'], false)
    assert.equal(s.order()[0], 'GET /payroll/:id', 'an open round settles nothing')
    s.prove('GET /payroll/7', 'bob', ['ada'], true)
    assert.deepEqual(s.item('GET /payroll/:id').crossRankServed, [])
  })

  it('takes a lone get-only object path out of the get-only lane', t => {
    const s = surface(t)
    s.explore('PUT /profile', 'bob', 200)
    s.explore('GET /payroll/7', 'bob', 200, { body: SEED })
    assert.deepEqual(s.order(), ['GET /payroll/:id', 'PUT /profile'])
  })

  it('is never guessed: no owner, a peer, an undeclared rank, a refusal, a prove round alone', t => {
    const s = surface(t)
    s.explore('GET /plain', 'bob', 200)
    s.explore('GET /peer', 'bob', 200, { body: MINT, mintedBy: 'cy' })
    s.explore('GET /opaque', 'bob', 200, { body: MINT, mintedBy: 'opal' })
    s.explore('GET /leaky-refusal', 'bob', 403, { body: SEED })
    s.source('GET /leaky-refusal')
    s.explore('GET /probed', 'bob', 200)
    s.prove('GET /probed', 'bob', ['ada'], false)
    for (const op of ['/plain', '/peer', '/opaque', '/leaky-refusal', '/probed'])
      assert.deepEqual(s.item(`GET ${op}`).crossRankServed, [], op)
    const unattested = [{ prober: 'bob', owner: { kind: 'unattested' } }]
    assert.deepEqual(s.item('GET /plain').row.servedOwners, unattested)
    assert.deepEqual(s.item('GET /probed').row.servedOwners, unattested)
    assert.deepEqual(s.item('GET /leaky-refusal').row.servedOwners, [])
    assert.ok(!s.cells('GET /plain').some(c => c.includes('Owner')))
  })
})
