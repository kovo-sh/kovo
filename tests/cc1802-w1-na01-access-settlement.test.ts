/**
 * An effect the host sealed for the policy review settles access control on its operation (Rung 1, `$0`, no internal mocks):
 * one seal is enough, whatever claim it names, and any other persona, signed-out carrier or served id stays a raw fact. Real tap projection, surface ledger, adapter and checkpoint.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type {
  AnonymousCarrierFootprint,
  ProbedInput,
} from '../src/server/core/coverage/surface-ledger-types.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { tappedHop } from './helpers/route-hops.ts'

const ORIGIN = 'http://app-a.test'
const BARE: AnonymousCarrierFootprint = { kind: 'bare' }

interface Seal {
  readonly claims?: readonly string[]
  readonly anonymousCarriers?: AnonymousCarrierFootprint
  readonly servedIdParams?: readonly string[]
  readonly varied?: string
}

function surface(ledger = new RunSurfaceLedger()) {
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      { id: 'viewer', authenticated: true },
      { id: 'editor', authenticated: true },
      { id: 'anonymous', authenticated: false },
    ],
  })
  let n = 0
  return {
    adapter,
    ledger,
    serve: (
      path: string,
      persona: string,
      headers: Record<string, string> = {},
      servedIdParams: readonly string[] = [],
    ) =>
      adapter.recordHop(
        tappedHop({
          ...{ url: `${ORIGIN}${path}`, method: 'GET', persona, status: 200 },
          ...{ exchangeId: `x${++n}`, req: { headers } },
          servedIdParamsOf: () => servedIdParams,
        }),
      ),
    seal: (
      path: string,
      persona: string,
      { claims = ['intra_tenant_rbac'], anonymousCarriers, servedIdParams = [], varied }: Seal = {},
    ) => {
      const probedInput: ProbedInput =
        varied === undefined
          ? { kind: 'unattributed' }
          : { kind: 'params', params: [{ plane: 'query', name: varied }] }
      const out = ledger.recordProve({
        ...{ origin: ORIGIN, method: 'GET', path, oracle: 'intra_tenant_rbac', persona },
        ...{ attestedOwners: [], wireObservedServedIdParams: servedIdParams, probedInput },
        ...(anonymousCarriers === undefined ? {} : { anonymousCarriers }),
        verdict: {
          ...{ kind: 'policy_sealed', outcome: 'open' },
          ...{ sealed: { kind: 'named', claims }, rounds: [] },
        },
        reasonCode: 'effect_policy_open',
      })
      assert.equal(out.kind, 'recorded')
    },
    row: () => adapter.tally().open[0],
  }
}

/** Whether `authz` is owed on the open row and to whom, and whom `accessOpen` names, live and resumed alike. */
function access(s: ReturnType<typeof surface>) {
  const body: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot())))
  const read = parseSurfaceCheckpoint(body)
  assert.ok(read.kind === 'loaded')
  const resumed = surface()
  resumed.ledger.restore(read.surface)
  const [live, again] = [s, resumed].map(run => {
    const row = run.row()
    assert.ok(row, 'its other families keep the row listed')
    return {
      unjudged: [...new Set(row.servedOwners.map(o => o.prober))].toSorted(),
      isOwed: row.outstandingProofFamilies.includes('authz'),
      facts: (row.accessOpen ?? []).map(f => f.persona),
    }
  })
  assert.deepEqual(again, live)
  return live
}

describe('one sealed effect settles access control on its operation', () => {
  const PATH = '/api/settings'

  it('TP: the first seal closes authz, and the persona it did not judge stays a fact', () => {
    const s = surface()
    s.serve(PATH, 'viewer')
    s.serve(PATH, 'editor')
    assert.deepEqual(access(s), { unjudged: ['editor', 'viewer'], isOwed: true, facts: [] })
    s.seal(PATH, 'viewer')
    assert.deepEqual(access(s), { unjudged: [], isOwed: false, facts: ['editor'] })
    s.seal(PATH, 'editor')
    assert.deepEqual(access(s), { unjudged: [], isOwed: false, facts: [] })
  })

  it('TP: each access-control claim the host can seal is enough on its own', () => {
    const claims = describeOracles().filter(r => r.proofFamily === 'authz')
    assert.ok(claims.length > 1)
    for (const { spec } of claims) {
      const s = surface()
      s.serve(PATH, 'viewer')
      s.seal(PATH, 'viewer', { claims: [spec.sealedAs] })
      assert.deepEqual(access(s), { unjudged: [], isOwed: false, facts: [] }, spec.sealedAs)
    }
  })

  it('clean twin: a signed-in seal leaves the signed-out 2xx a fact until that one is judged', () => {
    const s = surface()
    s.serve(PATH, 'viewer')
    s.serve(PATH, 'anonymous')
    s.seal(PATH, 'viewer')
    assert.deepEqual(access(s), { unjudged: [], isOwed: false, facts: ['anonymous'] })
    s.seal(PATH, 'anonymous', { anonymousCarriers: BARE })
    assert.deepEqual(access(s), { unjudged: [], isOwed: false, facts: [] })
  })

  it('clean twin: a bare signed-out seal leaves the 2xx a key drew a fact', () => {
    const s = surface()
    s.serve(PATH, 'anonymous', { 'x-app-key': 'k-1' })
    s.seal(PATH, 'anonymous', { anonymousCarriers: BARE })
    assert.deepEqual(access(s), { unjudged: [], isOwed: false, facts: ['anonymous'] })
  })

  it('clean twin: a seal on one of two served ids leaves the other a fact', () => {
    const servedIdParams = ['order', 'warehouse']
    const s = surface()
    // A checkpoint saves a tested name only where the app declares it.
    const paramSlots = servedIdParams.map(name => ({ name, location: 'query' as const }))
    s.adapter.seedDeclaredRoutes([{ method: 'GET', pathTemplate: PATH, paramSlots }])
    s.serve(`${PATH}?order=7&warehouse=9`, 'viewer', {}, servedIdParams)
    s.seal(PATH, 'viewer', { servedIdParams, varied: 'order' })
    assert.deepEqual(access(s), { unjudged: [], isOwed: false, facts: ['viewer'] })
    s.seal(PATH, 'viewer', { servedIdParams, varied: 'warehouse' })
    assert.deepEqual(access(s), { unjudged: [], isOwed: false, facts: [] })
  })

  it('clean twin: a seal on no access-control claim settles none', () => {
    const s = surface()
    s.serve(PATH, 'viewer')
    s.seal(PATH, 'viewer', { claims: ['xss_stored'] })
    assert.deepEqual(access(s), { unjudged: ['viewer'], isOwed: true, facts: [] })
  })
})
