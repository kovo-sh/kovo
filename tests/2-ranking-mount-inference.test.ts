/**
 * An app that serves no spec, whose source spells `/orders/:id` while it answers only under a prefix: the open-work list
 * names the live path, and no report does (Rung 1, `$0`, the real ledger and adapter).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import { mountedSpellingsOf } from '../src/server/engine/coding-swarm/mounted-source-spelling.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'

const A = 'http://app-a.test'
const LIVE: SightingUniverse = { kind: 'canonical' }
const FORK: SightingUniverse = { kind: 'fork', forkId: 'f1' }
const ROOT = 'DELETE /orders/:id'
const MOUNTED = 'DELETE /custom-gw/v9/orders/:id'

type Sent = readonly [op: string, status: number, universe?: SightingUniverse]

const PAIR: readonly Sent[] = [
  ['GET /orders/7', 404],
  ['GET /custom-gw/v9/orders/7', 200],
]

function surface(sent: readonly Sent[], source: readonly string[] = [ROOT]) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
    onAnomaly: () => {},
  })
  const spelled = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { method, path }
  }
  adapter.declareSource(
    source.map(spelled).map(({ method, path }) => ({ method, pathTemplate: path })),
  )
  for (const [i, [op, status, universe = LIVE]] of sent.entries()) {
    const out = ledger.recordExchange({
      origin: A,
      ...spelled(op),
      exchangeId: `ex-${i}`,
      persona: 'mia',
      authenticated: true,
      status,
      locationTemplate: null,
      wireObservedServedIdParams: [],
      attestedOwners: [],
      workerId: 'w1',
      roundId: `r-${i}`,
      liveExemplar: null,
      universe,
    })
    assert.equal(out.kind, 'recorded')
  }
  return { ledger, adapter }
}

/** How each reading spells the source route `op`: `null` when it stands as spelled. */
function readingsOf({ ledger }: ReturnType<typeof surface>, op = ROOT) {
  const { operations, mounts } = ledger.snapshot()
  const o = operations.find(r => r.identity.operation.key === op)
  assert.ok(o)
  const inferred = mountedSpellingsOf(operations, mounts, {
    allowInferredPrefixWhenNoServedSpec: true,
  })
  return {
    named: mountedSpellingsOf(operations, mounts)(o)?.operation.key ?? null,
    ranking: inferred(o)?.operation.key ?? null,
  }
}

const rankingOf = (sent: readonly Sent[], source?: readonly string[]): string | null =>
  readingsOf(surface(sent, source)).ranking

const frontierOps = ({ adapter }: ReturnType<typeof surface>): string[] =>
  adapter.frontier().flatMap(i => (i.kind === 'operation' ? [i.op.route] : []))

describe('a mount inferred for ranking on an origin that serves no spec', () => {
  it('pairs a 404 spelling with the live path under any prefix, only when asked to', () => {
    assert.deepEqual(readingsOf(surface(PAIR)), { named: null, ranking: MOUNTED })
  })

  it('moves the write up the frontier under its live path and leaves every report as it was', () => {
    const other: Sent = ['POST /custom-gw/v9/notes', 200]
    const s = surface([...PAIR, other])
    const ops = frontierOps(s)
    assert.equal(ops[0], MOUNTED, 'an unsent write beside a 2xx leads')
    assert.ok(!ops.includes(ROOT))
    const c = s.adapter.coverage()
    assert.deepEqual(
      [c.unproved_source_routes, c.unsent_mutating_ops].map(rows => rows.map(r => r.op)),
      [[ROOT], [ROOT]],
    )
    assert.ok(c.open_operations.some(r => `${r.method} ${r.pathTemplate}` === ROOT))
    assert.deepEqual(c.mounts, [])
    assert.deepEqual(
      s.adapter.tally().unproved.rows.sourceRoutes.map(r => r.op),
      [ROOT],
    )
  })

  it('stays off once the origin serves a spec, with or without a base path', () => {
    const mounted = surface(PAIR)
    mounted.ledger.recordMount({ kind: 'served_spec', origin: A, path: '/elsewhere' })
    assert.deepEqual(readingsOf(mounted), { named: null, ranking: null })
    const listed = surface(PAIR)
    listed.ledger.recordDiscovery({
      source: 'served_spec',
      origin: A,
      method: 'GET',
      path: '/status',
    })
    assert.deepEqual(readingsOf(listed), { named: null, ranking: null })
  })

  it('guesses nothing when several live paths end in the spelling, whatever they answered', () => {
    assert.equal(rankingOf([...PAIR, ['GET /other/orders/7', 200]]), null)
    assert.equal(rankingOf([...PAIR, ['GET /other/orders/7', 403]]), null)
    assert.equal(rankingOf([...PAIR, ['GET /custom-gw/orders/7', 200]]), null)
  })

  it('needs a 404 on the spelling and a 2xx under the prefix from one universe', () => {
    const [missing, served] = PAIR as [Sent, Sent]
    assert.equal(rankingOf([served]), null)
    assert.equal(rankingOf([missing, [served[0], 403]]), null)
    assert.equal(rankingOf([missing, [served[0], 200, FORK]]), null)
    assert.equal(
      rankingOf([
        [missing[0], 404, FORK],
        [served[0], 200, FORK],
      ]),
      MOUNTED,
    )
  })

  it('never shadows a path the app answers at the root, on the item or its collection', () => {
    assert.equal(rankingOf([...PAIR, ['PATCH /orders/7', 403]]), null)
    assert.equal(rankingOf([...PAIR, ['GET /orders', 200]]), null)
  })

  it('takes neither a route the source spells itself nor a parameter for a mount', () => {
    assert.equal(rankingOf(PAIR, [ROOT, 'GET /custom-gw/v9/orders/:id']), null)
    const nested: readonly Sent[] = [
      ['GET /orders/7', 404],
      ['GET /shops/3/orders/7', 200],
    ]
    assert.equal(rankingOf(nested), null)
  })

  it('reads no mount off a spelling made of parameters alone', () => {
    const sent: readonly Sent[] = [
      ['GET /7', 404],
      ['GET /notes/7', 200],
    ]
    assert.equal(readingsOf(surface(sent, ['DELETE /:id']), 'DELETE /:id').ranking, null)
  })
})
