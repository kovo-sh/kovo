/**
 * An app that serves no spec, whose source spells `/orders/:id` while a live path under some prefix ends the same way: a
 * shared suffix does not show the two are one route, so the open-work list keeps the route the source named and guesses no
 * other (Rung 1, `$0`, the real ledger and adapter).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { sourceOpenOps } from './helpers/open-rows.ts'

const A = 'http://app-a.test'
const LIVE: SightingUniverse = { kind: 'canonical' }
const FORK: SightingUniverse = { kind: 'fork', forkId: 'f1', baselineEpoch: { kind: 'unread' } }
const ROOT = 'DELETE /orders/:id'
const JOINED = 'DELETE /custom-gw/v9/orders/:id'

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
      credentialBearing: { kind: 'none' } as const,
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

const frontierOps = ({ adapter }: ReturnType<typeof surface>): string[] =>
  adapter.frontier().flatMap(i => (i.kind === 'operation' ? [i.op.route] : []))

describe('a source route that shares its suffix with a live path, on an origin that serves no spec', () => {
  it('keeps the source write open as spelled, and never lists it under the other prefix', () => {
    const fork: readonly Sent[] = PAIR.map(([op, status]) => [op, status, FORK])
    for (const sent of [PAIR, fork]) {
      const s = surface(sent)
      const ops = frontierOps(s)
      assert.ok(ops.includes(ROOT), 'the operation the source named stays open')
      assert.ok(!ops.includes(JOINED), 'neither source nor wire named this operation')
      assert.deepEqual(sourceOpenOps(s.adapter.coverage()), [ROOT])
    }
  })

  it('keeps an unproved source GET open beside the 2xx of the other path', () => {
    const ops = frontierOps(surface(PAIR, ['GET /orders/:id']))
    assert.ok(ops.includes('GET /orders/:id'))
  })

  it('lists the source write under a mount the app itself named', () => {
    const s = surface(PAIR)
    s.ledger.recordMount({ kind: 'served_spec', origin: A, path: '/custom-gw/v9' })
    const ops = frontierOps(s)
    assert.ok(ops.includes(JOINED))
    assert.ok(!ops.includes(ROOT))
  })
})
