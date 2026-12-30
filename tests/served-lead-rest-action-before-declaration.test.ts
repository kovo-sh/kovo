/**
 * A lead on a REST action (`POST /orders/:id?command=approve`) keeps its `served_2xx` footer row when the `2xx` landed
 * before anything declared the action, and gets none from a sibling action's `2xx`. Hermetic, over the real hop tap,
 * surface adapter, ledger and checkpoint.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { parseVariantOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { servedLeadRowsOf } from '../src/server/engine/coding-swarm/served-lead-rows.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const A = 'http://app-a.test'
const BARE = 'POST /orders/:id'
const APPROVE = `${BARE}?command=approve`

function harness(ledger = new RunSurfaceLedger()) {
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
    onAnomaly: () => {},
  })
  let seq = 0
  return {
    ledger,
    send: (path: string, status = 200) =>
      adapter.recordHop(
        tappedHop({
          url: `${A}${path}`,
          persona: 'mia',
          exchangeId: `x${++seq}`,
          method: 'POST',
          status,
        }),
      ),
    declare: (...paths: string[]) =>
      adapter.declareSource(paths.map(pathTemplate => ({ method: 'POST', pathTemplate }))),
  }
}

/** The routes of the `served_2xx` rows one anchored lead on `route` gets from `ledger`. */
function servedOps(ledger: RunSurfaceLedger, route: string): string[] {
  const { board } = factBoundBoard()
  const key = parseVariantOperationKey(route)
  assert.ok(key !== null)
  board.postLead(
    'w1',
    'src/api',
    `guard missing on ${route}`,
    { kind: 'model_authored' },
    { origin: null, route: key, oracle: 'intra_tenant_rbac' },
  )
  const open = board.leads.openRows()
  assert.equal(open.length, 1)
  return servedLeadRowsOf(
    open,
    () => true,
    () => ledger.snapshot().operations,
  ).map(r => r.op)
}

describe('served_2xx of a lead on a REST action', () => {
  it('keeps the row when the 2xx landed before the action was declared', () => {
    const h = harness()
    h.send('/orders/7?command=approve&page=2')
    assert.deepEqual(servedOps(h.ledger, APPROVE), [APPROVE], 'nothing declared yet')
    h.declare('/orders/:id?command=approve')
    assert.deepEqual(servedOps(h.ledger, APPROVE), [APPROVE])
    assert.deepEqual(servedOps(h.ledger, BARE), [BARE])
  })

  it('names every action sent before its declaration, behind one deduplicated answer', () => {
    const h = harness()
    h.send('/orders/7?command=cancel')
    h.send('/orders/7?command=approve')
    assert.deepEqual(servedOps(h.ledger, APPROVE), [APPROVE])
  })

  it('clean twin: a sibling action, a bare request or a refusal gives no row', () => {
    for (const declaredFirst of [true, false]) {
      const h = harness()
      const declare = () => h.declare('/orders/:id?command=approve', '/orders/:id?command=cancel')
      if (declaredFirst) declare()
      h.send('/orders/7?command=cancel')
      h.send('/orders/7')
      h.send('/orders/7?command=approve', 403)
      h.send('/invoices/7?command=approve')
      if (!declaredFirst) declare()
      assert.deepEqual(servedOps(h.ledger, APPROVE), [], `declaredFirst=${declaredFirst}`)
    }
  })

  it('a resumed run never pairs an action of an earlier session with a 2xx of this one', () => {
    const h = harness()
    h.send('/orders/7?command=approve')
    const body: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(h.ledger.snapshot())))
    const read = parseSurfaceCheckpoint(body)
    assert.ok(read.kind === 'loaded')
    const resumed = new RunSurfaceLedger()
    resumed.restore(read.surface)
    const next = harness(resumed)
    next.send('/orders/7?command=cancel')
    assert.deepEqual(servedOps(resumed, APPROVE), [])
    assert.deepEqual(servedOps(resumed, `${BARE}?command=cancel`), [`${BARE}?command=cancel`])
  })
})
