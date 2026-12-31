/**
 * An app may serve one path both at its root and under its spec's base path. The unsent, unproved root write stays in every
 * open-work list, whatever was sent to its mounted twin (< 5s, `$0`), over the real surface ledger and adapter.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { accessOpenOps } from './helpers/open-rows.ts'

const A = 'http://app-a.test'

type Sent = readonly [method: string, path: string, status: number, to?: string]

/** The open-work rows over a source `DELETE /items/{id}`, a spec served at `/api`, and `sent`; `judged` proves the mounted one. */
function openRows(sent: readonly Sent[], judged = true) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
    onAnomaly: () => {},
  })
  assert.equal(
    ledger.recordMount({ kind: 'served_spec', origin: A, path: '/api' }).kind,
    'recorded',
  )
  adapter.declareSource([{ method: 'DELETE', pathTemplate: '/items/{id}' }])
  for (const [i, [method, path, status, to]] of sent.entries()) {
    const out = ledger.recordExchange({
      origin: A,
      method,
      path,
      exchangeId: `ex-${i}`,
      persona: 'mia',
      authenticated: true,
      status,
      locationTemplate: to ?? null,
      wireObservedServedIdParams: [],
      attestedOwners: [],
      workerId: 'w1',
      roundId: `r-${i}`,
      liveExemplar: null,
      universe: { kind: 'canonical' },
    })
    assert.equal(out.kind, 'recorded')
  }
  if (judged) {
    const out = ledger.recordProve({
      attestedOwners: [],
      wireObservedServedIdParams: [],
      origin: A,
      method: 'DELETE',
      path: '/api/items/7',
      oracle: 'intra_tenant_rbac',
      persona: 'mia',
      verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
      reasonCode: 'public_operation_veto',
    })
    assert.equal(out.kind, 'recorded')
  }
  const c = adapter.coverage()
  return {
    // Only the source route and its mounted twin are ever a `DELETE` here.
    source: accessOpenOps(c.open_operations).filter(op => op.startsWith('DELETE ')),
    unsent: c.unsent_mutating_ops.map(r => [r.op, r.sibling2xxPersonas]),
  }
}

const MOUNTED: readonly Sent[] = [
  ['GET', '/api/items/7', 200],
  ['DELETE', '/api/items/7', 403],
]
const ROOT = 'DELETE /items/:id'

describe('a source write whose path the app serves both at its root and under a mount', () => {
  it('stays in both lists after its mounted twin was sent and judged', () => {
    assert.deepEqual(openRows([...MOUNTED, ['GET', '/items/7', 200], ['GET', '/items', 403]]), {
      source: [ROOT],
      unsent: [[ROOT, ['mia']]],
    })
  })

  it('keeps its own spelling and sibling personas while the mounted twin is unsent', () => {
    const { source, unsent } = openRows(
      [
        ['GET', '/api/items/7', 403],
        ['GET', '/items/7', 200],
      ],
      false,
    )
    assert.deepEqual(source, [ROOT])
    assert.deepEqual(unsent, [[ROOT, ['mia']]])
  })

  it('stays when only its collection shows the root is live: the 404 may be a missing record', () => {
    const rows = openRows([...MOUNTED, ['GET', '/items/7', 404], ['GET', '/items', 403]])
    assert.deepEqual(rows, { source: [ROOT], unsent: [[ROOT, []]] })
  })

  it('stays while nobody asked the app at the path as spelled', () => {
    assert.deepEqual(openRows(MOUNTED), { source: [ROOT], unsent: [[ROOT, []]] })
  })
})

describe('a source write whose path the app serves under the mount only', () => {
  it('closes with the mounted operation, on a 404 or a redirect to that mount', () => {
    const closed = { source: [], unsent: [] }
    assert.deepEqual(
      openRows([...MOUNTED, ['GET', '/items/7', 404], ['GET', '/items', 404]]),
      closed,
    )
    const toMount: readonly Sent[] = [
      ['GET', '/items/7', 307, '/api/items/:id'],
      ['GET', '/items', 307, '/api/items'],
    ]
    assert.deepEqual(openRows([...MOUNTED, ...toMount]), closed)
  })
  it('is open under the mount before anyone asked for it there, once the app answers beneath it', () => {
    const at = 'DELETE /api/items/:id'
    const live: Sent = ['GET', '/api/users', 200]
    const mounted = { source: [at], unsent: [[at, []]] }
    assert.deepEqual(openRows([live], false), mounted)
    assert.deepEqual(openRows([live, ['GET', '/items/7', 404]], false), mounted)
    const asSpelled = { source: [ROOT], unsent: [[ROOT, []]] }
    assert.deepEqual(openRows([['GET', '/api/users', 404]], false), asSpelled)
    assert.deepEqual(openRows([live, ['GET', '/items', 403]], false), asSpelled)
  })
})
