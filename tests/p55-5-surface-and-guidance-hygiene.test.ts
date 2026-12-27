/**
 * A source route the wire serves under an observed mount is listed once, and an item `DELETE` beside a refused
 * collection is an open assigned formal prove until a kernel judges it (< 5s, `$0`): the real surface ledger, adapter,
 * legend and `route-coverage.json` spill.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  ROUTE_COVERAGE_FILE,
  writeRouteCoverage,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { discoveredRoutes } from './helpers/route-coverage.ts'

const A = 'http://app-a.test'
const B = 'http://app-b.test'

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: ['principal_a', 'principal_b'].map(id => ({ id, authenticated: true })),
    onAnomaly: () => {},
  })
  let n = 0
  const answer = (op: string, status: number, persona = 'principal_a', origin = A) => {
    const [method = '', path = ''] = op.split(' ')
    const by = { exchangeId: `ex-${++n}`, persona, authenticated: true, status }
    const at = { locationTemplate: null, workerId: 'w1', roundId: `r${n}`, liveExemplar: null }
    const universe = { kind: 'canonical' } as const
    const out = ledger.recordExchange({ origin, method, path, universe, ...by, ...at })
    assert.equal(out.kind, 'recorded')
  }
  const source = (...ops: string[]) =>
    adapter.declareSource(
      ops.map(op => {
        const [method = '', pathTemplate = ''] = op.split(' ')
        return { method, pathTemplate }
      }),
    )
  const prove = (op: string, verdict: ProofSettlementState) => {
    const [method = '', path = ''] = op.split(' ')
    const by = { oracle: 'intra_tenant_rbac', persona: 'principal_b', reasonCode: null }
    assert.equal(ledger.recordProve({ origin: A, method, path, verdict, ...by }).kind, 'recorded')
  }
  /** Three live shapes: the least the mount inference reads a prefix from. */
  const liveMount = () => {
    for (const path of ['items', 'users', 'orders/7']) answer(`GET /ctx/api/${path}`, 200)
  }
  const ops = () => adapter.coverage().operations.map(o => o.op)
  const sourceRoutes = () => adapter.coverage().unproved_source_routes.map(r => r.op)
  return { ledger, adapter, answer, source, prove, liveMount, ops, sourceRoutes }
}

describe('a source route served under an observed mount', () => {
  it('is one row, the live one, which stays an open source route; an unserved route keeps its row', () => {
    const { adapter, answer, source, liveMount, ops, sourceRoutes } = surface()
    source('GET /orders/{id}', 'GET /api/users', 'POST /orders', 'GET /reports')
    answer('GET /orders/7', 404) // the unmounted spelling, tried and absent
    assert.equal(ops().length, 4)
    liveMount()
    assert.deepEqual(discoveredRoutes(adapter), [
      { op: 'POST /orders', sources: ['source_attested'] },
      { op: 'GET /reports', sources: ['source_attested'] },
      { op: 'GET /ctx/api/users', sources: ['source_attested'] },
      { op: 'GET /ctx/api/orders/:id', sources: ['source_attested'] },
    ])
    // `/api/users` joined under the prefix's ancestor `/ctx`, `/orders/:id` under `/ctx/api`.
    assert.deepEqual(sourceRoutes(), [
      'POST /orders',
      'GET /reports',
      'GET /ctx/api/users',
      'GET /ctx/api/orders/:id',
    ])
    const { discovered, unsent, unproved } = adapter.tally()
    assert.deepEqual([discovered, unsent, unproved.sourceRoutes], [4, 2, 4])
  })

  it('joins under a recorded mount sighting with a single live path', () => {
    const { ledger, answer, source, ops } = surface()
    source('GET /orders')
    answer('GET /ctx/orders', 200)
    assert.deepEqual(ops(), ['GET /orders', 'GET /ctx/orders'])
    ledger.recordMount({ kind: 'root_redirect', origin: A, path: '/ctx/login' })
    assert.deepEqual(ops(), ['GET /ctx/orders'])
  })

  it('a kernel verdict on the live operation closes the source route', () => {
    const { source, prove, liveMount, sourceRoutes } = surface()
    source('GET /users')
    liveMount()
    prove('GET /ctx/api/users', { kind: 'kernel_judged', outcome: 'enforced_control' })
    assert.deepEqual(sourceRoutes(), [])
  })

  it('keeps a spelling the wire or the source shows to be its own route', () => {
    const kept = (arrange: (s: ReturnType<typeof surface>) => void): void => {
      const s = surface()
      s.source('GET /users')
      s.liveMount()
      assert.ok(!s.ops().includes('GET /users'))
      arrange(s)
      assert.ok(s.ops().includes('GET /users'), arrange.toString())
      assert.ok(s.sourceRoutes().includes('GET /users'), arrange.toString())
    }
    kept(s => s.answer('GET /users', 403))
    kept(s => s.answer('GET /users/7', 200)) // its own subtree is served unmounted
    kept(s => s.source('GET /ctx/api/users')) // the source names both
    kept(s => s.adapter.seedDeclaredRoutes([{ method: 'GET', pathTemplate: '/users' }]))
    kept(s => s.prove('GET /users', { kind: 'host_unarmed', outcome: 'transient_error' }))
    kept(s => s.answer('GET /ctx/users', 200)) // two mounted operations fit it
  })

  it('joins only the same method, a 2xx answer and the same origin', () => {
    const { answer, source, liveMount, ops } = surface()
    source('DELETE /users', 'GET /refused', 'GET /elsewhere')
    liveMount()
    answer('GET /ctx/api/refused', 403)
    answer('GET /ctx/api/elsewhere', 200, 'principal_a', B)
    for (const op of ['DELETE /users', 'GET /refused', 'GET /elsewhere'])
      assert.ok(ops().includes(op), op)
  })
})

describe('unproved_delete_beside_collection_403', () => {
  it('spills every row as an open assigned formal prove until a kernel judges it', t => {
    const { adapter, answer, source, prove } = surface()
    const hostDir = mkdtempSync(join(tmpdir(), 'kovo-p55-5-'))
    t.after(() => rmSync(hostDir, { recursive: true, force: true }))
    const spilled = (): unknown => {
      writeRouteCoverage(
        { hostDir, mountedAt: '/kovo-shared' },
        { ...adapter.coverage(), anchoredDirs: [] },
      )
      const facts = JSON.parse(readFileSync(join(hostDir, ROUTE_COVERAGE_FILE), 'utf8'))
      return facts.unproved_delete_beside_collection_403
    }
    const names = Array.from({ length: 40 }, (_, i) => `/set${'x'.repeat(i)}`)
    source(...names.map(name => `DELETE ${name}/{id}`))
    for (const name of names) answer(`GET ${name}`, 403, 'principal_b')
    const rowOf = (collection: string) => ({
      op: `DELETE ${collection}/:id`,
      origin: A,
      collection,
      refusedPersonas: ['principal_b'],
      formalProve: 'open_assigned',
    })
    assert.deepEqual(spilled(), names.map(rowOf))
    // The tally `finish-facts.json` spills carries the same rows.
    assert.deepEqual(
      adapter.tally().unproved.rows.deleteBesideCollection403,
      names.map(rowOf),
    )
    // A round no kernel judged leaves the assignment open.
    prove(`DELETE ${names[0]}/7`, { kind: 'host_unarmed', outcome: 'transient_error' })
    assert.deepEqual(spilled(), names.map(rowOf))
    prove(`DELETE ${names[0]}/7`, { kind: 'kernel_judged', outcome: 'enforced_control' })
    assert.deepEqual(spilled(), names.slice(1).map(rowOf))
  })

  it('the Root legend names the count an open assigned formal prove', () => {
    assert.match(
      renderRootProgressLegend(),
      /unproved_delete_beside_collection_403: open assigned formal proves: /,
    )
  })
})
