/**
 * A source route keeps its own row beside a live operation under an observed mount, and an item `DELETE` beside a
 * refused collection is listed, with no owner claimed, until a kernel judges it (< 5s, `$0`): the real surface ledger,
 * adapter, legend and `route-coverage.json` spill.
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
  writeRouteCoverageAsync,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { discoveredRoutes } from './helpers/route-coverage.ts'

const A = 'http://app-a.test'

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
  const answer = (op: string, status: number, persona = 'principal_a') => {
    const [method = '', path = ''] = op.split(' ')
    const by = { exchangeId: `ex-${++n}`, persona, authenticated: true, status }
    const at = {
      locationTemplate: null,
      wireObservedServedIdParams: [],
      attestedOwners: [],
      workerId: 'w1',
      roundId: `r${n}`,
      liveExemplar: null,
    }
    const universe = { kind: 'canonical' } as const
    const out = ledger.recordExchange({ origin: A, method, path, universe, ...by, ...at })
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
    const by = {
      oracle: 'intra_tenant_rbac',
      persona: 'principal_b',
      reasonCode: 'public_operation_veto',
    }
    assert.equal(
      ledger.recordProve({
        attestedOwners: [],
        wireObservedServedIdParams: [],
        origin: A,
        method,
        path,
        verdict,
        ...by,
      }).kind,
      'recorded',
    )
  }
  /** Three live shapes: the least the mount inference reads a prefix from. */
  const liveMount = () => {
    for (const path of ['items', 'users', 'orders/7']) answer(`GET /ctx/api/${path}`, 200)
  }
  const ops = () => adapter.coverage().operations.map(o => o.op)
  const sourceRoutes = () => adapter.coverage().unproved_source_routes.map(r => r.op)
  return { ledger, adapter, answer, source, prove, liveMount, ops, sourceRoutes }
}

describe('a source route beside a live operation under an observed mount', () => {
  it('stays listed, unsent and unproved: no inferred prefix stands in for a request', () => {
    const { adapter, source, prove, liveMount, ops, sourceRoutes } = surface()
    source('GET /users')
    liveMount() // `/ctx/api` is dominant and `/ctx/api/users` answered 2xx; nobody ever sent `/users`
    assert.deepEqual(discoveredRoutes(adapter), [
      { op: 'GET /users', sources: ['source_attested'] },
    ])
    assert.deepEqual(ops(), [
      'GET /users',
      'GET /ctx/api/items',
      'GET /ctx/api/users',
      'GET /ctx/api/orders/:id',
    ])
    assert.deepEqual(sourceRoutes(), ['GET /users'])
    // A verdict on the mounted operation judges that operation alone.
    prove('GET /ctx/api/users', { kind: 'kernel_judged', outcome: 'enforced_control' })
    assert.deepEqual(sourceRoutes(), ['GET /users'])
    const { discovered, unsent, unproved } = adapter.tally()
    assert.deepEqual([discovered, unsent, unproved.sourceRoutes], [1, 1, 1])
  })

  it('stays listed beside a recorded mount sighting and after its own 404; the mount is its own fact', () => {
    const { ledger, adapter, answer, source, ops, sourceRoutes } = surface()
    source('GET /orders')
    answer('GET /ctx/orders', 200)
    ledger.recordMount({ kind: 'root_redirect', origin: A, path: '/ctx/login' })
    answer('GET /orders', 404)
    assert.deepEqual(ops(), ['GET /orders', 'GET /ctx/orders'])
    assert.deepEqual(sourceRoutes(), ['GET /orders'])
    assert.deepEqual(adapter.coverage().mounts, [
      { kind: 'root_redirect', origin: A, path: '/ctx/login' },
    ])
  })
})

describe('unproved_delete_beside_collection_403', () => {
  it('spills every row, naming no assignment, until a kernel judges it', async t => {
    const { adapter, answer, source, prove } = surface()
    const hostDir = mkdtempSync(join(tmpdir(), 'kovo-p55-5-'))
    t.after(() => rmSync(hostDir, { recursive: true, force: true }))
    const spilled = async (): Promise<unknown> => {
      await writeRouteCoverageAsync(
        { hostDir, mountedAt: '/kovo-shared' },
        { ...adapter.coverage(), anchoredDirs: [], unvisitedDirs: [] },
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
      wireObservedServedIdParams: [],
      collection,
      refusedPersonas: ['principal_b'],
    })
    assert.deepEqual(await spilled(), names.map(rowOf))
    // The tally `finish-facts.json` spills carries the same rows.
    assert.deepEqual(adapter.tally().unproved.rows.deleteBesideCollection403, names.map(rowOf))
    // A round no kernel judged leaves the row listed.
    prove(`DELETE ${names[0]}/7`, { kind: 'host_unarmed', outcome: 'transient_error' })
    assert.deepEqual(await spilled(), names.map(rowOf))
    prove(`DELETE ${names[0]}/7`, { kind: 'kernel_judged', outcome: 'enforced_control' })
    assert.deepEqual(await spilled(), names.slice(1).map(rowOf))
  })

  it('the Root legend points at the rows nobody holds', () => {
    const legend = renderRootProgressLegend()
    assert.match(
      legend,
      /unproved_delete_beside_collection_403: unproved item DELETEs [^;]+; kovo-board open shows which rows nobody holds; /,
    )
    assert.doesNotMatch(legend, /open assigned/)
  })
})
