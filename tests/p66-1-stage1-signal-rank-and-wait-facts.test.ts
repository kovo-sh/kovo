/**
 * The unproved lists read by signal, a source method nobody sent shows under the mount its path is served at, and
 * `wait_for_workers` closes with the open work beside the free slots (< 5s, `$0`), over the real surface ledger, adapter
 * and Root orchestrator.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ROOT_FOOTER_SAMPLE_OPS } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import { WAIT_FOR_WORKERS_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { plainRejectHintOf } from '../src/server/verify/coding-prove/prove-reject-plain-text.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'

const A = 'http://app-a.test'
const NOW = 1_000_000
const LIVE: SightingUniverse = { kind: 'canonical' }

const spelled = (op: string): { method: string; path: string } => {
  const [method = '', path = ''] = op.split(' ')
  return { method, path }
}

function rootOver(dirs: readonly string[] = []) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: ['mia', 'max'].map(id => ({ id, authenticated: true, role: 'member' })),
    onAnomaly: () => {},
  })
  let n = 0
  const answer = (
    op: string,
    persona: string,
    status: number,
    { universe = LIVE, to = null }: { universe?: SightingUniverse; to?: string | null } = {},
  ): void => {
    const id = `ex-${++n}`
    const by = { exchangeId: id, persona, authenticated: true, status, locationTemplate: to }
    const round = { workerId: 'w1', roundId: id, liveExemplar: null, universe }
    const out = ledger.recordExchange({ origin: A, ...spelled(op), ...by, ...round })
    assert.equal(out.kind, 'recorded')
  }
  const prove = (op: string): void => {
    const verdict = { kind: 'kernel_judged', outcome: 'enforced_control' } as const
    const by = { oracle: 'intra_tenant_rbac', persona: 'mia', verdict, reasonCode: null }
    assert.equal(ledger.recordProve({ origin: A, ...spelled(op), ...by }).kind, 'recorded')
  }
  const source = (...ops: string[]): void => {
    adapter.declareSource(
      ops.map(op => ({ method: spelled(op).method, pathTemplate: spelled(op).path })),
    )
  }
  const servedAt = (path: string): void => {
    const out = ledger.recordMount({ kind: 'served_spec', origin: A, path })
    assert.equal(out.kind, 'recorded')
  }
  const launched: string[] = []
  const host: RootOrchestrationHost = {
    launch: spec => void launched.push(spec.workerId),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    waitForWorkers: async (_waitSec, hostSummary) => ({
      text: JSON.stringify({ hostSummary: hostSummary() }),
      reports: 0,
      openLeads: 0,
    }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    liveSourceDirs: () => ({ kind: 'listed', dirs: new Set(dirs) }),
    surfaceTally: () => adapter.tally(),
    spendUsd: () => 4,
    elapsedSec: () => 60,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 10,
      deadlineMs: NOW + 1_260_000,
      concurrencyTopology: { explicitOverride: 2 },
    },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  const call = async (name: string, args: object) =>
    root.dispatch({
      id: name,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
  const openWork = async (): Promise<string> => {
    const out = await call('wait_for_workers', {})
    assert.equal(out.kind, 'output')
    return JSON.parse(out.kind === 'output' ? out.text : '').hostSummary.openWork
  }
  const ops = () => {
    const c = adapter.coverage()
    return {
      source: c.unproved_source_routes.map(r => r.op),
      cross: c.unproved_cross_persona_2xx.map(r => r.op),
      single: c.unproved_single_persona_2xx.map(r => r.op),
      redirect: c.unproved_redirect_only.map(r => r.op),
      deletes: c.unproved_delete_beside_collection_403.map(r => r.op),
      unsent: c.unsent_mutating_ops.map(r => [r.op, r.sibling2xxPersonas]),
    }
  }
  return { answer, prove, source, servedAt, root, launched, call, openWork, ops }
}

/** Lowest signal first, so first-seen order is the reverse of the ranked one. */
const FIRST_SEEN = [
  'GET /items',
  'GET /items/7',
  'GET /items/7/notes',
  'POST /items',
  'PATCH /items/7',
  'DELETE /items/7',
]
const RANKED = [
  'PATCH /items/:id',
  'DELETE /items/:id',
  'POST /items',
  'GET /items/:id',
  'GET /items/:id/notes',
  'GET /items',
]

describe('unproved_* order', () => {
  it('is item writes, POST, object-ID reads, then collection reads; first-seen between equals', () => {
    const cross = rootOver()
    for (const op of FIRST_SEEN) for (const p of ['mia', 'max']) cross.answer(op, p, 200)
    assert.deepEqual(cross.ops().cross, RANKED)
    const single = rootOver()
    for (const op of FIRST_SEEN) single.answer(op, 'mia', 200)
    assert.deepEqual(single.ops().single, RANKED)
    const redirect = rootOver()
    for (const op of FIRST_SEEN) redirect.answer(op, 'mia', 302, { to: '/done' })
    assert.deepEqual(redirect.ops().redirect, RANKED)
  })

  it('keeps a 2xx beside a 403 and a cross-fork 2xx ahead of any one-sided write', () => {
    const { answer, ops } = rootOver()
    answer('DELETE /one-sided/7', 'mia', 204)
    answer('GET /beside', 'mia', 200)
    answer('GET /beside', 'max', 403)
    answer('GET /forked/7', 'mia', 200)
    answer('GET /forked/7', 'max', 200, { universe: { kind: 'fork', forkId: 'f1' } })
    assert.deepEqual(ops().single, ['GET /forked/:id', 'GET /beside', 'DELETE /one-sided/:id'])
  })
})

describe('a source method nobody sent on a served path', () => {
  it('is listed beside the methods that were', () => {
    const { answer, source, prove, ops } = rootOver()
    source('GET /users/{id}', 'DELETE /users/{id}')
    answer('GET /users/7', 'mia', 200)
    prove('GET /users/7')
    assert.deepEqual(ops().source, ['DELETE /users/:id'])
    assert.deepEqual(ops().unsent, [['DELETE /users/:id', ['mia']]])
  })

  it('reads under the base path of the served spec, once, and closes with the mounted operation', () => {
    const { answer, source, servedAt, prove, ops } = rootOver()
    servedAt('/api/')
    source('GET /users/{id}', 'DELETE /users/{id}', 'DELETE /api/users/{id}', 'PUT /other/{id}')
    answer('GET /users/7', 'mia', 404)
    answer('GET /api/users/7', 'mia', 200)
    answer('GET /api/users', 'max', 403)
    // Nothing answered at `/api/other/:id`: that row stands as spelled.
    assert.deepEqual(ops().source, [
      'GET /api/users/:id',
      'DELETE /api/users/:id',
      'PUT /other/:id',
    ])
    assert.deepEqual(ops().unsent, [
      ['DELETE /api/users/:id', ['mia']],
      ['PUT /other/:id', []],
    ])
    assert.deepEqual(ops().deletes, ['DELETE /api/users/:id'])
    answer('DELETE /api/users/7', 'mia', 403)
    assert.deepEqual(ops().unsent, [['PUT /other/:id', []]])
    prove('DELETE /api/users/7')
    prove('GET /api/users/7')
    assert.deepEqual(ops().source, ['PUT /other/:id'])
    assert.deepEqual(ops().deletes, [])
  })

  it('reads under a mount the app redirected a sibling method to', () => {
    const { answer, source, ops } = rootOver()
    source('GET /users/{id}', 'DELETE /users/{id}')
    answer('GET /users/7', 'mia', 307, { to: '/en/users/:id' })
    answer('GET /en/users/7', 'mia', 200)
    assert.deepEqual(ops().source, ['GET /en/users/:id', 'DELETE /en/users/:id'])
    assert.deepEqual(ops().unsent, [['DELETE /en/users/:id', ['mia']]])
  })

  it('stands as spelled when it was served there, only a fork served the mount, or two mounts fit', () => {
    const kept = (arrange: (s: ReturnType<typeof rootOver>) => void): void => {
      const s = rootOver()
      s.servedAt('/api')
      s.source('DELETE /users/{id}')
      arrange(s)
      assert.ok(s.ops().source.includes('DELETE /users/:id'), arrange.toString())
    }
    kept(s => s.answer('GET /api/users/7', 'mia', 404))
    kept(s => s.answer('GET /api/users/7', 'mia', 200, { universe: { kind: 'fork', forkId: 'f' } }))
    kept(s => {
      s.answer('GET /api/users/7', 'mia', 200)
      s.answer('DELETE /users/7', 'mia', 403)
    })
    kept(s => {
      s.servedAt('/v2')
      s.answer('GET /api/users/7', 'mia', 200)
      s.answer('GET /v2/users/7', 'mia', 200)
    })
  })
})

describe('wait_for_workers hostSummary.openWork', () => {
  it('names the free slots and the top unproved served operations across both lists', async () => {
    const { answer, prove, launched, openWork } = rootOver(['src/a/', 'src/b/'])
    assert.equal(await openWork(), 'idle_worker_slots=1 unvisited_dirs=2 unproved_served_2xx=0')
    for (const p of ['mia', 'max']) answer('GET /items', p, 200)
    answer('DELETE /items/7', 'mia', 204)
    answer('GET /denied', 'mia', 403)
    assert.equal(
      await openWork(),
      'idle_worker_slots=1 unvisited_dirs=2 unproved_served_2xx=2 [DELETE /items/:id; GET /items]',
    )
    prove('DELETE /items/7')
    assert.match(await openWork(), / unproved_served_2xx=1 \[GET \/items\]$/)
    assert.deepEqual(launched, [], 'the host starts no worker')
    assert.match(WAIT_FOR_WORKERS_PI_TOOL.description, /hostSummary is \{[^}]*\bopenWork\b/)
  })

  it('stays one compact line: ten times the operations and directories add digits only', async () => {
    const over = async (count: number): Promise<string> => {
      /** Letters only: a digit-bearing segment could template to `:id`. */
      const names = Array.from(
        { length: count },
        (_, i) =>
          `area-${[...String(i).padStart(4, '0')].map(d => 'bcdfghjklm'[Number(d)]).join('')}`,
      )
      const { answer, openWork } = rootOver(names.map(name => `src/${name}/`))
      for (const name of names) answer(`GET /${name}`, 'mia', 200)
      const line = await openWork()
      assert.ok(!line.includes('\n') && !line.includes('src/'), line)
      assert.equal(line.split('GET /').length - 1, ROOT_FOOTER_SAMPLE_OPS)
      assert.ok(line.endsWith(`; +${count - ROOT_FOOTER_SAMPLE_OPS} more]`), line)
      return line.replaceAll(/\d+/g, 'N')
    }
    assert.equal(await over(400), await over(40))
  })

  it('never gates: finish_scan is accepted on call #1 with that work open', async () => {
    const { answer, source, call, launched } = rootOver(['src/'])
    source('DELETE /items/{id}')
    answer('GET /items/7', 'mia', 200)
    const args = { disposition: 'inconclusive', summary: 'done' }
    assert.deepEqual(await call('finish_scan', args), { kind: 'finished', ...args })
    assert.deepEqual(launched, [])
  })
})

describe('the sealed-effect reject hint', () => {
  it('closes this operation only and names its unproved sibling methods', () => {
    const hint = plainRejectHintOf({ kind: 'policy_effect_sealed', effect: 'disclosure' })
    assert.ok(
      hint?.diagnosis.endsWith(
        'Do not prove this operation again: move on to other unproved operations ' +
          '(including unproved sibling methods on this item path).',
      ),
      hint?.diagnosis,
    )
  })
})
