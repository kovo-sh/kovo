/**
 * The unproved lists keep first-seen order, a source method nobody sent shows under the mount its path is served at, and
 * `[host progress]` states the open work beside the free slots (< 5s, `$0`), over the real surface ledger, adapter
 * and Root orchestrator.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { plainRejectHintOf } from '../src/server/verify/coding-prove/prove-reject-plain-text.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'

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
    const by = {
      exchangeId: id,
      persona,
      authenticated: true,
      status,
      locationTemplate: to,
      wireObservedServedIdParams: [],
      attestedOwners: [],
    }
    const round = { workerId: 'w1', roundId: id, liveExemplar: null, universe }
    const out = ledger.recordExchange({ origin: A, ...spelled(op), ...by, ...round })
    assert.equal(out.kind, 'recorded')
  }
  const prove = (op: string, persona = 'mia', oracle = 'intra_tenant_rbac'): void => {
    const verdict = { kind: 'kernel_judged', outcome: 'enforced_control' } as const
    const by = {
      oracle,
      persona,
      verdict,
      reasonCode: 'public_operation_veto',
    }
    assert.equal(
      ledger.recordProve({
        attestedOwners: [],
        wireObservedServedIdParams: [],
        origin: A,
        ...spelled(op),
        ...by,
      }).kind,
      'recorded',
    )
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
    mainPartMoney: () => moneyLeft(10, 4),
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
  /** The footer's `open_work` counts (`null`: the segment is absent). */
  const openWork = (): string | null => {
    const text = root.footerSegments().find(s => s.key === 'open_work')?.text
    return text === undefined ? null : (/^open_work\((.*)\)$/s.exec(text)?.[1] ?? assert.fail(text))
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
  return { ledger, answer, prove, source, servedAt, root, launched, call, openWork, ops }
}

/** Reads before writes, so any verb ranking would move a row. */
const SENT = ['GET /items', 'GET /items/7', 'POST /items', 'PATCH /items/7', 'DELETE /items/7']
const FIRST_SEEN = SENT.map(op => op.replace('7', ':id'))

describe('unproved_* order', () => {
  it('is first-seen: no verb or path shape ranks a row', () => {
    const cross = rootOver()
    for (const op of SENT) for (const p of ['mia', 'max']) cross.answer(op, p, 200)
    assert.deepEqual(cross.ops().cross, FIRST_SEEN)
    const single = rootOver()
    for (const op of SENT) single.answer(op, 'mia', 200)
    assert.deepEqual(single.ops().single, FIRST_SEEN)
    const redirect = rootOver()
    for (const op of SENT) redirect.answer(op, 'mia', 302, { to: '/done' })
    assert.deepEqual(redirect.ops().redirect, FIRST_SEEN)
  })

  it('keeps a 2xx beside a 403 and a cross-fork 2xx ahead of any one-sided write', () => {
    const { answer, ops } = rootOver()
    answer('DELETE /one-sided/7', 'mia', 204)
    answer('GET /beside', 'mia', 200)
    answer('GET /beside', 'max', 403)
    answer('GET /forked/7', 'mia', 200)
    answer('GET /forked/7', 'max', 200, { universe: { kind: 'fork', forkId: 'f1' } })
    assert.deepEqual(ops().single, ['GET /beside', 'GET /forked/:id', 'DELETE /one-sided/:id'])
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
      s.answer('GET /users/7', 'mia', 404)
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

describe('the open_work segment', () => {
  it('counts the served writes of both lists nobody tried to prove, and is null once none is left', () => {
    const { ledger, answer, prove, launched, openWork } = rootOver(['src/a/', 'src/b/'])
    assert.equal(openWork(), null)
    for (const p of ['mia', 'max']) {
      answer('GET /items', p, 200)
      answer('POST /items', p, 201)
    }
    answer('DELETE /items/7', 'mia', 204)
    answer('GET /denied', 'mia', 403)
    // The other families' counts stand, whatever access control settles.
    const others =
      'unproved_input_execution=3 unproved_header_contract=3 ' +
      'untried_input_execution_writes=2 untried_header_contract_writes=2'
    assert.equal(
      openWork(),
      `untried_2xx_writes=2 unsettled_2xx_writes=2 unproved_2xx_reads=1 ${others}`,
    )
    prove('DELETE /items/7')
    assert.equal(
      openWork(),
      `untried_2xx_writes=1 unsettled_2xx_writes=1 unproved_2xx_reads=1 ${others}`,
    )
    prove('POST /items')
    assert.equal(
      openWork(),
      `unsettled_2xx_writes=1 unproved_2xx_reads=1 ${others}`,
      'max was served and never judged there',
    )
    prove('POST /items', 'max')
    for (const p of ['mia', 'max']) prove('GET /items', p)
    assert.equal(openWork(), others)
    const ops = ['GET /items', 'POST /items', 'DELETE /items/7']
    declareClosedSchema(ledger, A, ...ops)
    for (const op of ops)
      for (const oracle of ['xss_stored', 'header_contract']) prove(op, 'mia', oracle)
    assert.equal(openWork(), null)
    assert.deepEqual(launched, [], 'the host starts no worker')
  })

  it('stays one compact line: ten times the operations and directories add digits only', () => {
    const over = (count: number): string => {
      /** Letters only: a digit-bearing segment could template to `:id`. */
      const names = Array.from(
        { length: count },
        (_, i) =>
          `area-${[...String(i).padStart(4, '0')].map(d => 'bcdfghjklm'[Number(d)]).join('')}`,
      )
      const { answer, openWork } = rootOver(names.map(name => `src/${name}/`))
      for (const name of names) answer(`POST /${name}`, 'mia', 201)
      const line = openWork() ?? assert.fail('writes are open')
      assert.ok(!line.includes('\n') && !line.includes('src/'), line)
      assert.equal(
        line,
        `untried_2xx_writes=${count} unsettled_2xx_writes=${count} unproved_input_execution=${count} ` +
          `unproved_header_contract=${count} untried_input_execution_writes=${count} ` +
          `untried_header_contract_writes=${count}`,
      )
      return line.replaceAll(/\d+/g, 'N')
    }
    assert.equal(over(400), over(40))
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
    assert.match(
      hint?.diagnosis ?? '',
      /Do not prove this operation again: move on to other unproved operations \(including unproved sibling methods on this item path\)\.$/,
    )
  })
})
