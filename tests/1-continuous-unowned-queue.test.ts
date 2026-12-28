/**
 * The Root's one queue of unowned operations, and no failover of an oversized prompt (Rung 1, hermetic, `$0`, < 10s):
 *   1. `wait_for_workers` names every operation with an open proof family, unclipped and in first-seen order, `3xx`
 *      served and unsent source routes included; later deliveries state only what changed;
 *   2. the production engine delivers it, a claimed lead takes its operation out, and `finish_scan` is never held by it;
 *   3. the real turn driver never sends a prompt that overflowed one window to a profile with the same or a smaller one.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { describe, it, type TestContext } from 'node:test'
import type { FaultPlan } from '../scripts/lib/synth-llm/types.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { renderUnvisitedDirs } from '../src/server/engine/coding-swarm/live-source-dirs.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  renderWaitResult,
  unownedOperationsOf,
  UnownedQueueFeed,
  type UnownedQueueDelivery,
} from '../src/server/engine/coding-swarm/unowned-queue.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import { bash, ORIGIN, runRootOverCorpus } from './helpers/code-graph-root-run.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const at = toCanonicalOrigin(ORIGIN)!
const REJECTED: ProofSettlementState = { kind: 'kernel_judged', outcome: 'enforced_control' }
const UNARMED: ProofSettlementState = { kind: 'host_unarmed', outcome: 'open' }
const ALL = ['authz', 'input_execution', 'header_contract']

const splitOp = (op: string): { method: string; path: string } => {
  const [method = '', path = ''] = op.split(' ')
  return { method, path }
}

/** Letters only: a digit-bearing segment could template to `:id`. */
const word = (i: number): string =>
  `area-${[...String(i).padStart(4, '0')].map(d => 'bcdfghjklm'[Number(d)]).join('')}`

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: ORIGIN,
    ledger,
    counter: () => {},
    personas: ['mia', 'max'].map(id => ({ id, authenticated: true })),
    onAnomaly: () => {},
  })
  const { board } = factBoundBoard()
  const feed = new UnownedQueueFeed()
  let n = 0
  return {
    ledger,
    board,
    feed,
    answer: (op: string, persona: string, status: number, to: string | null = null) => {
      const id = `x${++n}`
      const by = { persona, authenticated: true, status, locationTemplate: to }
      const round = { exchangeId: id, workerId: 'w1', roundId: id, liveExemplar: null }
      const universe = { kind: 'canonical' } as const
      const out = ledger.recordExchange({
        origin: ORIGIN,
        ...splitOp(op),
        ...by,
        ...round,
        universe,
      })
      assert.equal(out.kind, 'recorded')
    },
    judge: (op: string, persona: string, oracle: string, verdict = REJECTED) => {
      const by = { oracle, persona, verdict, reasonCode: 'public_operation_veto' }
      assert.equal(ledger.recordProve({ origin: ORIGIN, ...splitOp(op), ...by }).kind, 'recorded')
    },
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(op => ({ method: splitOp(op).method, pathTemplate: splitOp(op).path })),
      ),
    deliver: () =>
      feed.deliver(unownedOperationsOf(adapter.tally().unproved.rows.open, board.leads.rows())),
  }
}

const opsOf = (d: UnownedQueueDelivery): string[] =>
  d.rows.map(r => `${r.method} ${r.pathTemplate}`)

describe('the unowned queue', () => {
  it('names every row past ten in first-seen order, 3xx and unsent source routes included', () => {
    const s = surface()
    const reads = Array.from({ length: 200 }, (_, i) => `GET /${word(i)}`)
    for (const op of reads) s.answer(op, 'mia', 200)
    s.answer('POST /orders', 'mia', 302, '/orders/:id')
    s.answer('GET /guess', 'mia', 404) // nothing named it and nobody was served
    s.source('DELETE /orders/{id}', 'POST /orders/{id}?command=approve')
    const d = s.deliver()
    assert.deepEqual(opsOf(d), [
      ...reads,
      'POST /orders',
      'DELETE /orders/:id',
      'POST /orders/:id?command=approve',
    ])
    assert.deepEqual([d.total, d.unchanged, d.removed], [203, 0, []])
    assert.deepEqual(d.rows.at(200), {
      method: 'POST',
      pathTemplate: '/orders',
      origin: at,
      answeringPersonas: { mia: [302] },
      personaCoverage: 'redirect_only',
      proveAttempts: 0,
      outstandingProofFamilies: ALL,
    })
    assert.deepEqual(d.rows.at(201)?.answeringPersonas, {}, 'no request reached it')
    assert.deepEqual(
      [d.rows.at(0), d.rows.at(201)].map(r => r?.personaCoverage),
      ['single_persona_2xx', 'unserved'],
    )
  })

  it('each family leaves on its own verdict; authz waits for every persona served', () => {
    const s = surface()
    s.answer('PATCH /orders/7', 'mia', 200)
    s.answer('PATCH /orders/7', 'max', 200)
    s.answer('PATCH /orders/7', 'max', 403)
    s.deliver()
    const open = () => s.deliver().rows.map(r => [r.proveAttempts, r.outstandingProofFamilies])
    s.judge('PATCH /orders/7', 'mia', 'intra_tenant_rbac')
    assert.deepEqual(open(), [[1, ALL]], 'max was served and never judged')
    s.judge('PATCH /orders/7', 'max', 'intra_tenant_rbac', UNARMED)
    assert.deepEqual(open(), [[2, ALL]], 'an unarmed round judges nothing and still counts')
    s.judge('PATCH /orders/7', 'max', 'intra_tenant_rbac')
    assert.deepEqual(open(), [[3, ['input_execution', 'header_contract']]])
    s.judge('PATCH /orders/7', 'max', 'header_contract')
    assert.deepEqual(open(), [[4, ['input_execution']]])
    s.judge('PATCH /orders/7', 'max', 'xss_stored')
    const last = s.deliver()
    assert.deepEqual([last.total, last.rows], [0, []])
    assert.deepEqual(last.removed, [`PATCH /orders/:id @${ORIGIN}`])
  })

  it('a later delivery states only what changed, and a fresh context gets the whole queue', () => {
    const s = surface()
    for (let i = 0; i < 12; i += 1) s.answer(`GET /${word(i)}`, 'mia', 200)
    assert.equal(s.deliver().rows.length, 12)
    assert.deepEqual(s.deliver(), { total: 12, unchanged: 12, removed: [], rows: [] })
    s.answer(`GET /${word(3)}`, 'max', 403)
    const changed = s.deliver()
    assert.deepEqual([changed.unchanged, opsOf(changed)], [11, [`GET /${word(3)}`]])
    assert.deepEqual(changed.rows[0]?.answeringPersonas, { mia: [200], max: [403] })
    s.feed.restart()
    assert.equal(s.deliver().rows.length, 12)
  })

  it('a claimed lead takes its operation out until its holder stops', () => {
    const s = surface()
    s.answer('PATCH /orders/7', 'mia', 200)
    s.answer('GET /orders', 'mia', 200)
    const anchor = { origin: null, route: operationKey('PATCH /orders/:id'), oracle: null }
    const { event } = s.board.postLead('w1', 'src', 'no guard', { kind: 'model_authored' }, anchor)
    assert.equal(s.deliver().total, 2, 'an open lead has no owner')
    const noWire = { readWire: (cursor: number) => ({ rows: [], cursor }) }
    assert.equal(s.board.leads.claim(event.seq, 'w2', noWire).kind, 'claimed')
    assert.deepEqual(s.deliver().removed, [`PATCH /orders/:id @${ORIGIN}`])
    const cause = { kind: 'session_ended', status: 'finished' } as const
    s.board.recordWorkerLifecycle('w2', { phase: 'stopped', cause })
    assert.deepEqual(opsOf(s.deliver()), ['PATCH /orders/:id'])
  })

  it('the wait text is JSON with one row per line, empty queue included', () => {
    const s = surface()
    const render = () =>
      renderWaitResult({ reports: [], hostSummary: { unownedOperations: s.deliver() } })
    const empty = { total: 0, unchanged: 0, removed: [], rows: [] }
    assert.deepEqual(JSON.parse(render()), {
      reports: [],
      hostSummary: {},
      unownedOperations: empty,
    })
    for (let i = 0; i < 12; i += 1) s.answer(`GET /${word(i)}`, 'mia', 200)
    const text = render()
    assert.equal(JSON.parse(text).unownedOperations.rows.length, 12)
    assert.equal(text.split('\n').filter(l => l.startsWith('  {"method":"GET"')).length, 12)
  })
})

describe('the production Root', () => {
  it('reads the whole queue on wait_for_workers, then its changes, and finishes with it open', async t => {
    const repo = writeCodeGraphCorpus()
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const s = surface()
    for (let i = 0; i < 25; i += 1) s.answer(`GET /${word(i)}`, 'alice', i % 2 ? 200 : 302)
    const { seen } = await runRootOverCorpus(
      repo,
      [
        ['wait_for_workers', {}],
        bash(`kovo-board lead app --route 'GET /${word(1)}' --at app/views.py:18 no guard`),
        bash('kovo-board claim 1'),
        ['wait_for_workers', {}],
        ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
      ],
      undefined,
      {},
      undefined,
      s.ledger,
    )
    const queues = seen
      .at(-1)!
      .filter(m => m.role === 'tool' && (m.content ?? '').includes('"unownedOperations"'))
      .map(m => {
        const text = m.content ?? ''
        return JSON.parse(text.slice(text.indexOf('{'))).unownedOperations as UnownedQueueDelivery
      })
    assert.equal(queues.length, 2)
    const [whole, change] = queues as [UnownedQueueDelivery, UnownedQueueDelivery]
    const names = Array.from({ length: 25 }, (_, i) => `GET /${word(i)}`)
    assert.deepEqual(
      opsOf(whole).filter(op => names.includes(op)),
      names,
    )
    assert.equal(whole.rows.length, whole.total)
    assert.ok(change.removed.includes(`GET /${word(1)} @${ORIGIN}`), change.removed.join())
    assert.ok(!opsOf(change).some(op => names.includes(op)), 'an unchanged row is not repeated')
    assert.equal(seen.length, 5, 'finish_scan is accepted on its first call')
  })

  it('unvisited_dirs stays a count, or unknown', () => {
    const listed = { anchored: 0, total: 2, unvisited: ['src/a', 'src/b'] }
    assert.equal(renderUnvisitedDirs(listed), 'unvisited_dirs=2')
    const unknown = { anchored: 0, total: null, unvisited: null }
    assert.equal(renderUnvisitedDirs(unknown), 'unvisited_dirs=unknown')
  })
})

describe('context_overflow failover in the turn driver', () => {
  const OVERFLOW: FaultPlan = { http: { kind: 'http_400_context_overflow' } }

  /** Which profiles one turn dialed, and how it ended, over `windows` in priority order. */
  async function dial(t: TestContext, windows: readonly number[], overflows: readonly number[]) {
    const dir = storeScratchDir('kovo-p69-overflow-')
    const storage = openPrimedStore(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId } = await setupApprovedRun(storage)
    t.after(() => disposeRunScope(runId))
    const runtime = createSimRuntime(1)
    const provider = createSimProvider({
      ...{ seed: 1, latency: createSimTapes(1).latency, runtime },
      profiles: windows.map((_, i) => ({
        id: `p${i}`,
        fault: () => (overflows.includes(i) ? OVERFLOW : undefined),
      })),
      brain: () => ({ kind: 'text', label: 'served', text: 'the turn was served' }),
    })
    const pool = provider.profiles.map((p, i) => ({ ...p, contextWindow: windows[i]! }))
    const signal = new AbortController().signal
    const driver = createV9TurnDriver({
      ...{ runtime, storage, signal, providerSeams: provider.seams },
      ...{ run: storage.run(runId), pool, secrets: [] },
      metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
      horizon: createStallCreditedRunTimeHorizon({
        ...{ baseDeadlineMs: runtime.wallNow() + 3_600_000, maxDurationMs: 3_600_000 },
        ...{ signal, runtime },
      }),
      ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
    })
    const asset = { assetId: 'a', title: 'a', score: 1, routes: [], invariants: [], signals: [] }
    const request: Option7TurnRequest = {
      ...{ asset: asset as never, branchId: 'w1', turn: 1, toolNames: ['bash'] },
      messages: [
        { role: 'system', content: 'Verify the operation.' },
        { role: 'user', content: 'Dossier.' },
      ],
    }
    let ended = 'served'
    await runtime.run(async () => {
      try {
        await driver(request)
      } catch (err) {
        ended = (err as { kind?: string }).kind ?? String(err)
      }
    })
    return { dialed: provider.requests.map(r => r.profileId), ended }
  }

  it('an equal or smaller window is never dialed: the typed overflow surfaces after one request', async t => {
    const out = await dial(t, [128_000, 128_000, 64_000], [0, 1, 2])
    assert.deepEqual(out, { dialed: ['p0'], ended: 'context_overflow' })
  })

  it('only a strictly larger window takes the turn over', async t => {
    const out = await dial(t, [128_000, 128_000, 256_000], [0, 1])
    assert.deepEqual(out, { dialed: ['p0', 'p2'], ended: 'served' })
  })
})
