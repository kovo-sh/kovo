/**
 * The run's one list of open operations, and no failover of an oversized prompt (Rung 1, hermetic, `$0`, < 10s):
 *   1. `kovo-board open` names every operation with an open proof family, unclipped and in first-seen order, `3xx`
 *      served and unsent source routes included;
 *   2. the production engine serves it, a claimed lead leaves its operation open, and `finish_scan` is never held by it;
 *   3. the real turn driver never sends a prompt that overflowed one window to a profile with the same or a smaller one.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { describe, it, type TestContext } from 'node:test'
import type { FaultPlan } from '../scripts/lib/synth-llm/types.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { claimOf, type FrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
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
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { isErr } from '../src/server/core/fx/result.ts'

const at = toCanonicalOrigin(ORIGIN)!
const REJECTED: ProofSettlementState = { kind: 'kernel_judged', outcome: 'enforced_control' }
const CONFIRMED: ProofSettlementState = { kind: 'confirmed', receiptId: 'rc' }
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
  let n = 0
  return {
    ledger,
    board,
    answer: (op: string, persona: string, status: number, to: string | null = null) => {
      const id = `x${++n}`
      const by = {
        persona,
        authenticated: true,
        status,
        locationTemplate: to,
        credentialBearing: { kind: 'none' } as const,
        wireObservedServedIdParams: [],
        attestedOwners: [],
      }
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
      assert.equal(
        ledger.recordProve({
          attestedOwners: [],
          wireObservedServedIdParams: [],
          origin: ORIGIN,
          ...splitOp(op),
          ...by,
        }).kind,
        'recorded',
      )
    },
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(op => ({ method: splitOp(op).method, pathTemplate: splitOp(op).path })),
      ),
    /** The operation rows nobody but `reader` holds. */
    open: (reader = 'w1') =>
      adapter
        .frontier()
        .filter((i): i is Extract<FrontierItem, { kind: 'operation' }> => i.kind === 'operation')
        .filter(i => [null, reader].includes(board.leads.frontierHolderOf(claimOf(i))))
        .map(i => i.row),
  }
}

const opsOf = (rows: readonly { method: string; pathTemplate: string }[]): string[] =>
  rows.map(r => `${r.method} ${r.pathTemplate}`)

describe('the open operations', () => {
  it('names every row past ten in first-seen order, 3xx and unsent source routes included', () => {
    const s = surface()
    const reads = Array.from({ length: 200 }, (_, i) => `GET /${word(i)}`)
    for (const op of reads) s.answer(op, 'mia', 200)
    s.answer('POST /orders', 'mia', 302, '/orders/:id')
    // Nothing named it, and every persona of the run was answered `404`.
    for (const persona of ['mia', 'max']) s.answer('GET /guess', persona, 404)
    s.source('DELETE /orders/{id}', 'POST /orders/{id}?command=approve')
    const rows = s.open()
    assert.deepEqual(opsOf(rows), [
      ...reads,
      ...['POST /orders', 'DELETE /orders/:id', 'POST /orders/:id?command=approve'],
    ])
    assert.equal(rows.length, 203)
    assert.deepEqual(rows.at(200), {
      method: 'POST',
      pathTemplate: '/orders',
      origin: at,
      wireObservedServedIdParams: [],
      answeringPersonas: { mia: [302] },
      anonymousCarriers: [],
      anonymousSplits: [],
      personaCoverage: 'redirect_only',
      actedBasis: { kind: 'prg_write_3xx' },
      redirectLocations: ['/orders/:id'],
      proveAttempts: 0,
      proberOwnerPairs: [],
      servedOwners: [],
      ...{ siblingActedPersonas: [], siblingReadOwners: [], siblingWrites: [] },
      untestedPersonas: ['max'],
      outstandingProofFamilies: ALL,
      untriedProofFamilies: ALL,
      ...{ handlers: [], guardNotes: [] },
      params: { kind: 'undeclared', sentCount: 0, unreadRequests: 0, triedInputOracles: [] },
    })
    assert.deepEqual(rows.at(201)?.answeringPersonas, {}, 'no request reached it')
    assert.deepEqual(
      [rows.at(0), rows.at(201)].map(r => r?.personaCoverage),
      ['single_persona_2xx', 'unserved'],
    )
  })

  it('each family leaves on its own first verdict, whoever it judged', () => {
    const s = surface()
    s.answer('PATCH /orders/7', 'mia', 200)
    s.answer('PATCH /orders/7', 'max', 200)
    s.answer('PATCH /orders/7', 'max', 403)
    declareClosedSchema(s.ledger, ORIGIN, 'PATCH /orders/7')
    const open = () => s.open().map(r => [r.proveAttempts, r.outstandingProofFamilies])
    s.judge('PATCH /orders/7', 'max', 'intra_tenant_rbac', UNARMED)
    assert.deepEqual(open(), [[1, ALL]], 'an unarmed round judges nothing and still counts')
    s.judge('PATCH /orders/7', 'mia', 'intra_tenant_rbac')
    assert.deepEqual(open(), [[2, ['input_execution', 'header_contract']]])
    assert.deepEqual(s.open()[0]?.accessOpen, [{ persona: 'max', reason: 'refusal_recorded' }])
    s.judge('PATCH /orders/7', 'max', 'intra_tenant_rbac')
    assert.deepEqual(open(), [[3, ['input_execution', 'header_contract']]])
    assert.equal(s.open()[0]?.accessOpen, undefined)
    s.judge('PATCH /orders/7', 'max', 'header_contract')
    assert.deepEqual(open(), [[4, ['input_execution']]])
    s.judge('PATCH /orders/7', 'max', 'xss_stored')
    assert.deepEqual(open(), [[5, ['input_execution']]], 'a refutation rules out one sink alone')
    s.judge('PATCH /orders/7', 'max', 'query_differential', CONFIRMED)
    assert.deepEqual(open(), [])
  })

  it('a claimed lead never takes its operation out, a claimed row does until its holder stops', () => {
    const s = surface()
    s.answer('PATCH /orders/7', 'mia', 200)
    s.answer('GET /orders', 'mia', 200)
    const anchor = { origin: null, route: operationKey('PATCH /orders/:id'), oracle: null }
    const { event } = s.board.postLead('w1', 'src', 'no guard', { kind: 'model_authored' }, anchor)
    assert.equal(s.open().length, 2, 'an open lead has no owner')
    const noWire = { readWire: (cursor: number) => ({ rows: [], cursor }) }
    assert.equal(s.board.leads.claim(event.seq, 'w2', noWire).kind, 'claimed')
    assert.equal(s.open().length, 2, 'a claimed lead holds no row')
    const row = { kind: 'operation', origin: at, route: anchor.route } as const
    const claim = { ...row, wireObservedServedIdParams: [] }
    assert.equal(s.board.leads.claimFrontier(claim, 'w2', noWire).kind, 'claimed')
    assert.deepEqual(opsOf(s.open()), ['GET /orders'])
    assert.equal(s.open('w2').length, 2, 'its holder still sees it')
    const cause = { kind: 'session_ended', status: 'finished' } as const
    s.board.recordWorkerLifecycle('w2', { phase: 'stopped', cause })
    assert.deepEqual(opsOf(s.open()), ['PATCH /orders/:id', 'GET /orders'])
  })
})

describe('the production Root', () => {
  it('reads every open row with kovo-board open, claims one, and finishes with them open', async t => {
    const repo = writeCodeGraphCorpus()
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const s = surface()
    for (let i = 0; i < 25; i += 1) s.answer(`GET /${word(i)}`, 'alice', i % 2 ? 200 : 302)
    const { seen } = await runRootOverCorpus(
      repo,
      [
        bash('kovo-board open'),
        bash(`kovo-board claim 'GET /${word(1)}'`),
        bash('kovo-board open'),
        ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
      ],
      undefined,
      {},
      undefined,
      s.ledger,
    )
    const results = seen
      .at(-1)!
      .filter(m => m.role === 'tool')
      .map(m => m.content ?? '')
    const names = Array.from({ length: 25 }, (_, i) => `GET /${word(i)}`)
    const stateOf = (text: string | undefined, op: string) =>
      text
        ?.split('\n')
        .map(l => l.split('\t'))
        .find(([kind, name]) => kind === 'OP' && name === `${op} @${ORIGIN}`)?.[2]
    for (const op of names) assert.equal(stateOf(results[0], op), 'open', op)
    assert.match(results[1] ?? '', /claimed GET \/\S+ @\S+ observed_wire=/)
    assert.equal(stateOf(results[2], names[1]!), 'held_by_you')
    assert.equal(stateOf(results[2], names[2]!), 'open')
    assert.equal(seen.length, 4, 'finish_scan is accepted on its first call')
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
      const turn = await driver(request)
      if (isErr(turn))
        ended = turn.error.kind === 'provider_failed' ? turn.error.failure.kind : turn.error.kind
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
