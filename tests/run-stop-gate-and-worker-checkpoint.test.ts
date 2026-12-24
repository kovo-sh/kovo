/**
 * C87 W1-S2 (< 5s, $0): the typed run stop gate and the extracted worker conversation checkpoint.
 *   - `RunStopGate` trips on `RunStopTrip` literals only (`@ts-expect-error` on `run_end` / invented reasons), records
 *     the first trip once, and its `dispose()` teardown aborts WITHOUT a `coding_swarm.stop_gate.*` counter.
 *   - `OperatorBudget` is derived from the engine config (`usd_only` never arms a deadline); `budgetUsd = 0` refuses.
 *   - the terminal disposition and the recorded stop reason are exhaustive over the typed trips.
 *   - the `$0` persona preflight fires primarily on broker custody `degraded` across ALL authenticated personas; the
 *     floor-401 read is the residual fallback; an anonymous-only roster is always healthy.
 *   - `WorkerSession` keeps the PROACTIVE overflow checkpoint (registered checkpoint ratio) and shares the opening
 *     brief budget proportionally to measured section bytes (no fixed share constants).
 */
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { resolveSwarmSessionBriefMaxBytes } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type {
  KovoEngineConfig,
  KovoScanRuntime,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  operatorBudgetOf,
  personaAuthPreflight,
  personaAuthPreflightError,
  RunStopGate,
  runStopReason,
  terminalDisposition,
  type RunStopTrip,
} from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { renderSwarmBoardEvent, SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  proportionalByteShares,
  renderSharedPlaneFacts,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { SESSION_OPENING_TAIL } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  boardSectionTitle,
  observedSurfaceNote,
  renderOpeningTurn,
  WorkerSession,
} from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'

function gateRuntime(wallNow: () => number, spendUsd = 0) {
  const counters = new Map<string, number>()
  const rt = {
    hostRuntime: liveRuntimeAtWall(wallNow),
    telemetry: {
      recordCounter: (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => spendUsd,
      elapsedSec: () => 0,
    },
  } as unknown as KovoScanRuntime
  return { rt, counters }
}

const cfg = (over: Partial<KovoEngineConfig> = {}): KovoEngineConfig => ({
  target: 'http://127.0.0.1:9',
  budgetUsd: 1,
  ...over,
})

describe('RunStopGate (typed trips, OperatorBudget, dispose teardown)', () => {
  it('records only the first trip and aborts every child', () => {
    const { rt, counters } = gateRuntime(() => 0)
    const gate = new RunStopGate(rt, cfg())
    assert.equal(gate.open(), true)
    assert.equal(gate.stop('worker_failed'), false)
    gate.stop('root_failed')
    assert.equal(gate.first, 'worker_failed')
    assert.equal(gate.signal.aborted, true)
    assert.deepEqual([...counters], [['coding_swarm.stop_gate.worker_failed', 1]])
  })

  it('a spent budget closes admission without aborting; the deadline behind it still does', async () => {
    for (const trip of ['usd_budget', 'turn_budget'] as const) {
      const { rt, counters } = gateRuntime(Date.now, trip === 'usd_budget' ? 1 : 0)
      const gate = new RunStopGate(rt, cfg({ deadlineMs: Date.now() + 50 }))
      if (trip === 'turn_budget') gate.stop(trip)
      assert.equal(gate.open(), false)
      assert.equal(gate.open(), false, 'admission stays closed')
      assert.equal(gate.signal.aborted, false, 'work in flight drains')
      await new Promise(resolve => gate.signal.addEventListener('abort', resolve, { once: true }))
      assert.match(String(gate.signal.reason), /stopped: deadline/)
      assert.equal(gate.first, trip, 'the first trip stays the stop reason')
      assert.deepEqual([...counters], [[`coding_swarm.stop_gate.${trip}`, 1]])
    }
  })

  it('dispose() aborts a stragglers signal without any stop_gate counter (no run_end trip)', () => {
    const { rt, counters } = gateRuntime(() => 0)
    const gate = new RunStopGate(rt, cfg({ deadlineMs: 10_000 }))
    gate.dispose()
    assert.equal(gate.signal.aborted, true)
    assert.equal(gate.first, null)
    assert.equal(counters.size, 0)
    assert.equal(runStopReason(gate.first, false, null), 'floor_complete')
  })

  it('a zero USD budget refuses at once; a usd-only budget never arms a deadline', () => {
    assert.deepEqual(operatorBudgetOf(cfg({ budgetUsd: 0 })), { kind: 'usd_only', budgetUsd: 0 })
    assert.deepEqual(operatorBudgetOf(cfg({ deadlineMs: 5 })), {
      kind: 'usd_and_deadline',
      budgetUsd: 1,
      deadlineMs: 5,
    })
    const zero = gateRuntime(() => Number.MAX_SAFE_INTEGER)
    const gate = new RunStopGate(zero.rt, cfg({ budgetUsd: 0 }))
    assert.equal(gate.open(), false)
    assert.equal(gate.first, 'usd_budget')
    const usdOnly = new RunStopGate(gateRuntime(() => Number.MAX_SAFE_INTEGER).rt, cfg())
    assert.equal(usdOnly.open(), true, 'no deadline without an operator deadline')
    usdOnly.dispose()
  })

  it('a passed deadline trips at construction', () => {
    const { rt, counters } = gateRuntime(() => 100)
    const gate = new RunStopGate(rt, cfg({ deadlineMs: 100 }))
    assert.equal(gate.first, 'deadline')
    assert.equal(counters.get('coding_swarm.stop_gate.deadline'), 1)
  })

  it('maps every trip to a terminal disposition and stop reason', () => {
    const cases: readonly (readonly [RunStopTrip, string])[] = [
      ['usd_budget', 'budget'],
      ['turn_budget', 'budget'],
      ['deadline', 'deadline'],
      ['upstream_aborted', 'inconclusive'],
      ['origin_liveness_lost', 'inconclusive'],
      ['persona_auth_unhealthy_preflight', 'inconclusive'],
      ['worker_failed', 'inconclusive'],
      ['root_failed', 'inconclusive'],
      ['engine_error', 'inconclusive'],
    ]
    for (const [trip, disposition] of cases) {
      assert.equal(terminalDisposition(null, trip), disposition, trip)
      assert.equal(runStopReason(trip, true, { rootExit: 'finished' }), trip)
    }
    assert.equal(terminalDisposition('verified', 'deadline'), 'verified')
    assert.equal(terminalDisposition(null, null), 'inconclusive')
    assert.equal(runStopReason(null, true, null), 'engine_error')
    assert.equal(runStopReason(null, false, { rootExit: 'empty_response' }), 'root_empty_response')
    assert.equal(runStopReason(null, false, { rootExit: null }), 'finished')
  })
})

describe('$0 persona preflight: custody degraded first, floor 401 residual', () => {
  const seeded = [{ persona: 'alice', sends: 3, status401: 0 }]
  it('fails when broker custody reports every authenticated persona degraded', () => {
    const health = new Map([
      ['alice', 'degraded'],
      ['bob', 'degraded'],
    ] as const)
    const p = personaAuthPreflight({ authenticated: ['alice', 'bob'], health, seeded })
    assert.deepEqual(p, { kind: 'custody_degraded', personas: ['alice', 'bob'] })
    assert.equal(
      personaAuthPreflightError(p)?.message,
      'PERSONA_AUTH_UNHEALTHY_PREFLIGHT: custody_degraded=alice,bob ($0.00 LLM)',
    )
  })

  it('stays healthy while any authenticated persona is not degraded', () => {
    const health = new Map([
      ['alice', 'degraded'],
      ['bob', 'healed'],
    ] as const)
    const p = personaAuthPreflight({ authenticated: ['alice', 'bob'], health, seeded })
    assert.deepEqual(p, { kind: 'healthy' })
    assert.equal(personaAuthPreflightError(p), null)
  })

  it('falls back to the all-401 floor read and never refuses an anonymous-only roster', () => {
    const dead = [{ persona: 'alice', sends: 2, status401: 2 }]
    const p = personaAuthPreflight({ authenticated: ['alice'], health: new Map(), seeded: dead })
    assert.equal(p.kind, 'floor_401')
    assert.equal(
      personaAuthPreflightError(p)?.message,
      'PERSONA_AUTH_UNHEALTHY_PREFLIGHT: persona_401=alice:2/2 ($0.00 LLM)',
    )
    const anon = personaAuthPreflight({ authenticated: [], health: new Map(), seeded: [] })
    assert.deepEqual(anon, { kind: 'healthy' })
  })
})

describe('proportionalByteShares', () => {
  const sec = (overhead: number, body: number) => ({ overhead, body })
  it('grants every whole need when the sections fit', () => {
    assert.deepEqual(proportionalByteShares(100, [sec(5, 5), sec(5, 0), sec(5, 25)]), [10, 0, 30])
  })
  it('keeps each overhead and shares the rest by body bytes when they overflow', () => {
    const shares = proportionalByteShares(100, [sec(10, 300), sec(10, 0), sec(10, 100)])
    assert.deepEqual(shares, [70, 0, 30])
    assert.ok(shares.reduce((a, n) => a + n, 0) <= 100)
  })
  it('shares whole needs proportionally when even the overheads overflow', () => {
    assert.deepEqual(proportionalByteShares(10, [sec(15, 15), sec(5, 5)]), [7, 2])
  })
})

describe('WorkerSession: proactive checkpoint + proportional opening brief', () => {
  const dirs: string[] = []
  after(() => {
    for (const d of dirs) rmSync(d, { recursive: true, force: true })
  })

  function session(contextWindow: number) {
    const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-worker-checkpoint-'))
    dirs.push(scratchDir)
    const counters = new Map<string, number>()
    const count = (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d)
    const rt = {
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: { recordCounter: count, spendUsd: () => 0, elapsedSec: () => 0 },
      surface: { read: () => null },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: null,
    } as unknown as MinimalSwarmRuntime
    const board = new SwarmBoard(() => {})
    const scratch = new WorkerScratch(scratchDir, undefined)
    const s = new WorkerSession({
      o: {
        rt,
        board,
        ledger: createSwarmRunLedger(),
        workerId: 'w1',
        area: 'src/api',
        sessionId: 'run:w1',
        scratchDir,
        contextWindow,
        role: { kind: 'child', brief: 'BRIEF' },
      },
      scratch,
      systemPrompt: 'SYSTEM',
      outputsDir: join(scratchDir, 'outputs'),
      now: () => 0,
      counter: (n, d) => count(`coding_swarm_minimal.${n}`, d),
      swarmCounter: (n, d) => count(`coding_swarm.${n}`, d),
      stats: () => ({ turns: 4, toolCalls: 2, spills: 0 }),
    })
    return { s, board, counters, scratchDir, scratch }
  }

  const usage = (inputTokens: number) => ({
    usage: { inputTokens, outputTokens: 0, cachedInputTokens: 0, costUsd: 0 },
  })

  it('checkpoints into a fresh conversation only at the registered ratio of the window', async () => {
    const { s, counters, scratchDir } = session(10_000)
    await s.open()
    s.noteResponse(usage(5_000))
    await s.checkpointIfOverflowing()
    assert.equal(s.checkpointResets, 0)
    assert.equal(s.conversationId(), 'w1')
    s.noteResponse(usage(9_000))
    await s.checkpointIfOverflowing()
    assert.equal(s.checkpointResets, 1)
    assert.equal(s.conversationId(), 'w1.r1')
    assert.equal(s.sessionTurns, 0)
    assert.equal(counters.get('coding_swarm_minimal.checkpoint_reset'), 1)
    assert.ok(existsSync(join(scratchDir, 'checkpoints', 'r1.md')))
    assert.ok(existsSync(join(scratchDir, 'sessions', 'w1.jsonl')))
    const fresh = s.snapshot()
    assert.equal(
      fresh.length,
      3,
      'system prompt, shared head, checkpoint assignment; no prior history',
    )
    assert.match(fresh[2]!.content ?? '', /Resuming from checkpoint 1 — w1 @ src\/api/)
    assert.doesNotMatch(
      fresh[2]!.content ?? '',
      /Last reasoning:/,
      'pointer-only: no tail carry-over',
    )
  })

  it('renders every board line when it fits and omits the oldest (counted) once it overflows', async () => {
    const small = session(100_000)
    small.board.postSystemAlert('host', 'alert one')
    await small.s.open()
    assert.match(small.s.snapshot()[2]!.content ?? '', /alert one/)
    assert.equal(small.counters.get('coding_swarm_minimal.brief.board_omitted'), undefined)
    // The pure layout the eval fixtures share renders the production opening byte for byte.
    const layout = {
      area: 'src/api',
      workerId: 'w1',
      checkpointHeader: '',
      sharedPlaneFacts: renderSharedPlaneFacts(small.scratch.shared),
      surface: observedSurfaceNote(null),
      kind: 'child_verify' as const,
      brief: 'BRIEF',
    }
    const events = small.board.readDeltaSince(0).events.map(renderSwarmBoardEvent)
    const [, head, assignment] = small.s.snapshot()
    assert.equal(head!.content, layout.sharedPlaneFacts)
    assert.equal(
      `${head!.content}\n\n${assignment!.content}`,
      renderOpeningTurn(layout, [
        { title: boardSectionTitle(events.length), text: events.join('\n') },
      ]),
    )

    const tiny = session(3_000)
    for (let i = 0; i < 40; i += 1)
      tiny.board.postSystemAlert('host', `alert ${i} ${'x'.repeat(40)}`)
    await tiny.s.open()
    const opening = tiny.s
      .snapshot()
      .slice(1)
      .map(m => m.content)
      .join('\n\n')
    const fixedOpening = opening.slice(0, opening.indexOf('Board (#1..'))
    const tail = opening.slice(opening.indexOf(SESSION_OPENING_TAIL.child_verify))
    const budget = resolveSwarmSessionBriefMaxBytes(3_000)
    assert.ok(
      Buffer.byteLength(opening) - Buffer.byteLength(tail) <= budget,
      `${Buffer.byteLength(fixedOpening)}B head + board stay within the ${budget}B brief budget`,
    )
    assert.ok((tiny.counters.get('coding_swarm_minimal.brief.board_omitted') ?? 0) > 0)
    assert.match(opening, /alert 39 /, 'newest kept')
    assert.doesNotMatch(opening, /alert 0 x/, 'oldest omitted')
    assert.ok(existsSync(join(tiny.scratchDir, 'board.md')), 'full board persisted')
  })

  it('a checkpoint resume opens with pointers only: own posts stay in the ledger, the board keeps its budget', async () => {
    const { s, board, counters, scratchDir } = session(3_000)
    await s.open()
    for (let i = 0; i < 30; i += 1) {
      board.postSystemAlert('host', `alert ${i} ${'x'.repeat(40)}`)
      board.postNote('w1', `own ${i} ${'y'.repeat(40)}`)
    }
    s.noteResponse(usage(2_900))
    await s.checkpointIfOverflowing()
    const opening = s.snapshot()[2]!.content ?? ''
    assert.match(opening, /alert 29 /, 'newest sibling event kept')
    assert.doesNotMatch(opening, /own \d+ /, 'own posts are read from the ledger, not carried over')
    assert.match(
      opening,
      new RegExp(`checkpoint ledger: ${join(scratchDir, 'checkpoints', 'r1.md')}`),
    )
    assert.ok((counters.get('coding_swarm_minimal.brief.board_omitted') ?? 0) > 0)
    for (const key of ['own_posts', 'reasoning'])
      assert.equal(counters.get(`coding_swarm_minimal.brief.${key}_omitted`), undefined, key)
  })
})

/** Compile-time pins: each `@ts-expect-error` must stay an error or `tsc` fails. */
function compileTimePins(gate: RunStopGate): void {
  // @ts-expect-error -- `run_end` is teardown (`dispose()`), never a trip.
  gate.stop('run_end')
  // @ts-expect-error -- invented stop reasons are not representable.
  gate.stop('bogus')
}
void compileTimePins
