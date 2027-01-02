/**
 * Pulse 18 resilience (Reflex #19 chaos, < 5s, $0, no Docker / live LLM):
 *
 *   (a) drain reserve: ONE bounded reserve (`runDeadlineReserveMs`: 10% of the timeout, at most 15s) sits between a
 *       run's stall-credited engine deadline and the CLI hard stop (`computeV9RunHardStop`), subtracted exactly once. A
 *       run whose provider-stall credit reaches its `300s` ceiling still persists `v9.option7.completed`, starts Tier 2
 *       inside the CLI poll window and exits `0`; a drain that outlasts the reserve is stopped (exit `1`).
 *   (b) `stop_worker` mid settlement: the Root's stop of a child inside an active `kovo-run --prove` round lets that
 *       round settle (its caller signal never aborted) before the child exits `stopped_by_root` without another turn;
 *       the run's own abort (hard deadline) still cancels the round at once, and the grace never outlives the deadline.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createStallCreditedRunTimeHorizon,
  hardStopCappedDeadlineMs,
} from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { computeV9RunHardStop } from '../src/server/engine/live-adapters.ts'
import { computeV9DeadlineMs } from '../src/server/engine/live-bootstrap.ts'
import type { RunHardStop } from '../src/server/engine/provider-stall-credit.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { runDeadlineReserveMs } from '../src/server/core/budgets/run-safety-budgets-deadline.ts'
import { MAX_PROVIDER_STALL_CREDIT_MS } from '../src/server/run-safety-budgets.ts'
import { determineExitCodeFromSarif } from '../scripts/lib/cli-exit-code.ts'
import { createTier2PollDeadline } from '../scripts/lib/tier2-poll-deadline.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import type { SettledWorkerReport } from '../src/server/engine/coding-swarm/root-worker-events.ts'
import { nextReports } from './helpers/worker-events.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { UNMETERED_OUTAGE } from './helpers/outage-account.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const DRAIN_MS = 8_000
const T0 = 1_700_000_000_000

interface CliOutcome {
  readonly status: 'complete' | 'stopped'
  readonly exitCode: 0 | 1 | 2
  readonly persistedCompleted: boolean
}

/**
 * The CLI `--timeout-sec` run on a virtual clock: the engine deadline is the stall-credited horizon (credited to its
 * ceiling), the drain persists `v9.option7.completed` and starts Tier 2 at `deadline + drain`; the poll loop mirrors
 * `scripts/cli.ts` (1s polls until the Tier-2-aware stop, then `stop` when still running).
 */
function simulateCliRun(
  timeoutSec: number,
  hardStop: RunHardStop,
  drainMs: number,
  /** Teardown, graph build and repo pin between the engine's end and the pass's `started`. */
  closeGapMs = 0,
): CliOutcome & { effectiveDeadlineMs: number } {
  const engineDurationMs = timeoutSec * 1000 // the CLI hands the whole timeout through
  const setupMs = 5_000
  const baseDeadlineMs = hardStopCappedDeadlineMs(
    computeV9DeadlineMs(T0 + setupMs, engineDurationMs),
    hardStop,
  )
  const horizon = createStallCreditedRunTimeHorizon({
    runtime: liveHostRuntime,
    baseDeadlineMs,
    maxDurationMs: engineDurationMs,
    signal: new AbortController().signal,
    hardStop,
  })
  // Fault: one provider outage longer than the registered credit ceiling.
  const grant = horizon.creditStall({
    failureKind: 'stall_timeout',
    status: null,
    startedAtMs: T0 + 10_000,
    endedAtMs: T0 + 10_000 + MAX_PROVIDER_STALL_CREDIT_MS + 60_000,
  })
  assert.ok(grant !== null)
  const effectiveDeadlineMs = horizon.deadlineMs
  const completedAt = effectiveDeadlineMs + drainMs
  const judgedWallMs = 30_000
  const startedAt = completedAt + closeGapMs
  const judgedEndAt = startedAt + judgedWallMs / 2
  const events = [
    { id: 1, kind: 'v9.option7.completed', detail: {}, createdAt: completedAt },
    {
      id: 2,
      kind: TIER2_JUDGED_EVENT.started,
      detail: { deadlineMs: startedAt + judgedWallMs },
      createdAt: startedAt,
    },
    { id: 3, kind: TIER2_JUDGED_EVENT.settled, detail: {}, createdAt: judgedEndAt },
  ]
  let now = T0
  let stopped = false
  const stopAtMs = createTier2PollDeadline({
    deadlineAt: hardStop.hardStopMs,
    readEventsAfter: id => (stopped ? [] : events.filter(e => e.id > id && e.createdAt <= now)),
    onExtended: () => undefined,
  })
  const statusAt = (t: number): 'running' | 'complete' => (t > judgedEndAt ? 'complete' : 'running')
  while (now < stopAtMs()) {
    if (statusAt(now) === 'complete') break
    now += 1_000
  }
  const persistedCompleted = completedAt <= now
  // The CLI's `action: 'stop'` on a still-running run aborts the drain / Tier 2: `stopped`, `outcome="unreported"`.
  const status = statusAt(now) === 'complete' ? 'complete' : 'stopped'
  stopped = status === 'stopped'
  const exitCode = determineExitCodeFromSarif(
    { version: '2.1.0', runs: [] } as never,
    'high',
    status,
  )
  return { status, exitCode, persistedCompleted, effectiveDeadlineMs }
}

describe('(a) drain reserve inside the CLI hard stop', () => {
  for (const timeoutSec of [90, 150, 300, 600, 1800]) {
    it(`${timeoutSec}s run: stall credit at its ceiling + ${DRAIN_MS / 1000}s drain completes cleanly (exit 0)`, () => {
      const hardStop = computeV9RunHardStop(T0, timeoutSec * 1000)
      const reserveMs = runDeadlineReserveMs(timeoutSec * 1000)
      assert.deepEqual(
        hardStop,
        { hardStopMs: T0 + timeoutSec * 1000, wrapReserveMs: reserveMs },
        'the CLI outer stop is the operator timeout, less the one reserve',
      )
      const run = simulateCliRun(timeoutSec, hardStop, DRAIN_MS)
      assert.equal(
        run.effectiveDeadlineMs,
        hardStop.hardStopMs - reserveMs,
        'credited to the ceiling, the deadline keeps exactly one reserve',
      )
      assert.deepEqual(
        { status: run.status, exitCode: run.exitCode, persistedCompleted: run.persistedCompleted },
        { status: 'complete', exitCode: 0, persistedCompleted: true },
      )
    })
  }

  for (const closeGapMs of [20_000, 57_000]) {
    it(`a ${closeGapMs / 1000}s close before Tier 2 starts outlasts the reserve and still exits 0`, () => {
      const hardStop = computeV9RunHardStop(T0, 600_000)
      assert.ok(closeGapMs > hardStop.wrapReserveMs)
      const run = simulateCliRun(600, hardStop, DRAIN_MS, closeGapMs)
      assert.deepEqual(
        { status: run.status, exitCode: run.exitCode, persistedCompleted: run.persistedCompleted },
        { status: 'complete', exitCode: 0, persistedCompleted: true },
      )
    })
  }

  it('a drain that outlasts the reserve is stopped by the CLI (exit 1), never reported complete', () => {
    const run = simulateCliRun(600, computeV9RunHardStop(T0, 600_000), 25_000)
    assert.deepEqual(
      { status: run.status, exitCode: run.exitCode, persistedCompleted: run.persistedCompleted },
      { status: 'stopped', exitCode: 1, persistedCompleted: false },
    )
  })

  it('the reserve is min(15s, 10%), without a cliff; unknown durations keep the full reserve', () => {
    const reserve = (ms: number) => T0 + ms - computeV9DeadlineMs(T0, ms)
    assert.equal(reserve(30_000), 3_000)
    assert.equal(reserve(90_000), 9_000)
    assert.equal(reserve(149_990), 14_999)
    assert.equal(reserve(150_000), 15_000)
    assert.equal(reserve(3_600_000), 15_000)
    assert.equal(computeV9DeadlineMs(T0, Number.NaN), T0 + 30 * 60_000 - 15_000)
    assert.deepEqual(computeV9RunHardStop(T0, Number.NaN).wrapReserveMs, 0)
  })
})

// ---- (b) stop_worker mid settlement ----

const ORIGIN = 'http://127.0.0.1:9'
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

let seq = 0
const reply = (text: string, calls: readonly [string, unknown][] = []): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([name, args]) => ({
    id: `c${++seq}`,
    type: 'function' as const,
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 2, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
  model: 'mock',
})

interface RoundProbe {
  readonly started: Promise<ProofScriptInput>
  /** Settle the in-flight prove round cleanly (the round ignores everything but its caller signal). */
  readonly release: () => void
  readonly settledWithAbortedCaller: () => boolean | null
  readonly rejectedOnAbort: () => boolean
}

function settlementPool(deadlineMs: () => number | null) {
  const counters = new Map<string, number>()
  const count = (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d)
  const startedRound = Promise.withResolvers<ProofScriptInput>()
  const gate = Promise.withResolvers<void>()
  let settledWithAbortedCaller: boolean | null = null
  let rejectedOnAbort = false
  let childTurns = 0
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => 0,
    spendUsd: () => 0,
    async complete(req) {
      childTurns += 1
      if ((req.conversation?.turn ?? 0) === 0)
        return reply('', [
          [
            'bash',
            { command: 'kovo-run --prove cross_tenant_read --op "GET /x"', stdin: 'script' },
          ],
        ])
      return reply('worker kept going')
    },
  }
  const runProofScript = async (input: ProofScriptInput): Promise<ProofScriptOutcome> => {
    if (input.dryRun === true)
      return { confirmed: false, oracle: input.oracle, round: 1, reasonCode: 'dry_run' }
    startedRound.resolve(input)
    const caller = input.caller
    const signal = caller?.kind === 'swarm_worker' ? caller.signal : null
    assert.ok(signal !== null, 'a pool round carries its worker caller signal')
    await new Promise<void>((resolve, reject) => {
      const onAbort = (): void => {
        rejectedOnAbort = true
        reject(signal.reason)
      }
      signal.addEventListener('abort', onAbort, { once: true })
      void gate.promise.then(() => {
        signal.removeEventListener('abort', onAbort)
        resolve()
      })
    })
    settledWithAbortedCaller = signal.aborted
    return { confirmed: false, oracle: input.oracle, round: 2, reasonCode: 'no_differential' }
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'run-pulse18-e2',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      drainProofs: noOpenRounds,
      observedForkBootMs: noForkBoot,
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      listOracles: () => ['cross_tenant_read'],
      runProofScript,
      runExploreScript: async () => ({
        ok: true,
        exitCode: 0 as const,
        consoleLines: [],
        notes: [],
        exchanges: [],
        browserExchanges: 0,
      }),
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    sandbox: { execBash: async () => inlineSandboxExecResult() },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: count,
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(5, 0),
      elapsedSec: () => 1,
    },
  }
  const board = new SwarmBoard()
  const run = new AbortController()
  const scratchRoot = mkdtempSync(join(tmpdir(), 'kovo-pulse18-e2-'))
  roots.push(scratchRoot)
  const pool = new SwarmWorkerPool({
    rt,
    llm,
    board,
    refusedWrites: new RefusedWriteFrontier(),
    ledger: createSwarmRunLedger(),
    target: `${ORIGIN}/`,
    sessionPrefix: 'run-pulse18-e2',
    signal: run.signal,
    admitTurn: () => !run.signal.aborted,
    budgetUsd: 5,
    deadlineMs,
    outage: UNMETERED_OUTAGE,
    contextWindow: 200_000,
    toolOutputMaxBytes: 64_000,
    scratchRoot,
    counter: (n, d = 1) => count(`coding_swarm.${n}`, d),
    failRun: err => assert.fail(String(err)),
  })
  board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'items' })
  pool.launch({
    workerId: 'w1',
    area: 'items',
    brief: 'prove items',
    lead: UNANCHORED_LEAD,
    duty: 'prover',
    start: { toolCallId: 'call_1', lead: null },
    context: { kind: 'fresh' },
  })
  const round: RoundProbe = {
    started: startedRound.promise,
    release: () => gate.resolve(),
    settledWithAbortedCaller: () => settledWithAbortedCaller,
    rejectedOnAbort: () => rejectedOnAbort,
  }
  const report = async (): Promise<SettledWorkerReport> => {
    await pool.drain()
    const [settled] = await nextReports(pool, run.signal)
    pool.dispose()
    board.dispose()
    return settled!
  }
  return {
    pool,
    run,
    round,
    report,
    childTurns: () => childTurns,
    c: (k: string) => counters.get(`coding_swarm.${k}`),
  }
}

describe('(b) stop_worker grants an active settlement round its grace', () => {
  it('the in-flight prove round settles cleanly before the stopped child exits (no further turn)', async () => {
    const f = settlementPool(() => Date.now() + 60_000)
    await f.round.started
    assert.equal(f.pool.stop('w1', 'area covered elsewhere'), 'stop_requested')
    assert.equal(f.pool.stop('w1', 'again'), 'already_stopping')
    await new Promise(r => setTimeout(r, 20))
    assert.equal(f.pool.isRunning('w1'), true, 'the stop waits for the active round')
    f.round.release()
    const rep = await f.report()
    assert.equal(
      f.round.settledWithAbortedCaller(),
      false,
      'the round settled on a live caller signal',
    )
    assert.equal(f.round.rejectedOnAbort(), false)
    assert.equal(rep.status, 'stopped_by_root')
    assert.match(rep.summary, /stopped_by_root \(reason: area covered elsewhere\)/)
    assert.equal(f.childTurns(), 1, 'the child never starts another turn after its settled round')
    assert.equal(f.c('worker.stop_deferred_active_settlement'), 1)
    assert.equal(f.c('worker.stop_grace_round_settled'), 1)
    assert.equal(f.c('worker.stop_grace_deadline_expired'), undefined)
  })

  it('a hard run deadline (run abort) still cancels the round at once', async () => {
    const f = settlementPool(() => Date.now() + 60_000)
    await f.round.started
    assert.equal(f.pool.stop('w1', 'stop'), 'stop_requested')
    f.run.abort(new Error('deadline'))
    const rep = await f.report()
    assert.equal(
      f.c('worker.stop_grace_deadline_expired'),
      undefined,
      'never waited out the 60s grace',
    )
    assert.equal(f.round.rejectedOnAbort(), true)
    assert.equal(rep.status, 'aborted')
    assert.equal(
      f.c('worker.stop_grace_round_settled'),
      1,
      'the cancelled round released the pending stop',
    )
  })

  it('the grace never outlives the run deadline: one already reached aborts immediately', async () => {
    const bounded = settlementPool(() => Date.now() + 50)
    await bounded.round.started
    bounded.pool.stop('w1', 'stop')
    const rep = await bounded.report()
    assert.equal(rep.status, 'stopped_by_root')
    assert.equal(bounded.round.rejectedOnAbort(), true)
    assert.equal(bounded.c('worker.stop_grace_deadline_expired'), 1)

    const f = settlementPool(() => Date.now() - 1)
    await f.round.started
    f.pool.stop('w1', 'stop')
    const r = await f.report()
    assert.equal(r.status, 'stopped_by_root')
    assert.equal(f.round.rejectedOnAbort(), true)
    assert.equal(f.c('worker.stop_deferred_active_settlement'), undefined)
    assert.equal(f.c('worker.stop_grace_no_wall_budget'), 1)
  })

  it('a run with no deadline waits for the active round (the round timeout bounds it)', async () => {
    const f = settlementPool(() => null)
    await f.round.started
    f.pool.stop('w1', 'stop')
    f.round.release()
    const r = await f.report()
    assert.equal(r.status, 'stopped_by_root')
    assert.equal(f.round.rejectedOnAbort(), false)
    assert.equal(f.c('worker.stop_deferred_active_settlement'), 1)
    assert.equal(f.c('worker.stop_grace_round_settled'), 1)
    assert.equal(f.c('worker.stop_grace_no_wall_budget'), undefined)
  })
})
