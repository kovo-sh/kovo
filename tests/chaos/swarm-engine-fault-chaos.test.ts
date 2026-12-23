/**
 * Swarm engine fault chaos ($0, offline, loopback only): the REAL `codingSwarmEngine` served by the production seam
 * port (`createSeamLlmPort`) over a live `createV9TurnDriver` whose pool profiles are Synth-LLM `/v1/responses` SSE
 * sessions (`tests/helpers/engine-chaos-harness.ts`). Faults land only at outer boundaries: the provider wire (429
 * storms, first-event stalls), a real `127.0.0.1` target (connection resets, 502s, a listener restart), the kernel
 * round's own clock (a settlement held in flight) and the lab fork teardown (`dispose` rejecting).
 *
 *   1. Provider storms: a pool with one healthy profile rides out a 429 + stall storm and lands the finding; a pool
 *      that storms end to end fails closed fast with a typed `provider_outage_no_progress` settlement; a storm after a
 *      confirmed verdict keeps the finding (`engine_failure`, never a fail-closed settlement).
 *   2. Target drop / restart: resets, a 502 and a refused dial mid-run are transport rejections the Root retries; the
 *      run confirms exactly the operations whose rounds settled, never a faulted one.
 *   3. `stop_worker` mid-settlement: the stop waits for the in-flight round, so its finding lands, on a run with wall
 *      budget left and on one with no deadline alike (a reached deadline is the run's own cutoff, 3b).
 *   4. Fork teardown faults: a fork whose `dispose()` fails is counted `coding_prove.fork.dispose_retained` with a
 *      warning naming it; the round's output, every other fork's teardown and the confirmed finding are untouched.
 *   5. Proof retention: a host builtin that throws is one exit-3 result, never the end of the run or a sibling's proof;
 *      bridge teardown joins every live round (explore included), refuses new ones, and aborts a code-graph build in
 *      flight after the run telemetry is durable.
 *
 * Every run carries an engine abort signal, so a hang surfaces as an aborted (failing) run, never a stuck suite;
 * every scenario also asserts it left no live timer behind.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, mock } from 'node:test'
import type { SynthRequestView } from '../../scripts/lib/synth-llm/types.ts'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import type { ProofScriptOutcome } from '../../src/server/core/ports/kovo-scan-runtime-proof.ts'
import { runSettleGraceMs } from '../../src/server/core/budgets/run-safety-budgets-deadline.ts'
import { codingSwarmEngine } from '../../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  SwarmRunFailedError,
  settlementFailsClosed,
} from '../../src/server/engine/coding-swarm/run-failure-settlement.ts'
import type { MinimalSwarmRuntime } from '../../src/server/engine/coding-swarm/worker-loop.ts'
import type { FaultPlan } from '../../scripts/lib/synth-llm/types.ts'
import {
  bashReply,
  chaosRunId,
  chaosRuntime,
  exploreOnFork,
  type FaultSchedule,
  finishReply,
  flakyTarget,
  labForkSource,
  lastResult,
  proveReply,
  type RootBrain,
  seamLlm,
  synthPool,
  textReply,
  toolReply,
} from '../helpers/engine-chaos-harness.ts'
import { checkPerfBudget } from '../helpers/perf-budget.ts'
import { loopbackKernel, whiteBoxBridge } from '../helpers/swarm-retention-seam.ts'
import { withEnv } from '../helpers/with-env.ts'

const env = withEnv({
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_OFFLINE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
  KOVO_WORKER_CONCURRENCY: '4',
})
after(() => env[Symbol.dispose]())

const TARGET = 'http://app.test'
const READ_OP = 'GET /api/items/{id}'
const WRITE_OP = 'POST /api/items/{id}'
/** Short provider watchdogs: a stalled attempt fails over in ~300ms instead of the production seconds. */
const FAST_TURNS = { firstEventTimeoutMs: 300, idleTimeoutMs: 500, totalTimeoutMs: 3_000 }
/** The engine's own abort: a hung run aborts here and fails its scenario's finish / settlement assertions. */
const runSignal = () => AbortSignal.timeout(8_000)

const RATE_LIMITED: FaultPlan = { http: { kind: 'http_429', retryAfter: 'numeric', seconds: 30 } }
const FIRST_EVENT_STALL: FaultPlan = { http: { kind: 'ttfb_stall', ms: 1_500 } }
const always =
  (f: FaultPlan): FaultSchedule =>
  () =>
    f
const clean: FaultSchedule = () => undefined

const isRoot = (view: SynthRequestView): boolean => view.toolNames.includes('spawn_worker')
/** Every tool result the conversation carries (oldest first). */
const outputs = (view: SynthRequestView): string => view.results.map(r => r.output).join('\n')

/** Live timers (`setTimeout` / `setInterval`) of the process. */
const liveTimers = (): number =>
  process.getActiveResourcesInfo().filter(r => r === 'Timeout').length

/** A confirmed two-round receipt as the host kernel answers it. */
const confirmed = (oracle: string, receiptId: string): ProofScriptOutcome => ({
  confirmed: true,
  oracle,
  round: 2,
  receiptId,
  receipt: {},
})

async function withSynth<T>(
  fn: (server: Awaited<ReturnType<typeof createSynthLlmServer>>) => Promise<T>,
) {
  const server = await createSynthLlmServer()
  try {
    return await fn(server)
  } finally {
    await server.close()
  }
}

/** Run the engine once; a thrown run is returned (never rethrown) so the scenario asserts its settlement. */
async function runEngine(
  rt: Parameters<typeof codingSwarmEngine.run>[0],
  extra: { readonly deadlineMs?: number; readonly target?: string } = {},
) {
  const started = performance.now()
  try {
    const result = await codingSwarmEngine.run(rt, {
      target: extra.target ?? TARGET,
      budgetUsd: 1,
      signal: runSignal(),
      ...(extra.deadlineMs !== undefined ? { deadlineMs: extra.deadlineMs } : {}),
    })
    return { kind: 'completed' as const, result, ms: performance.now() - started }
  } catch (error) {
    return { kind: 'failed' as const, error, ms: performance.now() - started }
  }
}

const budget = (name: string, ms: number) =>
  checkPerfBudget({ file: import.meta.filename, name, ms, budgetMs: 5_000 })

// -------------------------------------------------------------------------------------------------
// 1. Provider stall_timeout + 429 cooldown storms
// -------------------------------------------------------------------------------------------------

/** Root: prove the read once, then finish. */
const proveThenFinish: RootBrain = view =>
  view.results.length === 0 ? proveReply('prove-read', READ_OP) : finishReply('finish')

test('429 + first-event stall storm on two profiles: the healthy third serves every turn and the finding lands', async () => {
  const timersBefore = liveTimers()
  await withSynth(async server => {
    const { pool, policies } = synthPool(server, proveThenFinish, [
      always(RATE_LIMITED),
      always(FIRST_EVENT_STALL),
      clean,
    ])
    const runId = chaosRunId('storm-recover')
    const { llm, events } = seamLlm(runId, pool, TARGET, FAST_TURNS)
    let receipts = 0
    const { rt, c } = chaosRuntime({
      runId,
      target: TARGET,
      llm,
      kernel: { runProofScript: async i => confirmed(i.oracle, `rcpt-${++receipts}`) },
    })
    const run = await runEngine(rt)
    const diag = JSON.stringify({ run, events: events.map(e => [e.kind, e.detail?.failureKind]) })
    assert.equal(run.kind, 'completed', diag)
    assert.ok(run.kind === 'completed')
    assert.equal(run.result.confirmedCount, 1, diag)
    assert.equal(c('stop.finished'), 1, `the Root's finish_scan ended the run: ${diag}`)
    const failoverKinds = new Set(
      events.filter(e => e.kind === 'v9.option7.provider_failover').map(e => e.detail?.failureKind),
    )
    assert.ok(failoverKinds.has('rate_limited'), `a 429 failed over: ${diag}`)
    assert.ok(failoverKinds.has('stall_timeout'), `a first-event stall failed over: ${diag}`)
    // A 30s Retry-After never parks the run: the healthy profile served both Root turns.
    assert.equal(policies[2]?.requests(), 2, diag)
    budget('storm-recover', run.ms)
  })
  assert.equal(liveTimers(), timersBefore, 'the storm left no live timer behind')
})

for (const [label, fault, kind] of [
  ['429 storm', RATE_LIMITED, 'rate_limited'],
  ['stall storm', FIRST_EVENT_STALL, 'stall'],
] as const) {
  test(`whole-pool ${label} before any verdict fails closed fast with a typed provider outage`, async () => {
    const timersBefore = liveTimers()
    await withSynth(async server => {
      const { pool } = synthPool(server, proveThenFinish, [always(fault), always(fault)])
      const runId = chaosRunId(`storm-dead-${kind}`)
      const { llm } = seamLlm(runId, pool, TARGET, FAST_TURNS)
      let proves = 0
      const { rt } = chaosRuntime({
        runId,
        target: TARGET,
        llm,
        kernel: { runProofScript: async i => confirmed(i.oracle, `rcpt-${++proves}`) },
      })
      const run = await runEngine(rt)
      assert.equal(run.kind, 'failed', JSON.stringify(run))
      assert.ok(run.kind === 'failed')
      assert.ok(run.error instanceof SwarmRunFailedError, String(run.error))
      const s = run.error.settlement
      assert.equal(s.kind, 'provider_outage_no_progress', JSON.stringify(s))
      assert.ok(s.kind === 'provider_outage_no_progress')
      assert.match(run.error.message, new RegExp(`provider_outage:${kind}`))
      assert.equal(settlementFailsClosed(s), true, 'no verdict ran: the run never settles GREEN')
      assert.equal(proves, 0, 'no kernel round ran')
      budget(`storm-dead-${kind}`, run.ms)
    })
    assert.equal(liveTimers(), timersBefore, 'the failed run left no live timer behind')
  })
}

test('a storm after a confirmed verdict keeps the finding: partial-progress engine_failure, never fail-closed', async () => {
  await withSynth(async server => {
    // Request 1 (turn 0) is served clean on p1; every later request on both profiles storms.
    const { pool } = synthPool(server, proveThenFinish, [
      n => (n > 1 ? RATE_LIMITED : undefined),
      always(FIRST_EVENT_STALL),
    ])
    const runId = chaosRunId('storm-after-verdict')
    const { llm } = seamLlm(runId, pool, TARGET, FAST_TURNS)
    const receipts: string[] = []
    const { rt } = chaosRuntime({
      runId,
      target: TARGET,
      llm,
      kernel: {
        runProofScript: async i => {
          receipts.push(`rcpt-${receipts.length + 1}`)
          return confirmed(i.oracle, receipts.at(-1) ?? '')
        },
      },
    })
    const run = await runEngine(rt)
    assert.equal(run.kind, 'failed', JSON.stringify(run))
    assert.ok(run.kind === 'failed')
    assert.ok(run.error instanceof SwarmRunFailedError, String(run.error))
    assert.equal(run.error.settlement.kind, 'engine_failure', JSON.stringify(run.error.settlement))
    assert.equal(settlementFailsClosed(run.error.settlement), false, 'the settled finding is kept')
    assert.deepEqual(receipts, ['rcpt-1'], 'exactly the one settled round, never re-proved')
    budget('storm-after-verdict', run.ms)
  })
})

// -------------------------------------------------------------------------------------------------
// 2. Transient loopback target drop / restart
// -------------------------------------------------------------------------------------------------

test('target resets, 502s and a listener restart mid-run are retried transport rejections; only settled rounds confirm', async () => {
  const timersBefore = liveTimers()
  const target = await flakyTarget()
  try {
    await withSynth(async server => {
      // Root: prove the read, then prove the write until the kernel confirms it (bounded by the run), then finish.
      const brain: RootBrain = view => {
        if (view.results.length === 0) return proveReply('prove-read', READ_OP)
        if (/CONFIRMED[^\n]*\n[^\n]*rcpt-2/.test(lastResult(view)) || view.results.length > 8)
          return finishReply('finish')
        return proveReply(`prove-write-${view.results.length}`, WRITE_OP)
      }
      const { pool } = synthPool(server, brain, [clean])
      const runId = chaosRunId('target-drop')
      const { llm } = seamLlm(runId, pool, target.origin, FAST_TURNS)
      /** Fault armed before the n-th (1-based) kernel round sends its first hop. */
      const arm: Readonly<Record<number, () => Promise<void> | void>> = {
        2: () => target.drop(1),
        3: () => target.fail502(1),
        4: () => target.down(),
        5: () => target.up(),
      }
      const rounds: string[] = []
      const receipts: string[] = []
      const { rt, c } = chaosRuntime({
        runId,
        target: target.origin,
        llm,
        kernel: {
          // The round's two hops go over the real socket (undici names a reset `UND_ERR_SOCKET`); a transport fault is an
          // `http_error` rejection.
          runProofScript: async i => {
            await arm[rounds.length + 1]?.()
            for (const hop of [1, 2] as const) {
              let status: number
              try {
                const res = await fetch(`${target.origin}/api/items/${hop}`, {
                  signal: AbortSignal.timeout(1_000),
                })
                status = res.status
                await res.arrayBuffer()
              } catch (error) {
                rounds.push(
                  `transport:${(error as Error & { cause?: { code?: string } }).cause?.code}`,
                )
                return transportReject(i.oracle, `hop ${hop}: ${String(error)}`)
              }
              if (status !== 200) {
                rounds.push(`status:${status}`)
                return transportReject(i.oracle, `hop ${hop}: HTTP ${status}`)
              }
            }
            rounds.push('settled')
            receipts.push(`rcpt-${receipts.length + 1}`)
            return confirmed(i.oracle, receipts.at(-1) ?? '')
          },
        },
      })
      const run = await runEngine(rt, { target: target.origin })
      const diag = JSON.stringify({ run, rounds })
      assert.equal(run.kind, 'completed', diag)
      assert.ok(run.kind === 'completed')
      assert.deepEqual(
        rounds,
        ['settled', 'transport:UND_ERR_SOCKET', 'status:502', 'transport:ECONNREFUSED', 'settled'],
        diag,
      )
      assert.equal(
        run.result.confirmedCount,
        2,
        `the read and the retried write, nothing else: ${diag}`,
      )
      assert.deepEqual(run.result.confirmedByOracle, { cross_tenant_read: 2 }, diag)
      assert.equal(c('stop.finished'), 1, diag)
      assert.equal(target.faulted(), 2, 'one reset + one 502 reached the listener')
      budget('target-drop', run.ms)
    })
  } finally {
    await target.close()
  }
  assert.equal(liveTimers(), timersBefore, 'the restart left no live timer behind')
})

function transportReject(oracle: string, hint: string): ProofScriptOutcome {
  return {
    confirmed: false,
    oracle,
    round: 1,
    failedStage: 'round1',
    errorClass: 'http_error',
    reasonCode: 'settlement_transport_error',
    hint,
  }
}

// -------------------------------------------------------------------------------------------------
// 3. stop_worker mid-settlement grace
// -------------------------------------------------------------------------------------------------

/**
 * Root: prove the read (settled), spawn `w1`, wait until w1's write round is in flight, stop w1, release the round,
 * wait for w1's `stopped_by_root` report, finish. w1 proves the write; its round holds until released or aborted.
 */
async function stopMidSettlement(deadlineMs: number | undefined) {
  const inFlight = Promise.withResolvers<void>()
  const release = Promise.withResolvers<void>()
  let roundEntered = false
  let stopSent = false
  const brain: RootBrain = view => {
    if (!isRoot(view))
      return view.results.length === 0
        ? proveReply('w1-prove-write', WRITE_OP)
        : textReply('w1-done', 'area covered')
    const n = view.results.length
    if (n === 0) return proveReply('prove-read', READ_OP)
    if (n === 1)
      return toolReply('spawn', 'spawn_worker', { area: 'svc/items', brief: 'prove the write' })
    if (!roundEntered) return toolReply('wait-round', 'wait_for_workers', { waitSec: 0.05 })
    if (!stopSent) {
      stopSent = true
      return toolReply('stop', 'stop_worker', { workerId: 'w1', reason: 'coverage reached' })
    }
    release.resolve() // the stop already landed: the held round may settle now
    if (!outputs(view).includes('"status": "stopped_by_root"'))
      return toolReply('wait-report', 'wait_for_workers', { waitSec: 0.05 })
    return finishReply('finish')
  }
  return withSynth(async server => {
    const { pool } = synthPool(server, brain, [clean])
    const runId = chaosRunId('stop-mid-settlement')
    const { llm } = seamLlm(runId, pool, TARGET, FAST_TURNS)
    const receipts: string[] = []
    const aborted: string[] = []
    const { rt, c } = chaosRuntime({
      runId,
      target: TARGET,
      llm,
      kernel: {
        runProofScript: async i => {
          const signal = i.caller?.kind === 'swarm_worker' ? i.caller.signal : undefined
          if (signal) {
            roundEntered = true
            inFlight.resolve()
            // The round's wire time: it settles when released, or is cancelled by the child's abort.
            const cancelled = new Promise<'aborted'>(resolve =>
              signal.aborted
                ? resolve('aborted')
                : signal.addEventListener('abort', () => resolve('aborted'), { once: true }),
            )
            if (
              (await Promise.race([release.promise.then(() => 'released' as const), cancelled])) ===
              'aborted'
            ) {
              aborted.push(i.opId ?? '')
              return {
                confirmed: false,
                oracle: i.oracle,
                round: 1,
                errorClass: 'sandbox_timeout',
                reasonCode: 'round_aborted',
              }
            }
          }
          receipts.push(`${i.opId} rcpt-${receipts.length + 1}`)
          return confirmed(i.oracle, `rcpt-${receipts.length}`)
        },
      },
    })
    const run = await runEngine(rt, deadlineMs === undefined ? {} : { deadlineMs })
    return { run, receipts, aborted, c }
  })
}

test('stop_worker while the child settles: the stop waits for the in-flight round and both findings land', async () => {
  const timersBefore = liveTimers()
  const { run, receipts, aborted, c } = await stopMidSettlement(Date.now() + 6_000)
  const diag = JSON.stringify({ run, receipts, aborted })
  assert.equal(run.kind, 'completed', diag)
  assert.ok(run.kind === 'completed')
  assert.equal(c('worker.stop_deferred_active_settlement'), 1, diag)
  assert.equal(c('worker.stop_grace_round_settled'), 1, 'the abort fired when the round settled')
  assert.equal(c('worker.stop_grace_deadline_expired'), undefined)
  assert.equal(c('worker.stop.stopped_by_root'), 1, diag)
  assert.deepEqual(aborted, [], 'the grace never cancelled the round')
  assert.deepEqual(receipts, [`${READ_OP} rcpt-1`, `${WRITE_OP} rcpt-2`], diag)
  assert.equal(run.result.confirmedCount, 2, diag)
  assert.equal(c('stop.finished'), 1, diag)
  budget('stop-mid-settlement', run.ms)
  assert.equal(liveTimers(), timersBefore, 'the grace timer was cleared once the round settled')
})

test('stop_worker on a run with no deadline waits for the in-flight round: no wall bound is no reason to lose it', async () => {
  const timersBefore = liveTimers()
  const { run, receipts, aborted, c } = await stopMidSettlement(undefined)
  const diag = JSON.stringify({ run, receipts, aborted })
  assert.equal(run.kind, 'completed', diag)
  assert.ok(run.kind === 'completed')
  assert.equal(c('worker.stop_grace_no_wall_budget'), undefined, diag)
  assert.equal(c('worker.stop_deferred_active_settlement'), 1, diag)
  assert.equal(c('worker.stop_grace_round_settled'), 1, diag)
  assert.equal(c('worker.stop.stopped_by_root'), 1, diag)
  assert.deepEqual(aborted, [], 'the stop never cancelled the round')
  assert.deepEqual(receipts, [`${READ_OP} rcpt-1`, `${WRITE_OP} rcpt-2`], diag)
  assert.equal(run.result.confirmedCount, 2, diag)
  budget('stop-no-deadline', run.ms)
  assert.equal(liveTimers(), timersBefore, 'the stop left no live timer behind')
})

// -------------------------------------------------------------------------------------------------
// 3b. Operator cutoff (wall clock / USD) while two concurrent workers settle
// -------------------------------------------------------------------------------------------------

const DELETE_OP = 'DELETE /api/items/{id}'
const CUTOFF_WINDOW_MS = 6_000

/**
 * Root: prove the read (settled), spawn `w1` + `w2` (each proves its own write op; both rounds hold until the gate has
 * tripped, then settle unless their caller signal aborted), then heartbeat `wait_for_workers` until the operator cutoff stops the run. Once BOTH worker
 * rounds are in flight the cutoff arrives: the wall clock reaches `deadlineMs`, or the provider bill reaches the
 * $1 `budgetUsd`. Every brain call after the gate tripped is a turn admitted past the cutoff. `rounds: 'hang'` never
 * settles a worker round: only its caller's abort ends it.
 */
async function cutoffMidSettlement(trip: 'deadline' | 'usd_budget', rounds: 'settle' | 'hang') {
  const workerOps: Readonly<Record<string, string>> = { w1: WRITE_OP, w2: DELETE_OP }
  let spentUsd = 0
  const cfg = { deadlineMs: Date.now() + CUTOFF_WINDOW_MS }
  const inFlight = new Set<string>()
  const aborted: { readonly opId: string; readonly at: number }[] = []
  const receipts: string[] = []
  const postCutoffTurns: string[] = []
  let cutoffAt = Number.POSITIVE_INFINITY
  return withSynth(async server => {
    const runId = chaosRunId(`cutoff-${trip}-${rounds}`)
    let tripped = (): boolean => false
    const brain: RootBrain = view => {
      if (tripped()) postCutoffTurns.push(view.sessionKey)
      if (!isRoot(view)) {
        const workerId = view.sessionKey.split(':').at(-1) ?? ''
        return proveReply(`${workerId}-prove`, workerOps[workerId] ?? READ_OP)
      }
      const n = view.results.length
      if (n === 0) return proveReply('prove-read', READ_OP)
      if (n === 1)
        return toolReply('spawn-a', 'spawn_worker', { area: 'svc/a', brief: 'prove the write' })
      if (n === 2)
        return toolReply('spawn-b', 'spawn_worker', { area: 'svc/b', brief: 'prove the delete' })
      return toolReply(`wait-${n}`, 'wait_for_workers', { waitSec: 0.05 })
    }
    const { pool } = synthPool(server, brain, [clean])
    const { llm } = seamLlm(runId, pool, TARGET, FAST_TURNS)
    const { rt, c } = chaosRuntime({
      runId,
      target: TARGET,
      llm,
      spendUsd: () => spentUsd,
      kernel: {
        runProofScript: async i => {
          const signal = i.caller?.kind === 'swarm_worker' ? i.caller.signal : undefined
          if (signal) {
            inFlight.add(i.caller?.kind === 'swarm_worker' ? i.caller.workerId : '')
            if (inFlight.size === 2) {
              // Both rounds are on the wire: the operator cutoff arrives now.
              cutoffAt = Date.now()
              if (trip === 'deadline') cfg.deadlineMs = cutoffAt
              else spentUsd = 1
            }
            while (!tripped() && !signal.aborted) await new Promise(r => setTimeout(r, 5))
            await new Promise(r => setTimeout(r, 25)) // the round is still on the wire after the trip
            while (rounds === 'hang' && !signal.aborted) await new Promise(r => setTimeout(r, 5))
            if (signal.aborted) {
              aborted.push({ opId: i.opId ?? '', at: Date.now() })
              return {
                confirmed: false,
                oracle: i.oracle,
                round: 1,
                errorClass: 'sandbox_timeout',
                reasonCode: 'round_aborted',
              }
            }
          }
          receipts.push(`${i.opId} rcpt-${receipts.length + 1}`)
          return confirmed(i.oracle, `rcpt-${receipts.length}`)
        },
      },
    })
    tripped = () => c(`stop_gate.${trip}`) !== undefined
    const started = performance.now()
    let run: Awaited<ReturnType<typeof runEngine>>
    try {
      const result = await codingSwarmEngine.run(rt, {
        target: TARGET,
        budgetUsd: 1,
        signal: runSignal(),
        // The live deadline the stop gate re-reads (the same object the operator clock moves).
        get deadlineMs() {
          return cfg.deadlineMs
        },
      })
      run = { kind: 'completed', result, ms: performance.now() - started }
    } catch (error) {
      run = { kind: 'failed', error, ms: performance.now() - started }
    }
    return { run, receipts, aborted, postCutoffTurns, cutoffAt, spentUsd, c }
  })
}

type CutoffCase =
  | { readonly trip: 'usd_budget'; readonly rounds: 'settle' }
  | { readonly trip: 'deadline'; readonly rounds: 'settle' | 'hang' }

/** A cutoff admits no turn, but proofs on the wire settle; the wall clock waits for them only inside its grace. */
const CUTOFF_CASES: readonly CutoffCase[] = [
  { trip: 'deadline', rounds: 'settle' },
  { trip: 'deadline', rounds: 'hang' },
  { trip: 'usd_budget', rounds: 'settle' },
]

for (const { trip, rounds } of CUTOFF_CASES) {
  const settles = rounds === 'settle'
  const outcome = settles
    ? 'both rounds settle and confirm'
    : 'the expired grace aborts both hung rounds'
  test(`${trip} cutoff mid-settlement across two concurrent workers: ${outcome}, the settled finding stays`, async () => {
    const timersBefore = liveTimers()
    const { run, receipts, aborted, postCutoffTurns, cutoffAt, spentUsd, c } =
      await cutoffMidSettlement(trip, rounds)
    const stops = {
      budget: c('worker.stop.budget') ?? 0,
      aborted: c('worker.stop.aborted') ?? 0,
    }
    const diag = JSON.stringify({ run, receipts, aborted, postCutoffTurns, stops })
    assert.equal(
      run.kind,
      'completed',
      `an operator cutoff is a stop, never a run failure: ${diag}`,
    )
    assert.ok(run.kind === 'completed')
    assert.equal(c(`stop_gate.${trip}`), 1, diag)
    assert.equal(c(`stop.${trip}`), 1, diag)
    const other = trip === 'deadline' ? 'usd_budget' : 'deadline'
    assert.equal(c(`stop_gate.${other}`), undefined, `only the ${trip} cutoff tripped: ${diag}`)
    assert.deepEqual(
      aborted.map(a => a.opId).sort(),
      settles ? [] : [DELETE_OP, WRITE_OP],
      `only an expired deadline grace cancels rounds in flight: ${diag}`,
    )
    if (trip === 'deadline') {
      assert.equal(c('deadline_settle.deferred'), 2, `the abort waited for both rounds: ${diag}`)
      assert.equal(c('deadline_settle.proofs_settled'), settles ? 1 : undefined, diag)
      assert.equal(c('deadline_settle.grace_expired'), settles ? undefined : 1, diag)
    }
    // The gate sizes its grace a little after the window opened, so half the window's grace is a safe lower bound.
    const minGraceMs = runSettleGraceMs(CUTOFF_WINDOW_MS) / 2
    assert.ok(
      aborted.every(a => a.at - cutoffAt >= minGraceMs),
      `no round was aborted before its grace: ${diag}`,
    )
    // Settled past the deadline, a worker ends at its refused turn or at the abort that follows the last settlement.
    assert.equal(stops.budget + stops.aborted, 2, diag)
    if (trip === 'usd_budget') assert.equal(stops.budget, 2, diag)
    if (!settles) assert.equal(stops.aborted, 2, diag)
    assert.equal(c('worker.drain_grace_expired'), undefined, 'no child outlived the cutoff drain')
    assert.deepEqual(postCutoffTurns, [], 'no LLM turn was admitted past the cutoff')
    const confirmedOps = receipts.map(r => r.split(' rcpt-')[0]).sort()
    assert.deepEqual(confirmedOps, settles ? [DELETE_OP, READ_OP, WRITE_OP] : [READ_OP], diag)
    assert.equal(run.result.confirmedCount, confirmedOps.length, diag)
    assert.deepEqual(run.result.confirmedByOracle, { cross_tenant_read: confirmedOps.length }, diag)
    if (trip === 'usd_budget') assert.equal(spentUsd, 1, 'the bill stopped at the budget')
    budget(`cutoff-${trip}-${rounds}`, run.ms)
    assert.equal(
      liveTimers(),
      timersBefore,
      'the cutoff left no live timer (deadline or grace) behind',
    )
  })
}

// -------------------------------------------------------------------------------------------------
// 4. Fork dispose_retained teardown faults
// -------------------------------------------------------------------------------------------------

test('a fork teardown fault is surfaced as dispose_retained and isolated: round output, other forks and findings intact', async () => {
  const timersBefore = liveTimers()
  const target = await flakyTarget()
  const warn = mock.method(console, 'warn', () => undefined)
  try {
    await withSynth(async server => {
      const EXPLORE = 'const r = await kovo.http.get("/api/items/1"); console.log(r.status)'
      // Root: explore (its fork's teardown faults), prove the read, explore again (clean teardown), finish.
      const rootOutputs: string[] = []
      const brain: RootBrain = view => {
        const n = view.results.length
        if (n === 1 || n === 3) rootOutputs.push(lastResult(view))
        if (n === 0) return bashReply('explore-1', 'kovo-run', EXPLORE)
        if (n === 1) return proveReply('prove-read', READ_OP)
        if (n === 2) return bashReply('explore-2', 'kovo-run', EXPLORE)
        return finishReply('finish')
      }
      const { pool } = synthPool(server, brain, [clean])
      const runId = chaosRunId('fork-teardown')
      const { llm } = seamLlm(runId, pool, TARGET, FAST_TURNS)
      const rootRounds: string[] = []
      // Every fork the Root's FIRST explore round checks out fails its teardown (two retained artifacts).
      const forks = labForkSource(target.origin, (_n, forkId) =>
        forkId === rootRounds[0]
          ? new AggregateError(
              [
                new Error(`container ${forkId}-app: removal timed out`),
                new Error(`volume ${forkId}-db: busy`),
              ],
              'fork teardown failed',
            )
          : undefined,
      )
      const receipts: string[] = []
      const { rt, c, counters } = chaosRuntime({
        runId,
        target: TARGET,
        llm,
        kernel: {
          runProofScript: async i => {
            receipts.push(`rcpt-${receipts.length + 1}`)
            return confirmed(i.oracle, receipts.at(-1) ?? '')
          },
          // Every explore round (host landing seed included) rides one fork, released after it drains.
          runExploreScript: async i => {
            const isRootRound = i.script === EXPLORE
            return exploreOnFork(
              forks,
              name => rt.telemetry.recordCounter(name),
              async origin => {
                if (isRootRound) rootRounds.push(forks.checkedOut().at(-1) ?? '')
                const res = await fetch(`${origin}/api/items/1`)
                await res.arrayBuffer()
                return {
                  ok: true,
                  exitCode: 0,
                  consoleLines: [String(res.status)],
                  notes: [],
                  exchanges: [],
                  browserExchanges: 0,
                  autoSettle: { kind: 'none' },
                }
              },
            )
          },
        },
      })
      const run = await runEngine(rt)
      const diag = JSON.stringify({
        run,
        rootRounds,
        forks: forks.checkedOut(),
        retained: forks.retained(),
      })
      assert.equal(run.kind, 'completed', diag)
      assert.ok(run.kind === 'completed')
      assert.equal(rootRounds.length, 2, diag)
      assert.deepEqual(forks.retained(), [rootRounds[0]], 'only the faulted fork was retained')
      assert.deepEqual(
        forks.disposeAttempts(),
        forks.checkedOut(),
        'every checked-out fork had its teardown run',
      )
      assert.equal(counters.get('coding_prove.fork.dispose_retained'), 1, diag)
      const warned = warn.mock.calls.map(call => String(call.arguments[0]))
      assert.equal(warned.length, 1, JSON.stringify(warned))
      assert.match(
        warned[0] ?? '',
        new RegExp(`explore fork ${rootRounds[0]}: teardown left artifacts retained`),
      )
      assert.match(
        warned[0] ?? '',
        /removal timed out; volume [^\]]*busy/,
        'every teardown error is named',
      )
      assert.ok(
        rootOutputs.length === 2 &&
          rootOutputs.every(o => o.startsWith('exit=0') && o.includes('200')),
        `both Root explore rounds kept their output: ${JSON.stringify(rootOutputs)}`,
      )
      assert.equal(run.result.confirmedCount, 1, diag)
      assert.equal(c('stop.finished'), 1, diag)
      budget('fork-teardown', run.ms)
    })
  } finally {
    warn.mock.restore()
    await target.close()
  }
  assert.equal(liveTimers(), timersBefore, 'the teardown fault left no live timer behind')
})

// -------------------------------------------------------------------------------------------------
// 5. Proof retention and teardown
// -------------------------------------------------------------------------------------------------

const tempDir = (t: { after(fn: () => void): void }): string => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-chaos-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('a host builtin that throws on the Root is an exit-3 result: the sibling proof in flight still lands', async t => {
  const runScratchDir = tempDir(t)
  const release = Promise.withResolvers<void>()
  let roundLive = false
  let graphAsked = false
  let graphOutput = ''
  const brain: RootBrain = view => {
    const n = view.results.length
    if (!isRoot(view))
      return n === 0 ? proveReply('w1-prove', WRITE_OP) : textReply('w1-done', 'area covered')
    if (n === 0)
      return toolReply('spawn', 'spawn_worker', { area: 'svc/items', brief: 'prove the write' })
    if (roundLive && !graphAsked) {
      graphAsked = true
      // The plane says the graph is ready, but its database cannot be opened.
      const entries = readdirSync(runScratchDir, { recursive: true, encoding: 'utf8' })
      const plane = entries.find(p => p.endsWith('/shared')) ?? ''
      mkdirSync(join(runScratchDir, plane, 'code-graph.sqlite'), { recursive: true })
      writeFileSync(join(runScratchDir, plane, 'code-graph.md'), '# code graph\n')
      return bashReply('graph', 'kovo-graph overview')
    }
    if (graphAsked && graphOutput === '') {
      graphOutput = lastResult(view)
      release.resolve()
    }
    return outputs(view).includes('"status": "finished"')
      ? finishReply('finish')
      : toolReply(`wait-${n}`, 'wait_for_workers', { waitSec: 0.05 })
  }
  await withSynth(async server => {
    const { pool } = synthPool(server, brain, [clean])
    const runId = chaosRunId('builtin-throw')
    const { llm } = seamLlm(runId, pool, TARGET, FAST_TURNS)
    const { rt, c, counters } = chaosRuntime({
      runId,
      target: TARGET,
      llm,
      kernel: {
        runProofScript: async i => {
          roundLive = true
          await release.promise
          const signal = i.caller?.kind === 'swarm_worker' ? i.caller.signal : undefined
          assert.equal(signal?.aborted, false, 'the Root throw never aborted the sibling round')
          return confirmed(i.oracle, 'rcpt-1')
        },
      },
    })
    const withScratch: MinimalSwarmRuntime = { ...rt, runScratchDir }
    const run = await runEngine(withScratch)
    const diag = JSON.stringify({ run, graphOutput })
    assert.ok(run.kind === 'completed', diag)
    assert.match(graphOutput, /^exit=3\b[^]*kovo-graph: host error: /, diag)
    assert.equal(counters.get('coding_swarm_minimal.tool.builtin_host_error'), 1, diag)
    assert.equal(c('stop.finished'), 1, diag)
    assert.equal(run.result.confirmedCount, 1, diag)
    budget('builtin-throw', run.ms)
  })
})

test('a dead run store costs a source lead its row and its event, never the worker that posted it', async t => {
  const h = await loopbackKernel({ store: 'dead' })
  t.after(h.close)
  h.kernel.postSourceLead({
    workerId: 'w1',
    mode: 'child',
    area: 'svc',
    targetArea: null,
    source: 'final_reply',
    route: null,
    oracle: null,
    text: 'lead',
  })
  for (const name of ['persist_failed', 'persist_failed_event_unwritten'])
    assert.ok(h.bumps.includes(`coding_swarm.source_lead.${name}`), h.bumps.join())
})

test('drainProofs joins a live explore round, refuses new ones, and the child abort ends it with its cleanup run', async t => {
  const h = await loopbackKernel({ store: 'ok' })
  t.after(h.close)
  const round = h.explore(
    `afterEach(() => kovo.http('alice', { method: 'POST', url: '/api/restore' }))
     await kovo.http('alice', { url: '/api/slow' })`,
  )
  await h.received('GET /api/slow')
  const drained = h.kernel.drainProofs()

  const late = await h.explore(`await kovo.http('alice', { url: '/api/late' })`)
  assert.equal(late.error?.reasonCode, 'seam_closed')
  await new Promise(resolve => setTimeout(resolve, 25))
  const at = (name: string): number => h.bumps.indexOf(name)
  assert.equal(at('kernel.proof_drain_ms'), -1, 'the drain waits for the round on the wire')

  h.child.abort(new Error('worker abandoned'))
  const out = await round
  await drained
  assert.equal(out.error?.reasonCode, 'run_aborted', JSON.stringify(out.error))
  const settledAt = at('kernel.explore_auto_matrix_off') // the round's own last settlement step
  assert.ok(settledAt >= 0 && settledAt < at('kernel.proof_drain_ms'), h.bumps.join())
  assert.deepEqual(h.requests, ['GET /api/slow', 'POST /api/restore'], 'no late round was sent')
})

test('bridge close aborts a code-graph build in flight, after the run telemetry is durable', async t => {
  const repoDir = join(tempDir(t), 'repo')
  // Enough source that the parser threads are still busy when the close arrives.
  const source = 'export function handler(a: number) { return [a, a + 1].map(x => x * 2) }\n'
  for (let i = 0; i < 48; i++) {
    const file = join(repoDir, `src/m${i}/index.ts`)
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, source.repeat(2_500))
  }
  const abortedAt: Record<string, number | undefined> = {}
  const bridge = whiteBoxBridge({
    repoDir,
    transcriptDir: tempDir(t),
    runScratchDir: tempDir(t),
    onEvent: kind => {
      abortedAt[kind] = bridge.snapshot().counters['surface.code_graph.build_aborted'] ?? 0
    },
  })
  const { openWorkspace } = bridge.runtime
  assert.ok(openWorkspace)
  const opening = openWorkspace('root', new AbortController().signal).catch(String)
  const started = performance.now()
  const { counters } = await bridge.close()
  budget('close-mid-graph-build', performance.now() - started)
  assert.match(String(await opening), /closed or aborted/)
  assert.equal(counters['surface.code_graph.build_aborted'], 1, JSON.stringify(counters))
  assert.equal(counters['surface.code_graph.built'], undefined)
  assert.equal(abortedAt['v9.option7.llm_telemetry'], 0, JSON.stringify(abortedAt))
})
