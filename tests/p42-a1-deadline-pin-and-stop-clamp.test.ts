/**
 * Rung-1 (<5s, no Docker, no network, no LLM): what a run does between its own deadline and its teardown.
 *
 *   1. Phase 1 stopped on its deadline and unwinds for longer than the run's drain window (`DRAIN_MS`, standing in for
 *      the 5s default): Phase 2 still pins the repo, argues and settles, on run resources nobody disposed yet. The real
 *      `Execution`, `Store`, composed run session and `closeRunSession`; only the attorney (the model edge) is scripted.
 *      An operator cancel before the deadline, a kill switch and a caller-bounded disposal still get no review.
 *   2. `RunStopGate` ends the deadline settle inside the CLI's hard stop, however late the deadline trip fires and
 *      however much provider stall was credited: the real horizon and hard stop on a virtual clock.
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { AppRuntime } from '../src/server/app-runtime.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  runDeadlineReserveMs,
  runSettleGraceMs,
} from '../src/server/core/budgets/run-safety-budgets-deadline.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { RunStopGate } from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { computeV9RunHardStop } from '../src/server/engine/live-adapters.ts'
import { computeV9DeadlineMs } from '../src/server/engine/live-bootstrap.ts'
import { Execution } from '../src/server/execution.ts'
import {
  closeRunSession,
  startPostLoopReview,
} from '../src/server/orchestration/run-session-close.ts'
import {
  startTier2JudgedPass,
  TIER2_JUDGED_EVENT,
  type Tier2AttorneyBinder,
} from '../src/server/orchestration/run-session-judged.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { Store } from '../src/server/store.ts'
import { saveKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realScanRuntime } from './helpers/real-scan-seam.ts'

const DRAIN_MS = 40

interface SlowUnwind {
  readonly storage: Store
  readonly runtime: AppRuntime
  readonly engine: Execution
  readonly runId: string
  /** Ends Phase 1's unwind: the session closes now. */
  readonly unwound: () => void
  /** What happened to the run, in order. */
  readonly log: readonly ('argued' | 'resources_disposed')[]
  readonly kinds: () => string[]
}

/** A supervised run session whose Phase 1, once aborted, unwinds until the test says so and then closes. */
async function slowUnwind(t: TestContext, deadline: 'passed' | 'ahead'): Promise<SlowUnwind> {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p42-a1-'))
  const storage = new Store(dir)
  const runtime = new AppRuntime({
    dataDir: dir,
    store: storage,
    maintenance: false,
    defaultDrainTimeoutMs: DRAIN_MS,
  })
  const broker = new RequestBroker({
    transport: async () => Promise.reject(new Error('no network')),
  })
  const engine = new Execution(storage, { runtime, broker })
  const unwind = Promise.withResolvers<void>()
  t.after(async () => {
    unwind.resolve()
    await engine.stop()
    await runtime.dispose()
    await broker.closeTransport()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const repo = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'acme', 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/keys.js'), 'export const rotate = (req, res) => res.json({})\n')
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })
  const snapshot = JSON.parse(strippedSnapshotRow().snapshotJson)
  assert.ok(saveKernelInputSnapshot(storage, snapshot, { runId }).saved)
  placeRun(storage, runId, { status: 'running', phase: 'investigation' })

  const log: ('argued' | 'resources_disposed')[] = []
  const binder: Tier2AttorneyBinder = () => ({
    kind: 'bound',
    model: 'scripted',
    port: {
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async () => {
        log.push('argued')
        return { kind: 'no_verdict', detail: 'scripted abstain' }
      },
    },
    close: async () => undefined,
    spendUsd: () => 0,
  })
  const opened = Promise.withResolvers<void>()
  engine.spawnRunTask(runId, 'run-session', async signal => {
    const graph = composeRun(
      {
        storage,
        broker,
        personaAuth: engine.personaAuth,
        canaryBroker: engine.canaryBroker,
        profiles: [],
        signal,
        maxDurationMs: 60_000,
        permitted: () => true,
        ...(deadline === 'passed'
          ? { hardStop: { hardStopMs: Date.now(), wrapReserveMs: 1_000 } }
          : {}),
      },
      storage.run(runId),
    )
    const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
    const aborted = new Promise(resolve => signal.addEventListener('abort', resolve))
    opened.resolve()
    await aborted
    await unwind.promise
    try {
      await closeRunSession(
        session,
        {
          workerStatus: 'failed',
          workerOutcome: 'Run session ended before its turn source settled it.',
          turnsUsed: 0,
          runStatus: null,
          partialReport: true,
          threatModel: null,
          sweep: null,
        },
        () => undefined,
        null,
        (s, leads, parent, released) =>
          startPostLoopReview(
            s,
            leads,
            (rs, plan, intake, wall) => startTier2JudgedPass(rs, plan, intake, wall, binder),
            parent,
            released,
          ),
      )
    } finally {
      await graph.scope.drainAndDispose()
    }
  })
  await opened.promise
  const context = runtime.getRunContext(runId)
  assert.ok(context, 'the run task runs under its own RunContext')
  context.registerResource('probe', () => void log.push('resources_disposed'))
  const kinds = (): string[] => storage.eventsAfter(runId, 0).map(e => e.kind)
  return { storage, runtime, engine, runId, unwound: unwind.resolve, log, kinds }
}

/** The CLI past its poll deadline: `stop`, then `engine.stop()`, seen once the drain window's timeout has passed. */
async function stopPastDrainWindow(s: SlowUnwind): Promise<{ readonly stopped: Promise<void> }> {
  s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
  const stopped = s.engine.stop()
  await delay(DRAIN_MS * 4)
  return { stopped }
}

describe('Phase 1 unwinding for longer than the drain window', () => {
  it('after a deadline stop: Phase 2 pins the repo and settles before any run resource is disposed', async t => {
    const s = await slowUnwind(t, 'passed')
    const { stopped } = await stopPastDrainWindow(s)
    assert.deepEqual(s.log, [], 'the drain waits for the unwind')
    s.unwound()
    await stopped
    const kinds = s.kinds()
    assert.ok(kinds.includes(TIER2_JUDGED_EVENT.started))
    assert.ok(kinds.includes(TIER2_JUDGED_EVENT.settled))
    assert.ok(kinds.includes('seam.session.closed'))
    assert.ok(!kinds.includes('seam.close.review_cut_short'))
    assert.doesNotMatch(JSON.stringify(s.storage.eventsAfter(s.runId, 0)), /repo_unpinned/)
    assert.deepEqual(s.log, ['argued', 'resources_disposed'])
  })

  it('after an operator cancel before the deadline: the drain does not wait and nothing is reviewed', async t => {
    const s = await slowUnwind(t, 'ahead')
    const { stopped } = await stopPastDrainWindow(s)
    assert.deepEqual(s.log, ['resources_disposed'], 'the drain ended at its own timeout')
    s.unwound()
    await stopped
    assert.ok(!s.kinds().some(k => k.startsWith('policy.tier2_judged.')))
    assert.ok(s.kinds().includes('seam.session.closed'))
  })

  it('a kill switch tripped during the unwind ends the drain at once and refuses the review', async t => {
    const s = await slowUnwind(t, 'passed')
    const { stopped } = await stopPastDrainWindow(s)
    assert.deepEqual(s.log, [])
    s.runtime.killSwitch.trigger('kill switch drill')
    await delay(DRAIN_MS * 4)
    assert.deepEqual(s.log, ['resources_disposed'])
    s.unwound()
    await stopped
    assert.deepEqual(s.log, ['resources_disposed'], 'no attorney argued')
    assert.ok(s.kinds().includes('seam.close.review_cut_short'))
  })

  it('a kill switch that itself stopped the run past its deadline refuses the review', async t => {
    const s = await slowUnwind(t, 'passed')
    s.runtime.killSwitch.trigger('kill switch drill')
    s.unwound()
    await s.engine.stop()
    assert.ok(!s.log.includes('argued'))
    assert.ok(!s.kinds().includes(TIER2_JUDGED_EVENT.settled))
    assert.ok(s.kinds().includes('seam.session.closed'))
  })

  it('a caller-bounded disposal (run delete) cuts the wait at its own bound', async t => {
    const s = await slowUnwind(t, 'passed')
    s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
    await s.engine.disposeRun(s.runId, { timeoutMs: DRAIN_MS })
    assert.deepEqual(s.log, ['resources_disposed'])
    s.unwound()
    await s.engine.stop()
    assert.ok(!s.log.includes('argued'))
  })
})

describe('the deadline settle ends inside the CLI hard stop', () => {
  const T0 = 1_700_000_000_000
  const TOTAL_MS = 90_000
  const RESERVE_MS = runDeadlineReserveMs(TOTAL_MS)

  /** The gate over the live seam's own horizon, one proof round in flight that never settles. */
  async function settling(t: TestContext) {
    const clock = virtualHostRuntime(T0)
    // The target never answers.
    const { origin } = await listenDisposable(t, () => {})
    const { runtime, counters } = realScanRuntime(t, { origins: [origin] })
    const hardStop = computeV9RunHardStop(T0, TOTAL_MS)
    const horizon = createStallCreditedRunTimeHorizon({
      baseDeadlineMs: computeV9DeadlineMs(T0, TOTAL_MS),
      maxDurationMs: TOTAL_MS,
      signal: new AbortController().signal,
      hardStop,
      runtime: clock,
    })
    const rt: KovoScanRuntime = { ...runtime, hostRuntime: clock }
    const gate = new RunStopGate(rt, {
      target: 'http://127.0.0.1:9',
      budgetUsd: 1,
      get deadlineMs() {
        return horizon.deadlineMs
      },
      signal: undefined,
    })
    let abortedAtMs: number | null = null
    gate.signal.addEventListener('abort', () => (abortedAtMs = clock.wallNow()))
    void gate.observe(rt).kernel.runProofScript({
      oracle: 'cross_tenant_read',
      script: `await kovo.users.anon.fetch('/items/1')`,
    })
    return { clock, counters, hardStop, horizon, gate, abortedAt: () => abortedAtMs }
  }
  const SETTLE_END = T0 + TOTAL_MS - RESERVE_MS + runSettleGraceMs(TOTAL_MS - RESERVE_MS)

  it('a trip that fires late spends its grace instead of extending the settle', async t => {
    const s = await settling(t)
    const lateMs = 3_000
    assert.ok(lateMs < runSettleGraceMs(TOTAL_MS - RESERVE_MS))
    await s.clock.advance(TOTAL_MS - RESERVE_MS - 1)
    s.clock.jumpWall(lateMs) // the host was suspended across the deadline
    await s.clock.advance(TOTAL_MS)
    assert.equal(s.gate.first, 'deadline')
    assert.equal(s.counters()['coding_swarm.deadline_settle.grace_expired'], 1)
    assert.equal(s.abortedAt(), SETTLE_END)
    assert.ok(SETTLE_END <= s.hardStop.hardStopMs - RESERVE_MS / 2, 'half the reserve is left')
  })

  it('a trip past the whole grace aborts at once: nothing is deferred', async t => {
    const s = await settling(t)
    await s.clock.advance(TOTAL_MS - RESERVE_MS - 1)
    s.clock.jumpWall(RESERVE_MS)
    assert.equal(s.gate.open(), false)
    assert.equal(s.gate.first, 'deadline')
    assert.equal(s.gate.signal.aborted, true)
    assert.equal(s.counters()['coding_swarm.deadline_settle.deferred'], undefined)
    assert.equal(s.clock.pendingTimers(), 0)
  })

  it('credited provider stalls never move the settle past the hard stop', async t => {
    const s = await settling(t)
    const grant = s.horizon.creditStall({
      failureKind: 'stall_timeout',
      status: null,
      startedAtMs: T0,
      endedAtMs: T0 + 60_000,
    })
    assert.ok(grant !== null && grant.creditedMs > 0)
    await s.clock.advance(TOTAL_MS)
    assert.equal(s.gate.first, 'deadline')
    assert.equal(s.abortedAt(), SETTLE_END)
  })
})
