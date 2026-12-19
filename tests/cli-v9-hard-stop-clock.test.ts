/**
 * CLI `--timeout-sec` hard stop vs the engine clock (< 5s, $0).
 *
 * The CLI poll loop is the run's outer abort timer. Its wake-armed hard stop (`computeV9RunHardStop(wake, timeout)`,
 * `Execution.armRunHardStop`) is threaded `composeRun` -> `openRunSession` -> `buildV9LiveSeam` ->
 * `createStallCreditedRunTimeHorizon`, so:
 *
 *   (a) a slow Phase-0 setup (the session opens late) AND repeated provider-stall credits never push the engine
 *       deadline past `hardStopMs - wrapReserveMs` (the drain reserve before the CLI stops the run);
 *   (b) the Root's `finish_scan` children-in-flight hold (the one hold left, C87 M2) reads that same capped clock:
 *       held while capped runway remains, accepted once it is spent (the host drains the sub-worker);
 *   (c) the real `runCli` arms the hard stop at wake and the session deadline is capped inside it.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { cliRequestedRunDurationMs, runCli } from '../scripts/cli.ts'
import type { RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { CoverageObligationSignature } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { coverageObligationKey } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  RootOrchestrator,
  type RootFrontierLead,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  createStallCreditedRunTimeHorizon,
  horizonEngineBounds,
  type StallCreditedRunTimeHorizon,
} from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { buildV9LiveSeam, computeV9RunHardStop } from '../src/server/engine/live-adapters.ts'
import {
  innerDeadlineCeilingMs,
  type RunHardStop,
} from '../src/server/engine/provider-stall-credit.ts'
import { Execution } from '../src/server/execution.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { openLiveTestSession } from './helpers/live-run-graph.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:9'
const CAPPED_EVENT = 'v9.run_deadline.hard_stop_capped'
const TIMEOUT_SEC = 120
const SLOW_SETUP_MS = 50_000
const STALL_MS = 30_000

const inertProfile = () => ({
  name: 'HardStop-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-hard-stop-inert',
  protocol: 'responses' as const,
  key: `sk-hardstop-${randomUUID().replace(/-/g, '')}`,
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
})

/** One discarded provider attempt of `ms` ending at `endedAtMs` (a provider outage the ledger credits). */
const stall = (endedAtMs: number, ms: number) => ({
  failureKind: 'stall_timeout' as const,
  status: null,
  startedAtMs: endedAtMs - ms,
  endedAtMs,
})

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Open the real live session + seam over a freshly composed `RunGraph` (CLI duration, optional hard stop). */
async function openLiveSeam(t: TestContext, hardStop: RunHardStop | null) {
  const storage = new Store(tempDir(t, 'kovo-cli-hard-stop-'))
  const ac = new AbortController()
  const cleanups: (() => unknown)[] = []
  t.after(async () => {
    for (const fn of cleanups.reverse()) await fn()
  })
  cleanups.push(() => {
    ac.abort()
    storage.close()
  })
  await saveModelProfile(inertProfile(), storage, { skipConnectionCheck: true })
  const { runId } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 50,
  })
  const maxDurationMs = cliRequestedRunDurationMs({
    timeoutSec: TIMEOUT_SEC,
    timeoutExplicit: true,
  })
  assert.ok(maxDurationMs !== undefined)
  const deps: RunComposeDeps = {
    storage,
    broker: new RequestBroker(),
    canaryBroker: {} as never,
    maxDurationMs,
    profiles: privateModelProfiles(storage),
    signal: ac.signal,
    permitted: () => true,
    personaAuth: {
      cloneSession: () => null,
      sessions: { session: () => null },
      stopRunRefreshers: () => undefined,
    } as never,
    ...(hardStop === null ? {} : { hardStop }),
  }
  const session = openLiveTestSession(deps, storage.run(runId))
  const seam = buildV9LiveSeam(session)
  cleanups.push(async () => {
    seam.onComplete?.({ turnsExecuted: 0, confirmedFindings: [], notes: [], assets: [] } as never)
    await new Promise(r => setImmediate(r))
  })
  const horizon = seam.horizon
  assert.ok(
    horizon !== undefined && 'creditStall' in horizon,
    'the seam binds the stall-credited horizon',
  )
  const events = () => storage.eventsAfter(runId, 0, 500).filter(e => e.kind === CAPPED_EVENT)
  return { session, horizon: horizon as StallCreditedRunTimeHorizon, events }
}

describe('(a) slow setup + repeated provider stalls stay inside the CLI hard stop', () => {
  it('the session deadline and every stall credit are capped at hardStopMs - wrapReserveMs', async t => {
    // The CLI woke the run 50s ago; Phase-0 setup only now opens the session.
    const hardStop = computeV9RunHardStop(Date.now() - SLOW_SETUP_MS, TIMEOUT_SEC * 1000)
    const ceilingMs = innerDeadlineCeilingMs(hardStop)
    assert.ok(
      hardStop.wrapReserveMs > 0 && ceilingMs < hardStop.hardStopMs,
      'a drain reserve before the stop',
    )
    const { session, horizon, events } = await openLiveSeam(t, hardStop)

    assert.equal(session.deadlineMs, ceilingMs, 'the late-opened session deadline is capped')
    assert.equal(horizon.deadlineMs, ceilingMs)
    const [capped] = events()
    assert.ok(capped, 'the cap is surfaced as a run event')
    assert.ok(
      Number(capped.detail['uncappedDeadlineMs']) > hardStop.hardStopMs,
      'uncapped: past the CLI stop',
    )
    assert.equal(capped.detail['deadlineMs'], ceilingMs)
    assert.equal(capped.detail['hardStopMs'], hardStop.hardStopMs)

    for (let i = 1; i <= 4; i += 1) {
      const grant = horizon.creditStall(stall(Date.now() + i * STALL_MS, STALL_MS))
      assert.ok(grant !== null && grant.creditedMs > 0, `stall ${i} is credited by the ledger`)
      assert.equal(
        grant.effectiveDeadlineMs,
        ceilingMs,
        `stall ${i}: the grant reports the capped deadline`,
      )
      assert.equal(
        horizon.deadlineMs,
        ceilingMs,
        `stall ${i}: the horizon never passes the ceiling`,
      )
      assert.ok(horizon.deadlineMs < hardStop.hardStopMs)
    }
    const now = Date.now()
    assert.equal(
      horizon.remainingMs(now),
      ceilingMs - now,
      'remainingMs reads the same capped clock',
    )
  })

  it('without an armed hard stop the horizon keeps crediting stalls (no clamp, no event)', async t => {
    const { session, horizon, events } = await openLiveSeam(t, null)
    const base = horizon.deadlineMs
    assert.equal(base, session.deadlineMs)
    assert.equal(horizon.creditStall(stall(Date.now(), STALL_MS))?.creditedMs, STALL_MS)
    assert.equal(horizon.deadlineMs, base + STALL_MS)
    assert.deepEqual(events(), [])
  })
})

// ---- (b) finish_scan reads the capped clock ----

const tier0Lead = (): RootFrontierLead => {
  const sig: CoverageObligationSignature = {
    origin: ORIGIN,
    method: 'POST',
    pathTemplate: '/orders/:id/approve',
    actorRole: 'persona_owner',
    oracleFamily: 'idor',
    paramOrBodyShapeHash: 'shape-1',
  }
  const key = coverageObligationKey(sig)
  assert.ok(key !== null)
  const { method, pathTemplate, oracleFamily } = sig
  return {
    key,
    parentKey: null,
    method,
    pathTemplate,
    oracleFamily,
    handlerRef: null,
    attempts: 0,
    outcome: 'open',
  }
}

function rootOver(horizon: StallCreditedRunTimeHorizon, clock: { now: number }) {
  const state = { active: 1, spend: 1 }
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => state.active > 0,
    stopWorker: () => 'not_running',
    activeChildren: () => state.active,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 1, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [tier0Lead()] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0 }),
    spendUsd: () => state.spend,
    elapsedSec: () => 10,
    counter: name => void counters.push(name),
  }
  // The engine config exactly as the bridge binds it: the horizon's deadline as a LIVE getter (never a spread).
  const cfg = Object.defineProperties(
    { budgetUsd: 10, concurrencyTopology: { explicitOverride: 2 } },
    Object.getOwnPropertyDescriptors(horizonEngineBounds(horizon, {})),
  ) as ConstructorParameters<typeof RootOrchestrator>[0]['cfg']
  const root = new RootOrchestrator({
    cfg,
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    now: () => clock.now,
  })
  const finish = () =>
    root.dispatch({
      id: 'finish_scan',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
      },
    })
  return { root, state, counters, finish }
}

describe('(b) the finish_scan children-in-flight hold reads the capped clock', () => {
  it('held while capped runway remains; accepted at the capped deadline despite uncapped stall credit', async () => {
    const wake = 5_000_000
    const hardStop = computeV9RunHardStop(wake, TIMEOUT_SEC * 1000)
    const ceilingMs = innerDeadlineCeilingMs(hardStop)
    const horizon = createStallCreditedRunTimeHorizon({
      baseDeadlineMs: ceilingMs + 40_000, // a slow setup: the duration-derived base sits past the ceiling
      maxDurationMs: TIMEOUT_SEC * 1000,
      signal: new AbortController().signal,
      hardStop,
    })
    horizon.creditStall(stall(wake + 10_000, STALL_MS))
    horizon.creditStall(stall(wake + 50_000, STALL_MS))
    assert.equal(horizon.deadlineMs, ceilingMs)

    const clock = { now: ceilingMs - 60_000 }
    const h = rootOver(horizon, clock)
    assert.match(h.root.hostFacts(), / \/ 60s /, 'the Root runway is the capped clock')
    const held = await h.finish()
    assert.equal(
      held.kind,
      'output',
      'held: a sub-worker still runs on a capped runway that remains',
    )
    assert.match(held.kind === 'output' ? held.text : '', /sub-worker results not delivered yet/)
    assert.ok(h.counters.includes('root.finish.refused_children_in_flight'), h.counters.join(','))
    assert.ok(!h.counters.includes('root.finish.refused_tier0_unattempted'), h.counters.join(','))

    // The capped deadline is spent (the uncapped ledger deadline is still far ahead): accepted with the child
    // still running.
    clock.now = ceilingMs
    assert.deepEqual(await h.finish(), {
      kind: 'finished',
      disposition: 'inconclusive',
      summary: 'done',
    })
  })
})

// ---- (c) the real CLI arms the hard stop at wake ----

describe('(c) runCli arms the --timeout-sec hard stop at wake', () => {
  it('the session deadline is capped inside the CLI hard stop and the CLI returns by it', async t => {
    const outputDir = tempDir(t, 'kovo-cli-hard-stop-run-')
    type Arm = (this: Execution, runId: string, hardStop: RunHardStop) => void
    const proto = Execution.prototype as unknown as { armRunHardStop: Arm }
    const originalArm = proto.armRunHardStop
    const armed: { runId: string; hardStop: RunHardStop; atMs: number }[] = []
    proto.armRunHardStop = function spy(runId, hardStop) {
      armed.push({ runId, hardStop, atMs: Date.now() })
      originalArm.call(this, runId, hardStop)
    }
    const timeoutSec = 5 // the CLI's minimum --timeout-sec
    let returnedAtMs = 0
    const cliStartedAtMs = Date.now()
    try {
      await runCli([
        '--local-lab',
        '--origin',
        ORIGIN,
        '--no-llm',
        '--timeout-sec',
        String(timeoutSec),
        '--output-dir',
        outputDir,
      ])
      returnedAtMs = Date.now()
    } finally {
      proto.armRunHardStop = originalArm
    }
    assert.equal(armed.length, 1, 'the CLI arms exactly one hard stop')
    const [{ runId, hardStop, atMs }] = armed as [(typeof armed)[number]]
    // Wake happens after the CLI starts and before the arm call, so wake + timeout is bracketed exactly.
    assert.ok(
      hardStop.hardStopMs >= cliStartedAtMs + timeoutSec * 1000 &&
        hardStop.hardStopMs <= atMs + timeoutSec * 1000,
      'hard stop = wake + timeout',
    )
    assert.equal(hardStop.wrapReserveMs, (timeoutSec * 1000) / 10)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'finalize-after-hard-stop',
      ms: returnedAtMs - hardStop.hardStopMs,
      budgetMs: 3_000,
    })

    const storage = new Store(join(outputDir, 'data'))
    try {
      const capped = storage.eventsAfter(runId, 0, 500).find(e => e.kind === CAPPED_EVENT)
      assert.ok(capped, 'the CLI-run session deadline was capped inside the hard stop')
      assert.equal(capped.detail['deadlineMs'], innerDeadlineCeilingMs(hardStop))
      assert.equal(capped.detail['hardStopMs'], hardStop.hardStopMs)
    } finally {
      storage.close()
    }
  })
})
