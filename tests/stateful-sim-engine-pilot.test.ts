/**
 * Stateful property simulation over four REAL engine seams (no shadow mocks), driven by `tests/sim/stateful-sim.ts`:
 *
 *   - origin quiesce leases   `BrokerOriginQuiesce` (the broker's production seam over `OriginQuiesceBarrier`):
 *                             2..4 concurrent workers interleaved by recorded schedule picks — exclusive prove leases
 *                             (contested FIFO waits, re-entrant own mutations), sibling explore mutations, passive
 *                             reads, and blank-owner acquisitions;
 *   - restart recovery        `sendThroughOriginRecovery` (`seam-circuit-recovery.ts`): breaker opens (unsent / sent),
 *                             timeout quarantine, connect refusals during a restart, mid-flight `ECONNRESET`, target
 *                             recovery inside the grace window, and run abort;
 *   - tier-0 attempt ledger   `createRuntimeCoverageBinding` (the ledger `seam-coverage-frontier.ts` mirrors): kernel
 *                             rejections / confirmations, `dry_run_ready` / `dry_run_contract_gaps`, transport outages;
 *   - finish runway           `realizedProveRunway` (`root-finish-runway.ts`) under the Root's `finish_scan` hold rule.
 *
 * Planted-bug meta-tests prove each check can fail, shrinks, and replays from its printed `ksim1_` token.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { BrokerOriginQuiesce } from '../src/server/boundary/transport/broker-origin-quiesce.ts'
import type { OriginQuiesceLeaseSnapshot } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { BrokerCircuitOpen } from '../src/server/boundary/transport/broker-types.ts'
import { HostQuarantinedError } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { paramShapeHash } from '../src/server/core/coverage/coverage-summary.ts'
import { errorCodeOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  PROVE_DRY_RUN_STAGE,
  type ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createRuntimeCoverageBinding,
  type RuntimeCoverageBinding,
} from '../src/server/engine/runtime-coverage-binding.ts'
import {
  realizedProveRunway,
  type RunwayMark,
} from '../src/server/engine/coding-swarm/root-finish-runway.ts'
import {
  sendThroughOriginRecovery,
  type OriginRecoveryPolicy,
} from '../src/server/engine/coding-swarm/seam-circuit-recovery.ts'
import type { HostExchangeFact, HostFactLog } from '../src/server/host-fact-log.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/index.ts'
import {
  check,
  crc32c,
  decodeReplayToken,
  encodeReplayToken,
  FlakyFailure,
  InvariantFailure,
  ReplayTokenError,
  runStatefulSim,
  type SimReport,
  type SimTask,
  type StatefulModel,
  type StepContext,
} from './sim/stateful-sim.ts'

type PilotPlant = 'dry_run_counts_attempt' | 'shared_default_owner' | 'reset_misread_as_refusal'

const LEASE_ORIGINS = ['http://127.0.0.1:4101', 'http://127.0.0.1:4102'] as const
const COVERAGE_ORIGIN = 'http://127.0.0.1:4100'
const ACTOR = 'alice'
const ORACLE = 'cross_tenant_read'
const TIER0_OBLIGATIONS = 4
const BUDGET_USD = 2
const DEADLINE_SEC = 900
const BLANK_OWNERS = ['', '   ', '\t'] as const

/** Per-search tallies proving the randomized search actually exercised every seam branch. */
interface PilotStats {
  contestedAcquires: number
  siblingMutations: number
  blankRefusals: number
  dryRuns: number
  transportOutages: number
  econnresets: number
  recoveredRestarts: number
  kernelRounds: number
  finishHeld: number
  finishReleased: number
}
const zeroStats = (): PilotStats => ({
  contestedAcquires: 0,
  siblingMutations: 0,
  blankRefusals: 0,
  dryRuns: 0,
  transportOutages: 0,
  econnresets: 0,
  recoveredRestarts: 0,
  kernelRounds: 0,
  finishHeld: 0,
  finishReleased: 0,
})

interface OwnedLease {
  readonly token: string
  readonly owner: string
  refs: number
}

interface PilotWorld {
  readonly plants: ReadonlySet<PilotPlant>
  readonly stats: PilotStats
  readonly runKey: string
  readonly quiesce: BrokerOriginQuiesce
  readonly runAbort: AbortController
  /** Model state: workers that believe they hold the exclusive lease, per origin. */
  readonly holders: Map<string, Set<string>>
  /** Sibling mutations called but not yet released (queued or in flight) / admitted and in flight / ever entered. */
  readonly siblingsLive: Map<string, number>
  readonly siblingsAdmitted: Map<string, number>
  readonly siblingsEntered: Map<string, number>
  /** Exclusive leases opened (queued or held) and not yet released: their own hops are foreign to a later window. */
  readonly exclusiveLive: Map<string, number>
  /** `shared_default_owner` plant only: the lease cache keyed by a coarse shared owner. */
  readonly sharedOwnerLeases: Map<string, OwnedLease>
  readonly binding: RuntimeCoverageBinding
  readonly policy: OriginRecoveryPolicy
  clock: number
  spendUsd: number
  elapsedSec: number
  provesRun: number
  /** Root `finish_scan` hold state: tier-0 unattempted at the previous hold and the last tier-0 progress mark. */
  prevUnattempted: number | null
  since: RunwayMark | null
}

const bump = (m: Map<string, number>, k: string, d: number) => m.set(k, (m.get(k) ?? 0) + d)
const holdersOf = (w: PilotWorld, origin: string): Set<string> => {
  const set = w.holders.get(origin) ?? new Set<string>()
  w.holders.set(origin, set)
  return set
}

function setupWorld(plants: ReadonlySet<PilotPlant>, stats: PilotStats): PilotWorld {
  const facts = new Map<string, Partial<HostExchangeFact>>()
  for (let i = 0; i < TIER0_OBLIGATIONS; i += 1)
    facts.set(`ex-${i}`, {
      url: `${COVERAGE_ORIGIN}/api/o${i}`,
      origin: COVERAGE_ORIGIN,
      method: 'GET',
      requestHeaders: {},
      rawRequestBody: null,
      actor: ACTOR,
    })
  const factLog = {
    getExchange: (id: string) => facts.get(id),
    orderedExchanges: () => [],
  } as unknown as HostFactLog
  const binding = createRuntimeCoverageBinding({
    origin: COVERAGE_ORIGIN,
    personas: [{ id: ACTOR, authenticated: true }],
    whiteBox: true,
    factLog,
    bump: () => undefined,
  })
  const oracleFamily = resolveOracleRoute(ORACLE)!.canonical
  for (let i = 0; i < TIER0_OBLIGATIONS; i += 1)
    binding.port.register(
      {
        origin: COVERAGE_ORIGIN,
        method: 'GET',
        pathTemplate: `/api/o${i}`,
        actorRole: ACTOR,
        oracleFamily,
        paramOrBodyShapeHash: paramShapeHash([]),
      },
      0,
    )
  const world: PilotWorld = {
    plants,
    stats,
    runKey: 'stateful-sim-run',
    quiesce: new BrokerOriginQuiesce(),
    runAbort: new AbortController(),
    holders: new Map(),
    siblingsLive: new Map(),
    siblingsAdmitted: new Map(),
    siblingsEntered: new Map(),
    exclusiveLive: new Map(),
    sharedOwnerLeases: new Map(),
    binding,
    // A fake clock ticking once per recovery decision: the grace window admits exactly two waits.
    policy: { graceMs: 2, pollMs: 0, now: () => world.clock++ },
    clock: 0,
    spendUsd: 0,
    elapsedSec: 0,
    provesRun: 0,
    prevUnattempted: null,
    since: null,
  }
  return world
}

// ---- lease seam ---------------------------------------------------------------------------------------------------

/** Acquire through the production seam; the `shared_default_owner` plant re-enters a lease cached per shared owner. */
async function acquireLease(w: PilotWorld, origin: string, workerId: string): Promise<OwnedLease> {
  const request = { runKey: w.runKey, origin, signal: w.runAbort.signal }
  if (!w.plants.has('shared_default_owner') || workerId.trim() === '') {
    const token = await w.quiesce.acquireLease({ ...request, workerId })
    return { token, owner: workerId.trim(), refs: 1 }
  }
  const key = `${origin}|default`
  const cached = w.sharedOwnerLeases.get(key)
  if (cached !== undefined) return ((cached.refs += 1), cached)
  const lease = {
    token: await w.quiesce.acquireLease({ ...request, workerId: 'default' }),
    owner: 'default',
    refs: 1,
  }
  w.sharedOwnerLeases.set(key, lease)
  return lease
}

function releaseLease(
  w: PilotWorld,
  origin: string,
  lease: OwnedLease,
): OriginQuiesceLeaseSnapshot | null {
  lease.refs -= 1
  if (lease.refs > 0) return null
  w.sharedOwnerLeases.delete(`${origin}|default`)
  return w.quiesce.releaseLease(w.runKey, lease.token)
}

const exclusiveWorker =
  (w: PilotWorld, origin: string, workerId: string, ownHops: number): SimTask =>
  async yieldPoint => {
    const holders = holdersOf(w, origin)
    if (holders.size > 0) w.stats.contestedAcquires += 1
    // A window opens at `openLease` (not at the grant): an uncontested open with no sibling entering until release is
    // serialized, so its window must count zero foreign mutations.
    const uncontestedOpen =
      (w.siblingsLive.get(origin) ?? 0) === 0 && (w.exclusiveLive.get(origin) ?? 0) === 0
    const enteredAtOpen = w.siblingsEntered.get(origin) ?? 0
    bump(w.exclusiveLive, origin, 1)
    const lease = await acquireLease(w, origin, workerId)
    holders.add(workerId)
    check(
      holders.size === 1,
      'inv:no_overlapping_origin_lease',
      () => `${origin}: [${[...holders]}] all hold it`,
    )
    check(
      (w.siblingsAdmitted.get(origin) ?? 0) === 0,
      'inv:no_overlapping_origin_lease',
      () => `${origin}: ${workerId} granted with a foreign mutation in flight`,
    )
    const atGrant = w.quiesce.snapshotLease(w.runKey, lease.token).foreignMutationsInWindow
    await yieldPoint()
    for (let hop = 0; hop < ownHops; hop += 1) {
      const own = await w.quiesce.forRun(w.runKey).enterHop({
        ...{ origin, leaseToken: lease.token, workerId: lease.owner, signal: w.runAbort.signal },
        ...{ mode: 'EXCLUSIVE_PROVE', mutating: true },
      })
      await yieldPoint()
      own.release()
    }
    holders.delete(workerId)
    bump(w.exclusiveLive, origin, -1)
    const final = releaseLease(w, origin, lease)
    if (final === null) return
    check(
      final.foreignMutationsInWindow === atGrant,
      'inv:no_overlapping_origin_lease',
      () =>
        `${origin}: ${final.foreignMutationsInWindow - atGrant} foreign mutation(s) inside ${workerId}'s hold`,
    )
    const serialized = uncontestedOpen && (w.siblingsEntered.get(origin) ?? 0) === enteredAtOpen
    check(
      !serialized || final.foreignMutationsInWindow === 0,
      'inv:no_overlapping_origin_lease',
      () =>
        `${origin}: serialized ${workerId} saw foreignMutationsInWindow=${final.foreignMutationsInWindow}`,
    )
  }

const siblingMutation =
  (w: PilotWorld, origin: string, workerId: string): SimTask =>
  async yieldPoint => {
    w.stats.siblingMutations += 1
    bump(w.siblingsLive, origin, 1)
    bump(w.siblingsEntered, origin, 1)
    const grant = await w.quiesce.enterHop({
      ...{ runKey: w.runKey, origin, workerId, leaseToken: null },
      ...{ mutating: true, signal: w.runAbort.signal },
    })
    check(
      holdersOf(w, origin).size === 0,
      'inv:no_overlapping_origin_lease',
      () =>
        `${origin}: ${workerId}'s mutation admitted during [${[...holdersOf(w, origin)]}]'s exclusive hold`,
    )
    bump(w.siblingsAdmitted, origin, 1)
    await yieldPoint()
    bump(w.siblingsAdmitted, origin, -1)
    bump(w.siblingsLive, origin, -1)
    grant.release()
  }

const passiveRead =
  (w: PilotWorld, origin: string, workerId: string): SimTask =>
  async yieldPoint => {
    const grant = await w.quiesce.enterHop({
      ...{ runKey: w.runKey, origin, workerId, leaseToken: null },
      ...{ mutating: false, signal: w.runAbort.signal },
    })
    await yieldPoint()
    grant.release()
  }

const blankAcquire =
  (w: PilotWorld, origin: string, blank: string): SimTask =>
  async () => {
    const lease = await acquireLease(w, origin, blank).catch(() => null)
    if (lease === null) return void (w.stats.blankRefusals += 1)
    releaseLease(w, origin, lease)
    check(false, 'inv:blank_worker_id_refused', () => `${JSON.stringify(blank)} acquired ${origin}`)
  }

async function leaseBatch(w: PilotWorld, ctx: StepContext): Promise<void> {
  const tasks: SimTask[] = []
  for (let k = 0, n = 2 + ctx.draw(3); k < n; k += 1) {
    const [kind, origin, workerId] = [
      ctx.draw(4),
      LEASE_ORIGINS[ctx.draw(LEASE_ORIGINS.length)]!,
      `w${k}`,
    ]
    if (kind === 0) tasks.push(exclusiveWorker(w, origin, workerId, ctx.draw(3)))
    else if (kind === 1) tasks.push(siblingMutation(w, origin, workerId))
    else if (kind === 2) tasks.push(passiveRead(w, origin, workerId))
    else tasks.push(blankAcquire(w, origin, BLANK_OWNERS[ctx.draw(BLANK_OWNERS.length)]!))
  }
  await ctx.concurrently(tasks)
}

// ---- tier-0 ledger + finish runway --------------------------------------------------------------------------------

interface LedgerView {
  readonly attempts: ReadonlyMap<string, number>
  readonly unattempted: number
  readonly finish: string
}

const tier0Unattempted = (w: PilotWorld): number =>
  w.binding.port.frontier().pending.filter(o => o.tier === 0 && o.attempts === 0).length
const mark = (w: PilotWorld): RunwayMark => ({
  spendUsd: w.spendUsd,
  elapsedSec: w.elapsedSec,
  provesRun: w.provesRun,
})
const budgetRemains = (w: PilotWorld) => w.spendUsd < BUDGET_USD && w.elapsedSec < DEADLINE_SEC

/** The Root's `finish_scan` decision right now (`RootOrchestrator.delta`'s tier-0 hold rule on the real runway). */
function finishDecision(w: PilotWorld): string {
  const unattempted = tier0Unattempted(w)
  if (!budgetRemains(w)) return 'runway_spent'
  if (unattempted === 0) return 'not_held'
  const progressed = w.prevUnattempted !== null && unattempted < w.prevUnattempted
  const since = progressed || w.since === null ? mark(w) : w.since
  const runway = realizedProveRunway({
    ...mark(w),
    budgetUsd: BUDGET_USD,
    secondsLeft: DEADLINE_SEC - w.elapsedSec,
    tier0Unattempted: unattempted,
    since,
  })
  return runway.release ?? 'held'
}

const viewLedger = (w: PilotWorld): LedgerView => ({
  attempts: new Map(w.binding.port.exportSnapshot().obligations.map(o => [o.key, o.attempts])),
  unattempted: tier0Unattempted(w),
  finish: finishDecision(w),
})

/** Tap one verdict through the coverage seam (`observeProofScript`); the dry-run plant drops the dry-run stage. */
function tapVerdict(w: PilotWorld, index: number, outcome: ProofScriptOutcome): void {
  if (w.plants.has('dry_run_counts_attempt') && outcome.failedStage === PROVE_DRY_RUN_STAGE) {
    const { failedStage: _dropped, ...stageless } = outcome
    return w.binding.observeProofScript(stageless, `ex-${index}`)
  }
  w.binding.observeProofScript(outcome, `ex-${index}`)
}

type VerdictKind = 'kernel_round' | 'dry_run' | 'transport_outage'

/** Record one verdict and check the attempt / tier-0 / finish invariants across it. */
function settleVerdict(
  w: PilotWorld,
  index: number,
  kind: VerdictKind,
  outcome: ProofScriptOutcome,
): void {
  const before = viewLedger(w)
  if (kind === 'kernel_round') {
    w.provesRun += 1
    w.spendUsd += 0.05
    w.elapsedSec += 20
  }
  tapVerdict(w, index, outcome)
  const after = viewLedger(w)
  const key = [...before.attempts.keys()][index]!
  if (kind === 'kernel_round') {
    check(
      after.attempts.get(key) === before.attempts.get(key)! + 1,
      'inv:kernel_round_counts_attempt',
      () => `ex-${index}: attempts ${before.attempts.get(key)} -> ${after.attempts.get(key)}`,
    )
    return
  }
  const id =
    kind === 'dry_run'
      ? 'inv:dry_run_never_drains_tier0'
      : 'inv:transport_outage_never_drains_tier0'
  for (const [k, n] of before.attempts)
    check(
      after.attempts.get(k) === n,
      id,
      () => `${outcome.reasonCode}: attempts ${n} -> ${after.attempts.get(k)}`,
    )
  check(
    after.unattempted >= before.unattempted,
    id,
    () => `tier0Unattempted ${before.unattempted} -> ${after.unattempted}`,
  )
  check(
    !(before.unattempted > 0 && budgetRemains(w)) || after.finish === before.finish,
    'inv:finish_held_while_unattempted',
    () => `${outcome.reasonCode} flipped finish_scan ${before.finish} -> ${after.finish}`,
  )
}

const KERNEL_VERDICTS: readonly Omit<ProofScriptOutcome, 'oracle' | 'round'>[] = [
  { confirmed: false, reasonCode: 'probe_not_2xx' },
  { confirmed: false, reasonCode: 'terminal_oracle_rejected' },
  { confirmed: false, errorClass: 'script_error' },
  { confirmed: true, receiptId: 'stateful-sim-run:ex-0,ex-1' },
]
const kernelVerdict = (choice: number): ProofScriptOutcome => ({
  ...KERNEL_VERDICTS[choice]!,
  oracle: ORACLE,
  round: 1,
})

const socketError = (code: string): Error => Object.assign(new Error(`socket ${code}`), { code })

/** A transient target restart / outage script: the failure of hit `n` (1-based), `null` = the target answers. */
interface TransportScenario {
  readonly name: string
  readonly failure: (hit: number, k: number) => unknown
  readonly abort?: true
  /** The first hit reached the target (it may have acted): resending it violates this invariant. */
  readonly sentOnce?: 'inv:econnreset_never_resent' | 'inv:sent_circuit_never_resent'
  /** Whether a kernel round is reached (the recovery wait outlasted the outage). */
  readonly round: (k: number) => boolean
}
const open = (wire: 'unsent' | 'sent') =>
  new BrokerCircuitOpen(COVERAGE_ORIGIN, 'target restart', wire)
const SCENARIOS: readonly TransportScenario[] = [
  {
    name: 'refused_then_recovered',
    failure: (n, k) => (n <= k ? socketError('ECONNREFUSED') : null),
    round: () => true,
  },
  {
    name: 'restart_outlasts_grace',
    failure: () => socketError('ECONNREFUSED'),
    round: () => false,
  },
  {
    name: 'econnreset_mid_flight',
    failure: () => socketError('ECONNRESET'),
    sentOnce: 'inv:econnreset_never_resent',
    round: () => false,
  },
  {
    name: 'circuit_open_then_half_open',
    failure: (n, k) => (n <= k ? open('unsent') : null),
    round: () => true,
  },
  { name: 'circuit_open_residual', failure: () => open('unsent'), round: () => false },
  {
    name: 'circuit_open_sent',
    failure: () => open('sent'),
    sentOnce: 'inv:sent_circuit_never_resent',
    round: () => false,
  },
  {
    name: 'run_aborted_mid_restart',
    failure: () => socketError('ECONNREFUSED'),
    abort: true,
    round: () => false,
  },
  {
    name: 'quarantine_then_recovered',
    failure: (n, k) =>
      n <= k ? new HostQuarantinedError(COVERAGE_ORIGIN, 'timeouts', true) : null,
    round: () => true,
  },
]

async function proveThroughTransport(w: PilotWorld, ctx: StepContext): Promise<void> {
  const [index, scenario, k] = [
    ctx.draw(TIER0_OBLIGATIONS),
    SCENARIOS[ctx.draw(SCENARIOS.length)]!,
    ctx.draw(3),
  ]
  const signal = scenario.abort ? AbortSignal.abort() : w.runAbort.signal
  let hits = 0
  const send = async (): Promise<'answered'> => {
    hits += 1
    const failure = scenario.failure(hits, k)
    if (failure !== null) throw failure
    return 'answered'
  }
  // Planted: a transport wrapper that misreports a mid-flight reset as a connect refusal (so recovery resends it).
  const wire = !w.plants.has('reset_misread_as_refusal')
    ? send
    : () =>
        send().catch((err: unknown) => {
          throw errorCodeOf(err) === 'ECONNRESET' ? socketError('ECONNREFUSED') : err
        })
  let code: string | null = null
  try {
    await sendThroughOriginRecovery(wire, 'unconnected', signal, w.policy, () => undefined)
  } catch (err) {
    code = errorCodeOf(err) ?? (err instanceof BrokerCircuitOpen ? 'BROKER_CIRCUIT_OPEN' : null)
    if (code === null) throw err
  }
  if (scenario.sentOnce !== undefined) {
    if (scenario.sentOnce === 'inv:econnreset_never_resent') w.stats.econnresets += 1
    check(
      hits === 1,
      scenario.sentOnce,
      () => `${scenario.name}: the exchange went on the wire ${hits} times`,
    )
  }
  check(
    (code === null) === scenario.round(k),
    'inv:recovery_outcome_matches_scenario',
    () => `${scenario.name} k=${k}: ${code ?? 'answered'} after ${hits} hit(s)`,
  )
  if (code === null) {
    if (hits > 1) w.stats.recoveredRestarts += 1
    w.stats.kernelRounds += 1
    return settleVerdict(w, index, 'kernel_round', kernelVerdict(ctx.draw(KERNEL_VERDICTS.length)))
  }
  w.stats.transportOutages += 1
  settleVerdict(w, index, 'transport_outage', {
    ...{ confirmed: false, oracle: ORACLE, round: 1 },
    ...{ errorClass: 'http_error', reasonCode: code },
  })
}

function finishScan(w: PilotWorld): void {
  const decision = finishDecision(w)
  const unattempted = tier0Unattempted(w)
  if (w.prevUnattempted === null || w.since === null || unattempted < w.prevUnattempted)
    w.since = mark(w)
  w.prevUnattempted = unattempted
  if (decision === 'held') w.stats.finishHeld += 1
  else w.stats.finishReleased += 1
}

function pilotModel(
  plants: readonly PilotPlant[],
  stats: PilotStats = zeroStats(),
): StatefulModel<PilotWorld> {
  const planted = new Set(plants)
  return {
    name: `engine-seam-pilot${plants.length === 0 ? '' : `[${plants}]`}`,
    actions: [
      { name: 'lease_batch', run: leaseBatch },
      {
        name: 'prove_dry_run',
        run: (w, ctx) => {
          w.stats.dryRuns += 1
          const reasonCode = ctx.draw(2) === 0 ? 'dry_run_contract_gaps' : 'dry_run_ready'
          settleVerdict(w, ctx.draw(TIER0_OBLIGATIONS), 'dry_run', {
            ...{ confirmed: false, oracle: ORACLE, round: 1 },
            ...{ failedStage: PROVE_DRY_RUN_STAGE, reasonCode },
          })
        },
      },
      { name: 'prove_through_transport', run: proveThroughTransport },
      {
        name: 'prove_kernel_round',
        run: (w, ctx) => {
          w.stats.kernelRounds += 1
          const index = ctx.draw(TIER0_OBLIGATIONS)
          settleVerdict(w, index, 'kernel_round', kernelVerdict(ctx.draw(KERNEL_VERDICTS.length)))
        },
      },
      { name: 'finish_scan', run: finishScan },
      {
        name: 'idle_runway',
        run: (w, ctx) => {
          w.elapsedSec += 1 + ctx.draw(60)
          w.spendUsd += ctx.draw(4) * 0.01
        },
      },
    ],
    setup: () => setupWorld(planted, stats),
    teardown: w => {
      w.runAbort.abort()
      w.quiesce.disposeRun(w.runKey)
      w.binding.dispose()
    },
    invariants: w => {
      for (const [origin, holders] of w.holders)
        check(
          holders.size === 0,
          'inv:lease_state_drained',
          () => `${origin}: [${[...holders]}] still hold after the batch`,
        )
      for (const [origin, live] of w.siblingsLive)
        check(
          live === 0,
          'inv:lease_state_drained',
          () => `${origin}: ${live} sibling mutation(s) still live`,
        )
    },
  }
}

const SEARCH = { seed: 0x5eed_c0de_2026n, trials: 160, stepsPerTrial: 12 } as const

describe('stateful sim: engine-seam pilot over real lease / recovery / ledger / runway code', () => {
  it('holds every hard invariant across >= 150 randomized concurrent multi-step trials in < 3s', async () => {
    const stats = zeroStats()
    const started = performance.now()
    const report = await runStatefulSim(pilotModel([], stats), { ...SEARCH, replay: null })
    const elapsedMs = performance.now() - started
    assert.equal(report.kind, 'passed', report.kind === 'failed' ? report.rendered : '')
    assert.ok(report.trials >= 150, `${report.trials} trials`)
    assert.ok(elapsedMs < 3000, `search took ${Math.round(elapsedMs)}ms`)
    for (const [branch, hits] of Object.entries(stats))
      assert.ok(hits > 0, `search never exercised ${branch}`)
  })

  it('honors KOVO_SIM_REPLAY: a pasted token replays exactly that trace', async () => {
    const token = encodeReplayToken({
      seed: 7n,
      steps: [{ actionId: 1, choices: [0, 2], schedulePicks: [] }],
    })
    const prior = process.env.KOVO_SIM_REPLAY
    process.env.KOVO_SIM_REPLAY = token
    try {
      const report = await runStatefulSim(pilotModel(['dry_run_counts_attempt']), {
        ...SEARCH,
        trials: 0,
      })
      assert.equal(report.kind, 'failed')
      assert.equal(report.kind === 'failed' && report.origin.id, 'inv:dry_run_never_drains_tier0')
    } finally {
      if (prior === undefined) delete process.env.KOVO_SIM_REPLAY
      else process.env.KOVO_SIM_REPLAY = prior
    }
  })
})

describe('stateful sim: planted bugs are caught, shrunk and replayed', () => {
  it('a dry run that counts an attempt is caught, shrinks to <= 3 steps and replays from its token', async () => {
    const report = await runStatefulSim(pilotModel(['dry_run_counts_attempt']), {
      ...SEARCH,
      replay: null,
    })
    assert.equal(report.kind, 'failed')
    if (report.kind !== 'failed') return
    assert.equal(report.origin.id, 'inv:dry_run_never_drains_tier0', report.rendered)
    assert.ok(report.trace.steps.length <= 3, report.rendered)
    assert.match(report.token, /^ksim1_[A-Za-z0-9_-]+$/)
    assert.deepEqual(decodeReplayToken(report.token), report.trace)
    for (let run = 0; run < 2; run += 1) {
      const replayed: SimReport = await runStatefulSim(pilotModel(['dry_run_counts_attempt']), {
        ...SEARCH,
        replay: report.token,
      })
      assert.equal(replayed.kind, 'failed')
      assert.deepEqual(replayed.kind === 'failed' && replayed.origin, report.origin)
    }
    const clean = await runStatefulSim(pilotModel([]), { ...SEARCH, replay: report.token })
    assert.equal(clean.kind, 'passed', 'the shrunk trace passes once the bug is removed')
    const again = await runStatefulSim(pilotModel(['dry_run_counts_attempt']), {
      ...SEARCH,
      replay: null,
    })
    assert.equal(
      again.kind === 'failed' && again.token,
      report.token,
      'search + shrink are deterministic',
    )
  })

  it('a mid-flight reset misread as a connect refusal is resent and caught as inv:econnreset_never_resent', async () => {
    const report = await runStatefulSim(pilotModel(['reset_misread_as_refusal']), {
      ...SEARCH,
      replay: null,
    })
    assert.equal(report.kind, 'failed')
    if (report.kind !== 'failed') return
    assert.equal(report.origin.id, 'inv:econnreset_never_resent', report.rendered)
    assert.equal(report.trace.steps.length, 1, report.rendered)
  })

  it('two workers coalesced onto a shared default owner overlap and shrink to a minimal concurrent trace', async () => {
    const report = await runStatefulSim(pilotModel(['shared_default_owner']), {
      ...SEARCH,
      replay: null,
    })
    assert.equal(report.kind, 'failed')
    if (report.kind !== 'failed') return
    assert.equal(report.origin.id, 'inv:no_overlapping_origin_lease', report.rendered)
    assert.equal(report.trace.steps.length, 1, report.rendered)
    const [batch] = report.trace.steps
    assert.equal(batch!.actionId, 0, 'the minimal trace is one concurrent lease batch')
    assert.deepEqual(batch!.choices.slice(0, 1), [0], 'of the minimum two workers')
    const replay = await runStatefulSim(pilotModel(['shared_default_owner']), {
      ...SEARCH,
      replay: report.token,
    })
    assert.deepEqual(replay.kind === 'failed' && replay.origin, report.origin)
  })
})

describe('stateful sim: replay tokens and confirmation replay', () => {
  const trace = {
    seed: 0xffff_ffff_ffff_ffffn,
    steps: [
      { actionId: 3, choices: [0, 1, 0xffff_ffff, 128], schedulePicks: [2, 0] },
      { actionId: 0, choices: [], schedulePicks: [] },
    ],
  }

  it('round-trips a ksim1 token exactly', () => {
    const token = encodeReplayToken(trace)
    assert.match(token, /^ksim1_[A-Za-z0-9_-]+$/)
    assert.deepEqual(decodeReplayToken(token), trace)
  })

  it('rejects corrupted, truncated and malformed tokens fail-closed', () => {
    const token = encodeReplayToken(trace)
    const payload = token.slice('ksim1_'.length)
    const flipped = payload[10] === 'A' ? 'B' : 'A'
    const bad = [
      token.replace('ksim1_', 'ksim2_'),
      `ksim1_${payload.slice(0, 10)}${flipped}${payload.slice(11)}`,
      token.slice(0, -3),
      `ksim1_${payload.slice(0, 12)}`,
      `${token}=`,
      `ksim1_${payload.slice(0, 5)}+${payload.slice(6)}`,
      'ksim1_',
    ]
    for (const candidate of bad)
      assert.throws(() => decodeReplayToken(candidate), ReplayTokenError, candidate)
    // Structural defects behind a freshly valid CRC-32C are still refused (magic, version, trailing bytes).
    const reCrc = (mutate: (body: Buffer) => Buffer): string => {
      const bytes = mutate(Buffer.from(payload, 'base64url').subarray(0, -4))
      const crc = Buffer.alloc(4)
      crc.writeUInt32BE(crc32c(bytes))
      return `ksim1_${Buffer.concat([bytes, crc]).toString('base64url')}`
    }
    assert.equal(decodeReplayToken(reCrc(b => b)).steps.length, 2)
    for (const [defect, mutate] of [
      ['magic', (b: Buffer) => Buffer.concat([Buffer.from('X'), b.subarray(1)])],
      [
        'version',
        (b: Buffer) => Buffer.concat([b.subarray(0, 4), Buffer.from([2]), b.subarray(5)]),
      ],
      ['trailing', (b: Buffer) => Buffer.concat([b, Buffer.from([0])])],
    ] as const)
      assert.throws(
        () => decodeReplayToken(reCrc(mutate)),
        new RegExp(defect === 'magic' ? 'magic' : defect),
      )
  })

  it('confirmation replay flags a failure that does not reproduce on a fresh world as FlakyFailure', async () => {
    let executions = 0
    const flaky: StatefulModel<null> = {
      name: 'flaky',
      actions: [
        {
          name: 'fails_once',
          run: () => {
            executions += 1
            if (executions === 1)
              throw new InvariantFailure('inv:only_first_time', 'first execution only')
          },
        },
      ],
      setup: () => null,
      teardown: () => undefined,
      invariants: () => undefined,
    }
    await assert.rejects(
      runStatefulSim(flaky, { seed: 1n, trials: 1, stepsPerTrial: 1, replay: null }),
      FlakyFailure,
    )
    let flips = 0
    const flipping: StatefulModel<null> = {
      ...flaky,
      actions: [
        {
          name: 'flips',
          run: () => void check(false, `inv:flip_${flips++}`, () => 'identity flips'),
        },
      ],
    }
    await assert.rejects(
      runStatefulSim(flipping, { seed: 1n, trials: 1, stepsPerTrial: 1, replay: null }),
      (err: unknown) => err instanceof FlakyFailure && err.replayed?.id === 'inv:flip_1',
    )
  })
})
