/**
 * Speculative (pipelined) merge-train batches for `runQueuedBatch()` in scripts/merge-batch.mjs (GitHub merge
 * queue / Zuul style, depth 2: at most the head candidate and one speculative candidate are in flight;
 * merge-train-pipeline-depth.mts `TRAIN_PIPELINE_DEPTH` names it for readers outside the consumer).
 *
 * From head batch N's first gate on its candidate C_N = <base> + N (the first full-group gate of N's merge-batch pass)
 * until N's whole pass settles (gate, post-gate checks, landing; a red head gate stops it), tickets that become
 * claimable are claimed as batch N+1, and C_{N+1} = C_N + N+1 gates in parallel through the same gate placement as
 * the head (remote / sharded pool picks; the merge-gate leases held by N's gate steer it
 * to another node, so the pipeline depth comes from the available gate nodes, not from a count).
 *
 * Landing stays strictly ordered and CAS-guarded:
 *   - N runs its normal merge-batch pass (R3-05 kernel review, MAIN_RED classifier, bisect, CAS fast-forward,
 *     push) exactly as a non-speculative cycle.
 *   - N+1 becomes the next head ONLY when <base> is exactly C_N afterwards and `main-red.lock` is absent. Its own
 *     normal merge-batch pass (R3-05 + MAIN_RED again, CAS fast-forward from C_N) reuses the speculative verdict
 *     only for a gate on exactly base C_N with the identical tree; any other gate (base moved, group changed,
 *     bisect half, unavailable speculative gate) runs fresh.
 *   - Otherwise the speculative result is discarded and N+1's claims are released without charging an attempt
 *     (not its fault): they re-gate on the actual <base> as the next head (of this cycle, see below).
 *   - Timing re-gate keep: a head that did not land because its gate failed on timing evidence only (every head row
 *     re-queued and its gate log `timingOnlyGateLog`, merge-train-head-refusal.mts) while main stayed where the head
 *     gated keeps a PASSED candidate: `SPECULATIVE_KEEP reason=head_timing_regate gate=<k> on=<C_N> tip=<sha>`. The
 *     head's exact tickets are re-claimed and re-gated at once (the candidate's claims stay attached) and the kept
 *     verdict is reused exactly as above when the re-gated head lands C_N; any other end discards it as above. A kept
 *     candidate is kept once: the head's own re-gate bounds it.
 *
 * Pipeline across heads: a head pass that leaves no reusable speculation (none gated, or discarded) claims the next
 * head in the same cycle (`PIPELINE_CONTINUE gate=<k> on=<main> branches=...`) instead of ending it; a red main, a dry
 * run, a re-queued ticket or a branch already gated in this cycle (`PIPELINE_END reason=branch_in_cycle:<b>`) ends it.
 * A waiting operator `--fast-lane` (merge-train-fast-lane-wait.mts) ends it too, at every claim point that starts a gate
 * (`SPECULATIVE_YIELD_FAST_LANE`, `PIPELINE_END reason=fast_lane_wait`). A candidate already gated on the main its head
 * just landed still lands first when its gate passes; any other verdict is `SPECULATIVE_DISCARD reason=fast_lane_wait`.
 * Merge-train code that changed since this process loaded it (merge-train-code-freshness.mts) also ends it, at the next
 * claim (`SPECULATIVE_YIELD_CODE_STALE`, `PIPELINE_END reason=code_stale`): a busy queue once kept one pipeline, and the
 * replaced code, going for over 20 minutes after a train fix landed (2026-12-27).
 * A head that did not land gets no timing re-gate while a fast lane waits: its passed candidate is discarded as usual.
 * A candidate gate's post-gate checks start beside it (merge-batch-spec-checks.mts) and ride its reused verdict.
 * Dropped candidate: once nothing can read a candidate's verdict, `Speculation.dropped` aborts and both its gate and its
 * checks are cancelled, wherever they are (member plans, placement wait, shards, a cross-host retry). The train then
 * waits only until their processes and leases are gone (`drain`), seconds instead of the rest of the gate: on 2026-12-29 a
 * discarded gate held the next claim for 3.5 minutes. The cancelled gate is no verdict: no row, flake, node-health
 * strike, timing or pass-rate sample comes from it. It is dropped by
 *   - every `SPECULATIVE_DISCARD` (head not landed, base mismatch, red main, dry run, red head at a top-up, head error,
 *     and `head_refused`: a landing check failed on the head's tip, so the candidate stacked on it goes at once);
 *   - a pass whose first gate is not its own candidate's base and tree, or that ended without one (`dropUnused`);
 *   - the critical lane, once its first gate is not on the stacked base, and at the end of its pass.
 * A candidate whose own landing lane fails has its gate cancelled too (`gateEnd`), but keeps its claims and that failure:
 * it is discarded unblamed if its head does not land, and settled on the failure when it is the head.
 * Still awaited to its end, because its verdict is read: a candidate gated on the main its head just landed while a fast
 * lane waits, and one whose head may re-gate on timing evidence (`SPECULATIVE_KEEP`, no fast lane waiting).
 *
 * Top-up of a red head's retest (merge-batch-top-up.mts): once a red head's culprits are named, the waiting tickets
 * join the re-gate of its other members, up to the batch size: `TOP_UP gate=<k> kept=<branches>
 * joined=<branches>`. They settle with the head's own claims. A candidate already stacked on the red tip can never be
 * reused, so its tickets are released first (`SPECULATIVE_DISCARD reason=head_gate_red`) and may join too. A waiting fast
 * lane never stops it: the retest runs either way, and yielding left ready tickets a whole cycle behind (2026-12-26).
 *
 * Log lines (stderr): `SPECULATIVE gate=<k> on=<C_N sha> ...`, `SPECULATIVE_REUSE gate=<k> on=<sha> ...`,
 * `SPECULATIVE_DISCARD reason=<why> gate=<k> on=<sha> ...`, `SPECULATE_FAILED reason=<json> gate=<k> on=<sha>` (a
 * speculation that threw, e.g. queue lock busy / tip build failure: its claims are released, the head pass goes on).
 *
 * Critical lane (merge-train-critical-lane.mts): a head pass without a critical ticket runs the lane from its first
 * gate until it settles; an EMERGENCY critical ticket (merge-train-critical-scope.mts: main-red only) is then gated
 * STACKED on the head's candidate (the same candidate gate as
 * a speculative batch, `CRITICAL_LANE stacked on=<C_N> tip=<sha>`), never claimed into a speculative batch, and its
 * own pass lands it right after the head: `CRITICAL_LANE reuse ...` for the exact base + tree verdict, else
 * `CRITICAL_LANE regate reason=<why> on=<C_N> main=<sha>` (one solo gate on the actual main).
 *
 * Expected-value speculation (c89 M3, `SpeculationDecision`): no hold, no static lane freeze. Claimable tickets gate
 * speculatively as soon as they overflow the next batch (or one is critical), strictly while
 * P(pass) * gain > P(fail) * rework. The speculative candidate is reused only when the head batch passes its gate first try: P(pass) is the measured share of recent batches that did
 * (merge-train-batch-size.mts `batchPassRate` over the queue's rolling window; no batch in the window: speculate).
 * A pass lands the next batch one gate sooner (gain = 1 gate run); a red head discards the speculative gate beside its
 * own bisect / solo fan-out (rework = 1 gate run):
 * `SPECULATIVE_HALT reason=expected_value p=<P> samples=<batches> gain=<g> rework=<r> gate=<k> on=<sha>` (logged
 * once per distinct line). Halted tickets stay queued and gate as the next cycle's head; polling goes on, so a critical
 * ticket arriving later in the same head gate still stacks. An `unverified` head (its pre-enqueue check reached no
 * verdict; it gates solo, merge-train-batch-size.mts `isolateUnverified`) is speculated on like any head, and a red
 * unverified head discards its candidate as any red head does. So is a head
 * re-armed after two gate failures in a row (it gates solo too): most re-armed heads pass their next gate, while holding
 * the queue behind them cost each waiting ticket a whole gate.
 *
 * Waiting tickets that fit the next batch: while ONE head claim made now would take every waiting ticket
 * (merge-train-queue.mjs `fitsNextBatch`: the claim's own composition and size), none gates beside the head's
 * running gate (`SPECULATIVE_DEFER reason=fits_next_batch`). Two gates on the same nodes slow each other: overlapping
 * gates took 243 s at the median, lone ones 162 s (237 s and 167 s paired by hour), and 24 of 204 against 9 of 320 hit a
 * test timeout over 55 s (36 h to 2026-12-29); a red head throws the second gate away. Once the head's gate settled green
 * they gate together, with whatever is waiting by then; behind a red one they join its retest or gate as the next head
 * (a red head that lowers the pass rate may leave an overflow for the batch after). A ticket one claim would leave
 * behind (over the size, one that gates alone) or a critical one ends the wait at
 * once.
 *
 * Critical (P0) waves: behind a head that already holds critical tickets (the critical lane runs only beside a head
 * without one), or for a non-emergency critical ticket (train tooling, operator merge-infra: it never preempts a
 * healthy mid-flight speculative gate; it chains onto this speculation, or the next one once a speculative gate is in
 * flight, LAST-DATA-BACKED-FRUITS: a), a claimable critical ticket is the speculative batch WITHOUT the expected-value check, as the lane
 * itself would stack it: `SPECULATIVE_CRITICAL_WAVE gate=<k> on=<C_N sha> branches=...`, then the usual
 * `SPECULATIVE gate=<k>` candidate gate on exactly C_N. Its landing rules are the speculative ones above (exact base +
 * tree reuse with zero re-gate, else discard + re-gate on the actual base; R3-05 and MAIN_RED run in its own pass). A
 * raced claim that also took non-critical tickets rides the wave only when expected value allows it, else it is
 * released for the next cycle: `SPECULATIVE_DISCARD reason=critical_wave_raced:<branches>`.
 *
 * Placement guard: a speculation waits while an in-flight sharded gate of this process (`observeShardedGate`) is still
 * resolving its lane or placing its start shard nodes (`SPECULATIVE_DEFER reason=gate_lane_resolving|gate_placing
 * gate=<k> on=<sha>`): the gate in flight takes its nodes first, and a speculation's synchronous tip build never stalls
 * this process's event loop under that gate's async placement probe (a stall past the probe's ssh timeout reads every
 * remote as offline). Once placed, any lane (full included) overlaps while the pool has room.
 */
import { existsSync, readFileSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'
import type { CodeFreshness } from './merge-train-code-freshness.mts'
import type { BatchPassRate } from './merge-train-batch-size.mts'
import { entryPriority } from './merge-train-priority.mts'
import type { CriticalScope } from './merge-train-critical-scope.mts'
import type { ClaimWindow } from './merge-batch-landing-timing.mts'
import { handOver, type StartedChecks } from './merge-batch-spec-checks.mts'
import { timingOnlyGateLog } from './merge-train-head-refusal.mts'
import { assertNever } from './merge-infra-verdict.mts'
import type {
  TipSelection,
  ShardedGateRequest,
  ShardLane,
  ShardNode,
  ShardPlacement,
} from './remote-sharded-gate.mts'
import {
  criticalLaneFaultRecord,
  runCriticalLane,
  type CriticalGate,
  type CriticalLaneEnd,
  type CriticalLaneRecord,
} from './merge-train-critical-lane.mts'
import type { GatePriorityLane } from './gate-priority-lane.mts'
import type { ShardRequest } from './merge-batch-shard-request.mts'
import { fastLaneWaitBeside } from './merge-train-fast-lane-wait.mts'
import { claimOpts, mayTopUp, type TopUp } from './merge-batch-top-up.mts'
import { combine } from './merge-train-speculative-combine.mts'
import { memberUnionRequest, type SelectMember } from './merge-train-speculative-member-union.mts'

/** Queue poll interval while a head pass runs (a tunable; speculation never waits past the head settling). */
export const SPECULATE_POLL_MS = 1000

/**
 * The consumer's speculation poll interval: `KOVO_SPECULATE_POLL_MS` (a positive integer; test rigs shorten it)
 * else SPECULATE_POLL_MS. A set-but-malformed value throws rather than silently running at the default.
 */
export function speculatePollMsFromEnv(env: NodeJS.ProcessEnv): number {
  const raw = env.KOVO_SPECULATE_POLL_MS
  if (raw === undefined || raw === '') return SPECULATE_POLL_MS
  if (!/^[1-9][0-9]*$/.test(raw)) {
    throw new Error(
      `KOVO_SPECULATE_POLL_MS must be a positive integer (ms), got ${JSON.stringify(raw)}`,
    )
  }
  return Number(raw)
}

/**
 * One in-flight sharded gate: `resolving` until its `worker-gate.sh --print-plan` selection returns, and `placing`
 * from a fast-suite selection until its start placement (`placeNodes`) settles.
 */
type ShardLoad = { resolving: boolean; placing: boolean }
/** In-flight sharded merge gates of this process (`observeShardedGate`); an entry leaves when its gate settles. */
const shardLoads = new Set<ShardLoad>()

/**
 * The sharded gate transport, observed: every in-flight sharded gate (head, reused speculative, stacked critical,
 * bisect) registers its lane and its start placement for the speculative overlap guard. Both come from the gate's own
 * seams (`deps.selectFiles`, its ONE lane decision, and `deps.placeNodes`); nothing else about the gate changes.
 */
export function observeShardedGate<
  D extends {
    selectFiles(req: ShardedGateRequest): Promise<TipSelection>
    placeNodes(
      lane: ShardLane,
      maxShards: number,
      held: readonly ShardNode[],
    ): Promise<ShardPlacement>
  },
  R,
>(
  run: (req: ShardedGateRequest, deps: D) => Promise<R>,
  makeDeps: (req: ShardedGateRequest) => D,
): (req: ShardedGateRequest) => Promise<R> {
  return async req => {
    const load: ShardLoad = { resolving: true, placing: false }
    shardLoads.add(load)
    const deps = makeDeps(req)
    const selectFiles = async (r: ShardedGateRequest) => {
      const selection = await deps.selectFiles(r)
      load.resolving = false
      load.placing = selection.kind !== 'fallback' // the gate places its shard nodes next
      return selection
    }
    const placeNodes = async (lane: ShardLane, maxShards: number, held: readonly ShardNode[]) => {
      try {
        return await deps.placeNodes(lane, maxShards, held)
      } finally {
        load.placing = false
      }
    }
    try {
      return await run(req, { ...deps, selectFiles, placeNodes })
    } finally {
      shardLoads.delete(load)
    }
  }
}

/** Why no speculative gate may start yet (null: every in-flight sharded gate of this process has placed). */
function placementBlocker(): 'gate_lane_resolving' | 'gate_placing' | null {
  const loads = [...shardLoads]
  if (loads.some(l => l.resolving)) return 'gate_lane_resolving'
  return loads.some(l => l.placing) ? 'gate_placing' : null
}

/** Gate runs a speculative verdict saves when the head lands (the next batch's gate already ran beside it). */
const SPECULATION_GAIN = 1
/** Gate runs a red head wastes on the speculative candidate (discarded beside the head's bisect / solo fan-out). */
const SPECULATION_REWORK = 1

/** The expected-value speculation decision for one head batch. */
type ExpectedValueDecision = {
  readonly kind: 'speculate' | 'halt'
  /** P(head batch passes first try): `BatchPassRate.p`, 1 when no recent batch was sampled. */
  readonly p: number
  readonly samples: number
  readonly gain: number
  readonly rework: number
}
/**
 * A critical (P0) wave: a claimable critical ticket behind a critical head gates stacked on the head's candidate
 * whatever P(pass) is: the critical-lane rule (merge-train-critical-lane.mts) that a critical ticket never waits behind
 * a running batch to START gating, which the lane itself cannot apply to a head that already holds critical tickets.
 */
type CriticalWaveDecision = { readonly kind: 'critical_wave' }
/** Whether batch k+1 gates speculatively now (closed: `kind` is exhaustively switched). */
type SpeculationDecision = CriticalWaveDecision | ExpectedValueDecision
const CRITICAL_WAVE: CriticalWaveDecision = { kind: 'critical_wave' }

function decideSpeculation(rate: BatchPassRate): ExpectedValueDecision {
  const p = rate.p ?? 1
  const kind = p * SPECULATION_GAIN > (1 - p) * SPECULATION_REWORK ? 'speculate' : 'halt'
  return { kind, p, samples: rate.samples, gain: SPECULATION_GAIN, rework: SPECULATION_REWORK }
}

export interface QueueClaim {
  readonly branch: string
  readonly sha: string
  readonly opusReviewSha?: unknown
  readonly priority?: unknown
  /** A drum batch's lead (merge-train-queue.mjs `dequeueReadyBatch`); merge-batch ejects its riders first. */
  readonly drumLead?: unknown
}
export interface QueueOpts {
  readonly file?: string
  /** Probed solo fan-out slot count bounding the batch ceiling (merge-train-batch-size.mts). */
  readonly soloSlots?: number
  /** Critical lane claim: only `critical` tickets of this scope (merge-train-critical-scope.mts), at most `max`. */
  readonly criticalOnly?: CriticalScope
  readonly max?: number
  /** Claim only admitted tickets (merge-train-queue.mjs `admit`): a timing re-gate re-claims exactly its head. */
  readonly admit?: (e: QueueClaim) => boolean
  /** Claim tickets that re-gate with these claims of a red batch (merge-batch-top-up.mts), within the batch size. */
  readonly joins?: readonly QueueClaim[]
}
export interface GateRequest {
  readonly baseSha: string
  readonly tipSha: string
  readonly label: string
  readonly hint: string
  readonly branches: readonly string[]
  readonly host?: string
  /** GATE-CPU-PRIORITY lane (gate-priority-lane.mts): the head pass gates `landing`, a candidate `speculative(_critical)`. */
  readonly priorityLane: GatePriorityLane
  /**
   * The gate's selection (merge-batch-shard-request.mts): a speculative candidate gates its own default selection, a
   * regate its `select_base` / `full`, a purely additive parity-pin closer batch its routed parity suites (`residual`).
   */
  readonly shardRequest: ShardRequest
  /**
   * The gate child runs (merge-batch-default-gate.mts): the tip's checks start beside it, unless `begun` hands over those
   * of its earlier gate (merge-batch-spec-checks.mts `handOver`).
   */
  readonly onStarted?: (begun?: StartedChecks) => void
  /**
   * Aborted once nothing can use the verdict, and the gate ends: the train dropped this candidate (its tip checks end
   * too), or a landing lane failed on the tip (merge-batch-spec-checks.mts `gateEnd`).
   */
  readonly dropped?: AbortSignal
}
export interface GateResult {
  readonly ok?: boolean
  readonly unavailable?: boolean
  /** The gate's exit; INFRA_FAULT_EXIT: no machine took it, or its machine was lost. */
  readonly rc?: number
  readonly host?: string
  readonly logPath?: string
  readonly note?: string
  /** Set by a reused speculative verdict: land this exact gated commit (same base + tree). */
  readonly gatedTip?: string
  /** The gated tip's post-gate checks started beside this gate (merge-batch-spec-checks.mts withSpecChecks). */
  readonly checks?: StartedChecks
  /** No verdict of its own (`unavailable`): `checks` hold a lane that failed on the tip, which the landing settles. */
  readonly refused?: boolean
}
export type Gate = (req: GateRequest) => Promise<GateResult>
/** A stacked candidate's gate: its tip checks review each member's own step. */
export type CandidateGate = (
  req: GateRequest & { readonly members: readonly TipBranch[] },
) => Promise<GateResult>
export interface BatchRow {
  readonly branch: string
  readonly status: string
  /** The gate log of a failed row (merge-batch.mjs `row`). */
  readonly logPath?: string
}
export interface BatchSummary {
  readonly base: string
  readonly baseSha: string
  readonly gateCalls: number
  readonly landings: number
  readonly elapsedMs: number
  readonly results: readonly BatchRow[]
  readonly merged: readonly string[]
  readonly failed: readonly string[]
  readonly dryRun?: boolean
}
export interface Settled {
  readonly landed: readonly string[]
  readonly requeued: readonly string[]
  readonly failed: readonly string[]
  readonly stale: readonly string[]
}
interface TipBranch {
  readonly name: string
  readonly sha: string
}
type BuiltCandidate = { readonly tip: string; readonly included: readonly TipBranch[] }
export interface SpeculativeIo {
  readonly runMergeBatch: (
    opts: Record<string, unknown>,
    deps: Record<string, unknown>,
  ) => Promise<BatchSummary>
  /** The speculative candidate's gate: the same placement as the head pass's default gate. */
  readonly gate: CandidateGate
  /** A speculative batch member's own selection (merge-train-speculative-member-union.mts `memberSelector`). */
  readonly selectMember: SelectMember
  readonly buildTip: (
    repo: string,
    baseSha: string,
    branches: readonly TipBranch[],
    /** Ends a review the composition waits for; it then rejects. */
    stop: AbortSignal,
  ) => BuiltCandidate | Promise<BuiltCandidate>
  readonly revParse: (repo: string, ref: string) => string
  readonly treeOf: (repo: string, sha: string) => string
  readonly queue: {
    readonly dequeueReadyBatch: (o: QueueOpts) => QueueClaim[]
    /** The tickets a claim could take now (queued, or in flight under a dead consumer). */
    readonly claimableTickets: (file?: string) => readonly { readonly sha: string }[]
    /** Would one head claim made now take every waiting ticket (merge-train-queue.mjs)? Claims nothing. */
    readonly fitsNextBatch: (o: QueueOpts) => boolean
    /** A claimable `critical` ticket of `scope` (`emergency`: allowed to preempt a speculative gate)? */
    readonly criticalClaimable: (file: string | undefined, scope: CriticalScope) => boolean
    /** How often recent batches passed (merge-train-batch-size.mts `batchPassRate`). */
    readonly batchPassRate: (file?: string) => BatchPassRate
    readonly releaseClaims: (claims: readonly QueueClaim[], o: QueueOpts) => unknown
    readonly applyBatchResults: (
      claims: readonly QueueClaim[],
      results: readonly BatchRow[],
      o: QueueOpts & { readonly mainSha: string },
    ) => Settled
  }
  readonly redLockPath: string
  /** Did merge-train code change since this process loaded it (merge-train-code-freshness.mts)? */
  readonly codeFreshness: CodeFreshness
  /** Persist the last critical-lane run (`--status` CRITICAL_LANE lines). */
  readonly recordCriticalLane: (rec: CriticalLaneRecord) => void
  /** Queue poll interval while a head gate runs (merge-batch.mjs: speculatePollMsFromEnv). */
  readonly pollMs: number
  readonly sleep?: (ms: number) => Promise<unknown>
  readonly log?: (line: string) => void
}

interface Speculation {
  readonly k: number
  readonly claims: readonly QueueClaim[]
  readonly onSha: string
  readonly tip: string
  readonly tree: string
  readonly result: Promise<GateResult> | null
  /** Its gate's start and settle (any verdict) times: its pass's LANDING_TIMING `spec_gate` / `pipeline_wait`. */
  readonly clock: SpecGateClock
  /** Aborted when its verdict can no longer be used (`GateRequest.dropped`). */
  readonly dropped: AbortController
}
/** One candidate's composition: it may wait for a review (merge-batch-member-reviews.mts `withoutUnreviewed`). */
interface Compose {
  /** The commit it composes on; null before it starts. */
  onSha: string | null
  /** Ends that review once nothing can use the candidate; without effect on one that is built. */
  readonly stop: AbortController
}
const newCompose = (): Compose => ({ onSha: null, stop: new AbortController() })
/** A started speculation. */
interface Pending {
  readonly compose: Compose
  readonly outcome: Promise<SpecOutcome>
}
const settledAs = (spec: Speculation | null): Pending => ({
  compose: newCompose(),
  outcome: Promise.resolve({ ok: true, spec }),
})
/** A speculative / stacked gate's clock (`settledAt` is set once its verdict settles, any verdict). */
type SpecGateClock = { readonly startedAt: number | null; settledAt: number | null }
/** LANDING_TIMING claim window of a pass reusing `spec` (null: none gated) once the batches ahead settled. */
const claimWindowOf = (spec: Speculation | null, headSettledAt: number): ClaimWindow => ({
  kind: 'speculative',
  gateStartedAt: spec?.clock.startedAt ?? null,
  gateSettledAt: spec?.clock.settledAt ?? null,
  headSettledAt,
})
type SpecOutcome =
  | { readonly ok: true; readonly spec: Speculation | null }
  | { readonly ok: false; readonly k: number; readonly onSha: string; readonly error: unknown }

/**
 * Where a dependent gate (speculative batch, stacked critical ticket) builds: on the head's candidate `tip` while
 * its gate is `running` or `passed`; once that gate settled anything but a PASS (`red`), never on `tip` again: on
 * `green`, the base the head gated on (the last green tip). `gate` is set from the head gate's own settled verdict.
 */
interface StackBase {
  readonly tip: string
  readonly green: string
  gate: 'running' | 'passed' | 'red'
}
/** The commit a dependent gate starts on now (logs `STACK_REBASE` when the candidate is known red). */
const stackOn = (b: StackBase, gate: string, log: (line: string) => void): string => {
  if (b.gate !== 'red') return b.tip
  log(`STACK_REBASE reason=candidate_red ${gate} red=${b.tip} on=${b.green}`)
  return b.green
}
/** A speculation that gated nothing (released / discarded, or every branch already in its base). */
const unbuilt = (k: number, claims: readonly QueueClaim[], onSha: string): Speculation => {
  const clock: SpecGateClock = { startedAt: null, settledAt: null }
  return {
    ...{ k, claims, onSha, tip: '', tree: '', result: null, clock },
    dropped: new AbortController(),
  }
}
const short = (sha: string) => sha.slice(0, 12)
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))
const labelFor = (branches: readonly string[]) =>
  `merge-batch-spec-${branches.length}-${branches[0].replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 60)}`

/** Per-head-pass batch options, pinned to the exact claimed SHAs (as the rolling train always did). */
function passOpts(o: Record<string, unknown>, claims: readonly QueueClaim[]) {
  return {
    ...o,
    ...claimOpts(claims),
    /** A drum batch's leads: merge-batch composes them first and ejects their piggybacked riders on a red gate. */
    drumLeads: claims.filter(c => c.drumLead === true).map(c => c.branch),
  }
}

/**
 * Claim every ready ticket, run head passes back to back, and speculate the next batch from each head's first
 * full gate until that head settled. Returns ONE merge-batch summary (rows of every settled pass; `queue.dequeued` counts only
 * settled claims, released speculative claims go back to the queue) plus `speculative` telemetry.
 */
export async function runSpeculativeBatches(
  o: Record<string, unknown> & { readonly repo: string; readonly base: string },
  deps: Record<string, unknown>,
  queueOpts: QueueOpts,
  io: SpeculativeIo,
) {
  const log = io.log ?? ((line: string) => process.stderr.write(`${line}\n`))
  const sleep = io.sleep ?? ((ms: number) => delay(ms, undefined, { ref: false }))
  const pollMs = io.pollMs
  const seen = new Set<string>()
  const claimable = () => io.queue.claimableTickets(queueOpts.file)
  const passes: { s: BatchSummary; claims: readonly QueueClaim[]; settled: Settled }[] = []

  /** An operator `--fast-lane` waits on the consumer flock: start no further gate in this cycle (logs `line`). */
  const fastLaneWaits = (line: string): boolean => {
    const w = fastLaneWaitBeside(io.redLockPath)
    if (w) log(`${line} pid=${w.pid} fast_lane=${w.branches.join(',')}`)
    return w !== null
  }

  /** This process runs merge-train code that main has replaced: claim nothing more, the restarted consumer does. */
  const codeStale = (line: string): boolean => {
    const v = io.codeFreshness.check()
    if (v.stale) log(`${line} old=${v.old} new=${v.new}`)
    return v.stale
  }

  const discard = (spec: Speculation, why: string) => {
    spec.dropped.abort()
    io.queue.releaseClaims(spec.claims, queueOpts)
    const names = spec.claims.map(c => c.branch).join(',')
    log(`SPECULATIVE_DISCARD reason=${why} gate=${spec.k} on=${spec.onSha} branches=${names}`)
  }

  /**
   * Poll for batch k until `until` (head `head`'s whole pass) settles; build + gate C_k on `onSha`. A tip whose head
   * gate went red stops it (`head_gate_red`): the head bisects / fans out, so a stacked candidate would only re-gate.
   */
  async function speculate(
    k: number,
    on: StackBase,
    until: Promise<unknown>,
    head: readonly QueueClaim[],
    compose: Compose,
  ) {
    const onSha = on.tip
    let done = false
    const ended = until.then(
      () => (done = true),
      () => (done = true),
    )
    const halted = () =>
      done
        ? 'head_settled'
        : on.gate === 'red'
          ? 'head_gate_red'
          : existsSync(io.redLockPath)
            ? 'main_red_lock'
            : ''
    let deferred = ''
    let haltLine = ''
    const evDecision = () => decideSpeculation(io.queue.batchPassRate(queueOpts.file))
    for (;;) {
      await Promise.race([sleep(pollMs), ended])
      if (halted()) return null
      if (fastLaneWaits(`SPECULATIVE_YIELD_FAST_LANE gate=${k} on=${onSha}`)) return null
      if (claimable().length === 0) continue
      if (codeStale(`SPECULATIVE_YIELD_CODE_STALE gate=${k} on=${onSha}`)) return null
      // The critical lane claims (and preempts with) only an emergency; any other critical ticket chains here: it
      // rides THIS speculation's wave, or (once a speculative gate is in flight) the next one, on that landing.
      if (laneOwnsCritical && io.queue.criticalClaimable(queueOpts.file, 'emergency')) continue
      const criticalReady = io.queue.criticalClaimable(queueOpts.file, 'any')
      const fits = !criticalReady && on.gate === 'running' && io.queue.fitsNextBatch(queueOpts)
      const blocker = placementBlocker() ?? (fits ? 'fits_next_batch' : null)
      if (blocker) {
        if (blocker !== deferred) log(`SPECULATIVE_DEFER reason=${blocker} gate=${k} on=${onSha}`)
        deferred = blocker
        continue
      }
      // A ready critical ticket here: a critical head's P0 wave, or a non-emergency critical chained onto this tip.
      const decision: SpeculationDecision = criticalReady ? CRITICAL_WAVE : evDecision()
      switch (decision.kind) {
        case 'critical_wave':
        case 'speculate':
          break
        case 'halt': {
          const { p, samples, gain, rework } = decision
          const line = `SPECULATIVE_HALT reason=expected_value p=${p.toFixed(3)} samples=${samples} gain=${gain} rework=${rework} gate=${k} on=${onSha}`
          if (line !== haltLine) log(line)
          haltLine = line
          continue // halted tickets stay queued and gate as the next head; a later critical ticket still stacks
        }
        default:
          return assertNever(decision)
      }
      const claims = io.queue.dequeueReadyBatch(queueOpts)
      if (!claims.length) continue
      if (decision.kind === 'critical_wave') {
        // Fail closed on a raced claim: a non-critical ticket rides the wave only when expected value allows it.
        const rest = claims.filter(c => entryPriority(c) !== 'critical').map(c => c.branch)
        if (rest.length && evDecision().kind === 'halt') {
          discard(unbuilt(k, claims, onSha), `critical_wave_raced:${rest.join(',')}`)
          return null // released: they gate as the next head, never re-claimed into this cycle
        }
        log(
          `SPECULATIVE_CRITICAL_WAVE gate=${k} on=${onSha} branches=${claims.map(c => c.branch).join(',')}`,
        )
      }
      const busy = claims.filter(c => seen.has(c.branch)).map(c => c.branch)
      if (busy.length) {
        // A branch re-enqueued at a new head while its old head is in this cycle: next cycle, never twice here.
        discard(unbuilt(k, claims, onSha), `branch_in_cycle:${busy.join(',')}`)
        return null
      }
      try {
        return await gateCandidate(k, stackOn(on, `gate=${k}`, log), claims, compose)
      } catch (err) {
        io.queue.releaseClaims(claims, queueOpts) // never leave the dequeued batch claimed by a failed speculation
        throw err
      }
    }
  }

  async function gateCandidate(
    k: number,
    onSha: string,
    claims: readonly QueueClaim[],
    compose: Compose,
    tag = `SPECULATIVE gate=${k}`,
  ): Promise<Speculation> {
    const tipBranches = claims.map(c => ({ name: c.branch, sha: c.sha }))
    const { stop } = compose
    compose.onSha = onSha
    let built: BuiltCandidate
    try {
      built = await io.buildTip(o.repo, onSha, tipBranches, stop.signal)
    } catch (err) {
      if (!stop.signal.aborted) throw err
      return unbuilt(k, claims, onSha)
    }
    if (!built.included.length || built.tip === onSha) return unbuilt(k, claims, onSha) // the head pass settles them
    const branches = built.included.map(b => b.name)
    const tree = io.treeOf(o.repo, built.tip)
    log(`${tag} on=${onSha} tip=${built.tip} branches=${branches.join(',')}`)
    const gateStartedAt = Date.now()
    // A stacked gate (k > 0) gates the union of its members' own selections; the head gate (k = 0): its default.
    const dropped = new AbortController()
    // Its claims' criticality decides whether its picks and its members' plans yield to the head's waiting Docker suite.
    const critical = claims.some(c => entryPriority(c) === 'critical')
    const priorityLane: GatePriorityLane = critical ? 'speculative_critical' : 'speculative'
    const members = {
      priorityLane,
      ...{ k, onSha, gateTip: built.tip, members: built.included },
      dropped: dropped.signal,
    }
    const result = memberUnionRequest(members, io.selectMember, log)
      .then((shardRequest): GateResult | Promise<GateResult> => {
        if (dropped.signal.aborted)
          return { ok: false, unavailable: true, note: 'dropped before its gate started' }
        return io.gate({
          baseSha: onSha,
          tipSha: built.tip,
          label: labelFor(branches),
          hint: 'any',
          branches,
          members: built.included,
          priorityLane,
          shardRequest,
          dropped: dropped.signal,
        })
      })
      .catch((err: unknown): GateResult => {
        const note = `speculative gate error: ${errText(err)}`
        log(`${tag} on=${onSha} ${note}`)
        return { ok: false, unavailable: true, note }
      })
    // settledAt: any verdict (a red speculative verdict is reused too, so its wait is the same pipeline wait).
    const clock: SpecGateClock = { startedAt: gateStartedAt, settledAt: null }
    void result.then(() => {
      clock.settledAt = Date.now()
    })
    return { k, claims, onSha, tip: built.tip, tree, result, clock, dropped }
  }

  /**
   * The one verdict-reuse rule (head after a speculation, critical pass after its stacked gate): a gate on exactly
   * `spec.onSha` with `spec`'s tree runs as `spec`'s verdict, at most once (`holder.spec` is cleared on a match); an
   * unavailable stacked gate falls back to `inner`, with the checks begun beside it when they are still good
   * (`SPEC_CHECKS_REUSE`); one refused by its own checks does not. Null: no match, the caller gates fresh.
   */
  const reuseRun = (
    holder: { spec: Speculation | null },
    req: GateRequest,
    inner: Gate,
    reused: (spec: Speculation, r: GateResult) => void,
  ): { spec: Speculation; run: Promise<GateResult> } | null => {
    const spec = holder.spec
    if (!spec?.result || req.baseSha !== spec.onSha || io.treeOf(o.repo, req.tipSha) !== spec.tree)
      return null
    holder.spec = null
    const run = spec.result.then(async r => {
      if (r.unavailable && !r.refused) {
        if (r.checks && (await handOver(r.checks, req)))
          log(`SPEC_CHECKS_REUSE tip=${spec.tip} on=${spec.onSha}`)
        return inner(req)
      }
      reused(spec, r)
      return { ...r, gatedTip: spec.tip }
    })
    return { spec, run }
  }

  /** Cancel a dropped candidate's gate and checks; resolves once their processes and leases are gone. Never rejects. */
  const drain = async (spec: Speculation) => {
    spec.dropped.abort()
    const r = await spec.result
    await r?.checks?.stop()
  }

  /** Start a speculation with its rejection handled at creation: it may settle long before the head pass consumes it. */
  const startSpeculation = (
    k: number,
    on: StackBase,
    until: Promise<unknown>,
    headClaims: readonly QueueClaim[],
  ): Pending => {
    const compose = newCompose()
    const outcome = speculate(k, on, until, headClaims, compose).then(
      (spec): SpecOutcome => ({ ok: true, spec }),
      (error: unknown): SpecOutcome => ({ ok: false, k, onSha: on.tip, error }),
    )
    return { compose, outcome }
  }
  /** Consume a stored outcome: a failed speculation is surfaced here and means "no speculative batch". */
  const consume = async (pending: Pending): Promise<Speculation | null> => {
    const r = await pending.outcome
    if (r.ok) return r.spec
    log(`SPECULATE_FAILED reason=${JSON.stringify(errText(r.error))} gate=${r.k} on=${r.onSha}`)
    return null
  }

  type Pass = (typeof passes)[number]
  const settlePass = (claims: readonly QueueClaim[], s: BatchSummary): Pass => {
    const settled = io.queue.applyBatchResults(claims, s.results, {
      ...queueOpts,
      mainSha: s.baseSha,
    })
    const p = { s, claims, settled }
    passes.push(p) // settle order: the head, then the critical pass that lands right after it
    return p
  }
  /** The critical ticket's pass after the head settled: reuse its stacked verdict, else one solo gate on main. */
  const criticalPass = async (claims: readonly QueueClaim[], stacked: Speculation | null) => {
    const holder = { spec: stacked }
    const claimWindow = claimWindowOf(stacked, Date.now()) // the lane runs this pass once the head settled
    let gate: CriticalGate = 'solo'
    let first = true
    const wrapGate =
      (inner: Gate): Gate =>
      req => {
        const hit = reuseRun(holder, req, inner, (spec, r) => {
          gate = 'stacked'
          log(`CRITICAL_LANE reuse on=${req.baseSha} ok=${!!r.ok} tip=${spec.tip}`)
        })
        if (first && !hit) {
          log(`CRITICAL_LANE regate ${regateWhy(stacked, req)} main=${req.baseSha}`)
          // Main never comes back to the stacked base: free its nodes for this gate.
          if (req.baseSha !== stacked?.onSha) stacked?.dropped.abort()
        }
        first = false
        return hit ? hit.run : inner(req)
      }
    try {
      const s = await io.runMergeBatch(passOpts(o, claims), { ...deps, wrapGate, claimWindow })
      return { s, gate }
    } finally {
      if (stacked) await drain(stacked) // unused, or its verdict and checks are settled
    }
  }
  const regateWhy = (stacked: Speculation | null, req: GateRequest) =>
    !stacked
      ? `reason=dry_run on=-`
      : !stacked.result
        ? `reason=no_stacked_gate on=${stacked.onSha}`
        : req.baseSha !== stacked.onSha
          ? `reason=head_not_landed on=${stacked.onSha}`
          : `reason=tree_changed on=${stacked.onSha}`
  const laneIo = (on: StackBase, headSettled: Promise<unknown>) => ({
    criticalClaimable: () => io.queue.criticalClaimable(queueOpts.file, 'emergency'),
    claimCritical: () =>
      io.queue.dequeueReadyBatch({ ...queueOpts, criticalOnly: 'emergency', max: 1 }),
    // A dry run never lands the head: the stacked candidate could never be reused, so the pass gates solo.
    stack: (claims: readonly QueueClaim[]) => {
      if (o.dryRun) return null
      const compose = newCompose()
      void headSettled.then(() => {
        if (compose.onSha !== io.revParse(o.repo, o.base)) compose.stop.abort() // the pass gates it alone
      })
      const onSha = stackOn(on, 'gate=critical', log)
      return gateCandidate(0, onSha, claims, compose, 'CRITICAL_LANE stacked')
    },
    runPass: criticalPass,
    settle: (claims: readonly QueueClaim[], s: BatchSummary) => void settlePass(claims, s),
    release: (claims: readonly QueueClaim[]) => io.queue.releaseClaims(claims, queueOpts),
    redLocked: () => existsSync(io.redLockPath),
    record: io.recordCriticalLane,
    now: Date.now,
    pollMs,
    log,
  })
  /** Await the lane; a lane fault is persisted to the critical-lane record (`--status`), never dropped. */
  const settleLane = async (lane: Promise<CriticalLaneEnd | null>) => {
    const end = await lane
    if (end?.kind !== 'fault') return
    try {
      io.recordCriticalLane(criticalLaneFaultRecord(end, new Date().toISOString()))
    } catch (err) {
      log(
        `CRITICAL_LANE fault record_error=${JSON.stringify(err instanceof Error ? err.message : String(err))}`,
      )
    }
  }
  let laneOwnsCritical = false
  /**
   * Keep the D=2 pipeline alive past a head pass with no reusable speculation: claim the next head in THIS cycle,
   * never a consumer cycle restart (process spawn, coalesce wait, solo-slot probe). The cycle ends (null) on a red
   * main, a dry run, nothing claimable, a pass that re-queued tickets (retries / infra faults go back through the
   * cycle boundary), or a branch already gated in this cycle (released: `PIPELINE_END reason=branch_in_cycle:<b>`).
   */
  const continueHead = (k: number, last: Pass): readonly QueueClaim[] | null => {
    if (o.dryRun || existsSync(io.redLockPath) || last.settled.requeued.length) return null
    if (claimable().length === 0) return null
    if (fastLaneWaits(`PIPELINE_END reason=fast_lane_wait gate=${k}`)) return null
    if (codeStale(`PIPELINE_END reason=code_stale gate=${k}`)) return null
    const claims = io.queue.dequeueReadyBatch(queueOpts)
    if (!claims.length) return null
    const names = claims.map(c => c.branch).join(',')
    const busy = claims.filter(c => seen.has(c.branch)).map(c => c.branch)
    if (busy.length) {
      io.queue.releaseClaims(claims, queueOpts)
      log(`PIPELINE_END reason=branch_in_cycle:${busy.join(',')} gate=${k} branches=${names}`)
      return null
    }
    log(`PIPELINE_CONTINUE gate=${k} on=${io.revParse(o.repo, o.base)} branches=${names}`)
    return claims
  }

  /** Was every head of the pass red on timing evidence alone, and re-queued? */
  const timingOnlyRed = (last: Pass): boolean => {
    const rows = new Map(last.s.results.map(r => [r.branch, r]))
    return last.claims.every(c => {
      const path = rows.get(c.branch)?.logPath
      if (!last.settled.requeued.includes(c.branch) || !path || !existsSync(path)) return false
      return timingOnlyGateLog(readFileSync(path, 'utf8'))
    })
  }
  /**
   * SPECULATIVE_KEEP (module doc): the head's exact tickets re-claimed for an immediate re-gate when `last` (the head
   * pass, main unmoved since its gate) re-queued every head on timing evidence alone and `spec` PASSED; else null. A
   * waiting fast lane goes first: this is an in-cycle claim point, and the candidate's base never landed.
   */
  const timingRegate = async (
    spec: Speculation,
    last: Pass,
  ): Promise<readonly QueueClaim[] | null> => {
    if (!spec.result || !timingOnlyRed(last)) return null
    const yields = () =>
      fastLaneWaits(`PIPELINE_END reason=fast_lane_wait gate=${spec.k}`) ||
      codeStale(`PIPELINE_END reason=code_stale gate=${spec.k}`)
    if (yields()) return null // no re-gate: the candidate's verdict is of no use either
    const r = await spec.result
    if (r.ok !== true || r.unavailable) return null
    if (yields()) return null // a fast lane may arrive while the candidate still gates
    const shas = new Map(last.claims.map(c => [c.branch, c.sha]))
    const claims = io.queue.dequeueReadyBatch({
      ...queueOpts,
      admit: e => shas.get(e.branch) === e.sha,
    })
    if (claims.length !== shas.size || claims.some(c => shas.get(c.branch) !== c.sha)) {
      if (claims.length) io.queue.releaseClaims(claims, queueOpts)
      return null
    }
    log(
      `SPECULATIVE_KEEP reason=head_timing_regate gate=${spec.k} on=${spec.onSha} tip=${spec.tip}`,
    )
    return claims
  }

  let kept: Speculation | null = null // a candidate kept across its head's timing re-gate (SPECULATIVE_KEEP)
  let head: readonly QueueClaim[] = io.queue.dequeueReadyBatch(queueOpts)
  if (!head.length) return null
  const reuse: { spec: Speculation | null } = { spec: null } // one exact-match reuse per speculative verdict
  // LANDING_TIMING claim window of pass k: claim -> its speculative gate -> pass k-1 settled -> pass k start.
  let claimWindow: ClaimWindow = { kind: 'head' }
  for (let k = 1; ; k++) {
    for (const c of head) seen.add(c.branch)
    // A kept candidate (SPECULATIVE_KEEP) is this re-gated head's speculation: nothing new stacks beside it.
    const keptSpec = kept
    kept = null
    let next = settledAs(keptSpec)
    let headGateBase: string | null = null
    let lane: Promise<CriticalLaneEnd | null> = Promise.resolve(null) // never rejects (fault = logged outcome)
    let headDone: () => void = () => {}
    const headSettled = new Promise<void>(res => (headDone = res))
    laneOwnsCritical = !head.some(c => c.priority === 'critical')
    let first = true
    let headOn: StackBase | null = null
    const joined: QueueClaim[] = [] // waiting tickets that joined this head's red retests: they settle with it
    let doomed: Promise<unknown> = Promise.resolve() // drains of the candidates this pass dropped
    const released: { by: Promise<void> | null } = { by: null }
    /**
     * The candidate stacked on a head tip that will never land can never be reused: it is dropped, and its tickets go
     * back to the queue. Once per pass (again only if that failed): nothing new stacks on that tip.
     */
    const releaseStacked = (why: 'head_gate_red' | 'head_refused'): Promise<void> =>
      (released.by ??= (async () => {
        if (next.compose.onSha === headOn?.tip) next.compose.stop.abort()
        const stacked = await consume(next)
        if (stacked === null || stacked.onSha !== headOn?.tip) return
        doomed = Promise.all([doomed, drain(stacked)])
        discard(stacked, why) // a throw (the queue lock stayed busy) leaves it to the end of the pass
        next = settledAs(null)
      })().catch((err: unknown) => {
        released.by = null
        throw err
      }))
    /** A landing check of this pass failed on `tip`: when it is the head's, whatever its gate said, it never lands. */
    const tipRefused = (tip: string): void => {
      if (tip !== headOn?.tip) return
      headOn.gate = 'red'
      void releaseStacked('head_refused').catch((err: unknown) =>
        log(`SPECULATIVE_RELEASE_FAILED gate=${k + 1} reason=${JSON.stringify(errText(err))}`),
      )
    }
    const topUp: TopUp = async kept => {
      const keptClaims = [...head, ...joined].filter(c => kept.includes(c.branch))
      if (
        o.dryRun ||
        !keptClaims.length ||
        !mayTopUp([...head, ...joined]) ||
        existsSync(io.redLockPath)
      )
        return null
      let claims: readonly QueueClaim[] = []
      try {
        // Only a red head gate ends the speculation by itself: behind any other one `next` settles after this pass.
        if (headOn?.gate === 'red') await releaseStacked('head_gate_red')
        claims = io.queue.dequeueReadyBatch({
          ...queueOpts,
          joins: keptClaims,
          admit: e => !seen.has(e.branch),
        })
      } catch (err) {
        // The queue lock stayed busy: the retest runs without joined tickets, as it would with none waiting.
        log(`TOP_UP_FAILED gate=${k} reason=${JSON.stringify(errText(err))}`)
      }
      if (!claims.length) return null
      joined.push(...claims)
      const opts = claimOpts(claims)
      for (const b of opts.branches) seen.add(b)
      log(`TOP_UP gate=${k} kept=${kept.join(',')} joined=${opts.branches.join(',')}`)
      return opts
    }
    const wrapGate =
      (inner: Gate): Gate =>
      req => {
        const hit = reuseRun(reuse, req, inner, (spec, r) =>
          log(`SPECULATIVE_REUSE gate=${spec.k} on=${req.baseSha} ok=${!!r.ok} tip=${spec.tip}`),
        )
        const run = hit ? hit.run : inner(req)
        // The next batch and a critical ticket stack on the commit this gate would land (the reused tip, if any).
        if (first) {
          const on: StackBase = {
            tip: hit ? hit.spec.tip : req.tipSha,
            green: req.baseSha,
            gate: 'running',
          }
          // A failed / unavailable / thrown head gate: dependents rebase on the last green tip from here on.
          const settle = (gate: StackBase['gate']) => {
            if (on.gate === 'running') on.gate = gate // a refused tip stays red
          }
          void run.then(
            r => settle(r.ok ? 'passed' : 'red'),
            () => settle('red'),
          )
          headGateBase = req.baseSha
          headOn = on
          if (!hit) dropUnused() // later gates of the pass only hold fewer or other members, or another base
          if (!keptSpec) next = startSpeculation(k + 1, on, headSettled, head)
          lane = runCriticalLane(head, headSettled, seen, laneIo(on, headSettled)) // the head holds the merge lock from here on
        }
        first = false
        return run
      }
    let s: BatchSummary
    let settledHead: Pass
    /** This head's own speculative verdict that no gate matched (its base or members changed): nothing reads it now. */
    const dropUnused = () => {
      if (reuse.spec) doomed = Promise.all([doomed, drain(reuse.spec)])
      reuse.spec = null
    }
    try {
      const pass = { ...deps, wrapGate, claimWindow, topUp, tipRefused }
      s = await io.runMergeBatch(passOpts(o, head), pass)
      dropUnused()
      headDone()
      settledHead = settlePass([...head, ...joined], s) // ONE locked queue write: a throw (queue-lock wait) settled nothing
    } catch (err) {
      // An unsettled head pass (merge-batch threw, or its settle write did): its claims and the speculative batch go
      // back to the queue and the lane drains before the fault propagates. A failed release (the same lock wait) is
      // logged and never skips the later steps nor masks the head fault.
      dropUnused()
      headDone()
      const cleanup = (what: string, fn: () => unknown) => {
        try {
          fn()
        } catch (e) {
          log(`HEAD_PASS_CLEANUP_FAILED step=${what} error=${JSON.stringify(errText(e))}`)
        }
      }
      cleanup('release_head', () => io.queue.releaseClaims([...head, ...joined], queueOpts))
      await Promise.allSettled([released.by])
      next.compose.stop.abort()
      const pending = await consume(next)
      if (pending) {
        cleanup('discard_speculative', () => discard(pending, 'head_pass_error'))
        await drain(pending)
      }
      await settleLane(lane)
      await doomed
      throw err
    }
    await settleLane(lane) // the next head never starts beside an in-flight critical pass
    await Promise.allSettled([released.by]) // a release in flight still decides what `next` holds
    await doomed // nor beside a dropped candidate's gate
    const settledAt = Date.now() // the batches ahead of the next head have settled
    const useless = next.compose.onSha !== io.revParse(o.repo, o.base)
    if (useless && (s.landings || !timingOnlyRed(settledHead))) next.compose.stop.abort()
    const spec = await consume(next)
    if (spec) {
      const actual = io.revParse(o.repo, o.base)
      // A waiting fast lane takes the flock only once this gate drained, so a pass lands first (its verdict is good on
      // exactly this main); a red one is released instead of being split while the fast lane waits.
      const yields = fastLaneWaitBeside(io.redLockPath) !== null
      const unusable = () =>
        existsSync(io.redLockPath)
          ? 'main_red_lock'
          : o.dryRun
            ? 'dry_run'
            : actual === spec.onSha
              ? ''
              : s.landings === 0
                ? 'head_not_landed'
                : `base_mismatch:main=${short(actual)}`
      let why = unusable()
      if (!why && yields) {
        const passed = (await spec.result)?.ok === true
        why = unusable() || (passed ? '' : 'fast_lane_wait')
      }
      if (!why) {
        head = spec.claims
        reuse.spec = spec
        claimWindow = claimWindowOf(spec, settledAt)
        continue
      }
      const regated =
        why === 'head_not_landed' && spec !== keptSpec && headGateBase === actual
          ? await timingRegate(spec, settledHead)
          : null
      if (regated) {
        head = regated
        kept = spec
        claimWindow = { kind: 'head' }
        continue
      }
      discard(spec, why)
      await drain(spec)
    }
    const nextHead = continueHead(k + 1, settledHead)
    if (!nextHead) break
    head = nextHead
    claimWindow = { kind: 'head' }
  }
  return combine(passes)
}
