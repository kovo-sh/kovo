/**
 * Merge-gate K-node sharded remote gate: the merge-batch transport over the EXISTING sharding primitives.
 *
 * Sharding semantics are not re-implemented here: `worker-gate.sh --shard k/K` already runs the static /
 * strict-scope / prod-deps / tsc / unwired phases only on shard 1 (fast-test shard k everywhere), and
 * `remote-sharded-gate.mjs` owns the exact-disjoint-cover plan (`planGateShards`) and the fail-closed
 * per-shard verdict/count aggregation (`aggregateGateShards`). This adapter only:
 *   1. leases EVERY online headless pool node passing pool-headroom SHARD_GATE_MIN_HEADROOM, best first, then (every
 *      lane: gate shards outrank worker load, they run in kovo-gates.slice) every other demand-eligible headless node
 *      that can take a shard (`selectShardFloorNode`: admission, gate cap, RAM; no CPU floor). Load outside the pool's
 *      slices does not yield to kovo-gates.slice: a node whose non-yielding load leaves no core for a shard is not
 *      floor-placed while another node can take it (pool-shard-floor-foreign.mts; `SHARD_FLOOR_FOREIGN_SKIP` lines).
 *      K = their count, at most the selected file count; each pick records its probed free capacity (effective free
 *      ratio x usable cores, floor picks raised to the shard floor as far as non-yielding load leaves room). Exactly one pick of >= 2
 *      online headless nodes records the merge-gate `gateDemand` (pool-gate-demand, GATE-CAPACITY=a) in the SAME
 *      locked placement transaction (pool-leases `transactPlacement`), so non-gate heavy admissions pause, and the
 *      gate never waits idle: it LATE-JOINS. With 0 picks, shard 1 starts where the single-node gate would have run
 *      (`req.placeFirst`: merge-batch's own pick / headless rescue / local lease; a local shard 1 keeps its local
 *      worktree gate, build/ reuse and tsc seed promotion), so every starting node count takes this one path.
 *      A start below the pool width late-joins: the provisional K is the held nodes plus every other node of the
 *      online headless pool (`unplaced`: busy, refused by the disk floor now, or lost to a busy ledger),
 *      at least SHARD_MIN_NODES and at most
 *      the spreadable selection (`worker-gate.sh --shard k/K` uses K only to validate k; with `--shard-files` a
 *      shard runs its explicit list, so a slot that never attaches leaves nothing uncovered). The plan packs that
 *      provisional K over the held nodes' capacity, only the held shards start (shard 1: static / tsc / unwired
 *      plus its head), and the unheld shards' heads lead the tail queue. Every merge-gate placement poll
 *      (<= GATE_DEMAND_TTL_MS, so a tracked probe below SHARD_MIN_NODES refreshes the demand) one pick probes for
 *      another node; each that passes headroom or the floor (a placement clears the demand) attaches as the next
 *      slot with the next queued batch as its head and pulls the rest (`sharded-gate-run.mts`), while the queued
 *      planned work still pays for a joiner. If none ever frees, the held shards drain the whole queue and the
 *      gate end clears the demand. `SHARD_GATE_DEMAND nodes=<picks at start> shard1=<node>
 *      late_join_ms=<ms,...>|never` rides on GATE_TIMING (its FAST_LANE header weighs only the held nodes, so it
 *      yields no shard-1 pre-load sample). A ledger throw while placing releases what it picked (0 picks). The `full`
 *      lane (resolved first, step 2) with exactly one eligible remote leases nothing and logs
 *      `GATE_PLACEMENT ... reason=solo_only_one_eligible`;
 *   2. resolves the authoritative gate scope (`worker-gate.sh --print-plan`) in a temp tip worktree and
 *      shards every scope whose fast suites run (full, or a scoped graph / scripts selection; a docs-only
 *      scope runs no fast suites and stays on one node). That is the gate's ONE lane decision: shards get no
 *      `--full`, and the lane + selected/total head the gate log (`[sharded-gate] FAST_LANE=`) and GATE_TIMING:
 *      the selected runnable files are planned dynamically (`gate-shard-balance.mts` `planDynamicShards`): the
 *      slowest ~40% of predicted ms are LPT-packed into per-shard static heads weighted by each node's capacity
 *      (`--shard-files`), the rest form a coordinator-held queue of tail batches; heads + batches are proven an
 *      exact disjoint cover of the selection (K, weights and the head/batch counts head the gate log);
 *   3. ships the merged tip to all K nodes in parallel through `pool-scheduler.mjs remote-gate` (git bundle,
 *      tsc seeds, stamped build/ reuse, and node 1's green tsc buildinfo pull-back/promotion all stay there),
 *      each shard also carrying its tail token (`--shard-batches`);
 *   4. runs them (`sharded-gate-run.mts`): idle shards pull tail batches (`gate-batch-dispatch.mts`), so shards
 *      finish within about one batch of each other whatever their node's load; the first failing shard cancels
 *      its siblings (process-group SIGTERM, SIGKILL after a grace) and heads the unified gate log, unless it failed on
 *      timeouts alone: then its siblings run on while its files re-run on another host (those that time out there too once
 *      more, alone on a calm node), and a pass there keeps the gate going (sharded-gate-cross-host-retry.mts); a killed or
 *      lost shard is inconclusive (`unavailable`), never a blamed FAIL; a shard exiting 75 (node unreachable
 *      before its gate ran) falls back to the single-node gate;
 *      Tests-only machines (tests-only-gate.mts, `ShardedGateDeps.testsOnly`) take the longest queued work that pays there beside
 *      the shards. They are leased beside step 1, which never counts them, but a gate that holds some starts only the
 *      fewest shards that beside them are predicted to need no longer than all of its shards alone (`fewestShards`),
 *      and gives the other nodes back before anything runs there. The shards leave them what they may run for as long
 *      as the same prediction holds;
 *   5. logs one `GATE_TIMING` line with per-shard walls and their spread (merge-batch harvests the shards'
 *      `GATE_FILE_MS` timings from the gate log);
 *   6. appends the shards' flake-ledger rows (`FLAKE_LEDGER_ROW` lines of the gate-log bytes this gate wrote,
 *      cross-host retries included) to THIS process's flake ledger (flake-ledger-sink.mts): a shard node owns none.
 */
import { spawn, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  appendFileSync,
  closeSync,
  existsSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  assertNever,
  closeExit,
  exitStatus,
  gateVerdict,
  INFRA_FAULT_EXIT,
  verdictExitsReading,
} from './merge-infra-verdict.mts'
import { type DeliverBatch, deliverGateBatch } from './gate-batch-dispatch.mts'
import {
  fewestShards,
  leaveUntilMs,
  type HeldMachines,
  type PlannedBeside,
  medianExpectedMs,
  planDynamicShards,
  plannedShardCount,
  readPlacementTimings,
  readShard1PreloadMs,
} from './gate-shard-balance.mts'
import { type JobWait, newJobWait, openToGate, type WaitAsks } from './pool-critical-waiter.mts'
import { gatePickPriority } from './pool-scheduler-priority.mts'
import { GATE_DEMAND_TTL_MS } from './pool-gate-demand.mts'
import type { TieredNode } from './pool-placement-tier.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import {
  acquireWarmGateWorktree,
  warmGatePoolFor,
  type WarmGateLease,
  type WarmPoolEvent,
} from './warm-gate-worktree-pool.mts'
import { DEFAULT_GATE_CMD } from './merge-batch-landing.mts'
import { abortableSleep } from './merge-train-terminal-state.mts'
import {
  formatShardWeights,
  runShardSet,
  type LateJoin,
  type RunCheckLane,
} from './sharded-gate-run.mts'
import {
  decideCheckLane,
  formatCheckLane,
  freestFirst,
  planWithCheckLane,
  rejoinSlot,
  shardSelectionArgs,
  shardSlot,
  type GateShardRole,
} from './sharded-gate-check-lane.mts'
import {
  type CalmPick,
  type CrossHostRetry,
  othersLoadAfter,
} from './sharded-gate-cross-host-retry.mts'
import { signalGroupOrThrow } from './process-group-reaper.mts'
import { recordShardFlakeRows } from './flake-ledger-sink.mts'
import {
  leaseForPlan,
  openTestsOnlySide,
  type PlannedMachines,
  type TestsOnlySide,
} from './tests-only-gate.mts'
import { drainUnhealthyGateNodes } from './gate-worker-health.mts'
import { formatGateLogPlacement, writeGateLogPlacement } from './merge-gate-log-placement.mts'
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'
import { underTestRunner } from './pool-leases.mjs'
import {
  countCleanHeldShards,
  logFloorStragglerChecks,
  type FloorStragglerCheck,
} from './sharded-gate-floor-straggler.mts'
import { mergeGateLaneCmd, type GatePriorityLane } from './gate-priority-lane.mts'
import {
  countFitHeldShards,
  logForeignLoadChecks,
  shardPickCapacity,
  type CheckFloorLoad,
  type ForeignLoadCheck,
  type RunningChecks,
  LAST_TRY_CORES,
} from './pool-shard-floor-foreign.mts'
import { gateUnitRoleOfLane } from './gate-unit-cache-store.mts'
import {
  planCoverFault,
  requestSelection,
  shardRequestEnv,
  shardRequestExports,
  type ShardRequest,
} from './merge-batch-shard-request.mts'

export const SHARD_MIN_NODES = 2
/** Cancelled shards get this long after SIGTERM (remote cleanup traps) before their group is SIGKILLed. */
export const SHARD_CANCEL_GRACE_MS = 5_000

export interface ShardNode {
  readonly name: string
  readonly host: string
  readonly leaseId: string
  /** Probed free capacity at placement (effective free ratio x usable cores): the shard balancer's weight. */
  readonly capacity: number
}
export interface ShardedGateRequest {
  readonly repo: string
  readonly baseSha: string
  readonly tipSha: string
  readonly baseRef: string
  readonly label: string
  readonly logPath: string
  readonly gateCmd: string
  /** The gate's selection as data (merge-batch-shard-request.mts): plan env, residual restriction, shard env. */
  readonly shardRequest: ShardRequest
  /** GATE-CPU-PRIORITY lane every shard command runs in (gate-priority-lane.mts `mergeGateLaneCmd`). */
  readonly priorityLane: GatePriorityLane
  /** Gate timings store (`gate-shard-balance.mts`) the shard balancer reads. */
  readonly timingsPath: string
  /**
   * Aborted once nobody has a use for this gate's verdict (null: never): its plan, its shards and their cross-host
   * retries are cancelled, none starts any more, and it ends `unavailable` with nothing recorded from its logs.
   */
  readonly dropped: AbortSignal | null
  /**
   * No headless node passed shard headroom at start: place shard 1 where the single-node gate would have run
   * (merge-batch's pick, headless rescue, then a leased local worktree). Called at most once per gate.
   */
  placeFirst(): Promise<FirstShard>
}
/** Shard 1 of a gate that started with no shard node: the single-node gate's own placement. */
export type FirstShard =
  /** A leased headless node: heartbeated and released by this gate like its own picks. */
  | { readonly kind: 'remote'; readonly node: ShardNode }
  /**
   * The coordinator's local worktree (node host LOCAL_SHARD_HOST, no shard lease): `spawn` runs a shard gate
   * command there (merge-batch's local gate: build/ reuse, tsc seed promotion); `release` drops its local lease.
   */
  | {
      readonly kind: 'local'
      readonly node: ShardNode
      spawn(gateCmd: string, logPath: string): ShardHandle
      release(): void
    }
  /** No node at all (`--remote-gate force` without a headless node): the gate is unavailable, never local. */
  | { readonly kind: 'unavailable'; readonly host: string; readonly rc: number }
export interface Shard {
  readonly node: ShardNode
  readonly spec: string
  /** worker-gate role (sharded-gate-check-lane.mts `shardSlot`): `checks` = `--shard 0/K`, `tests` adds
   * `--shard-role tests`, `shared` = the legacy 1/N-lead layout. */
  readonly role: GateShardRole
  readonly logPath: string
  /** The coordinator-balanced static head this shard runs first (`--shard-files`). */
  readonly files: readonly string[]
  /**
   * Per-shard, per-gate tail-batch token (`--shard-batches`): its WANT markers and remote inbox carry it. null: the
   * `0/K` check shard (sharded-gate-check-lane.mts), which runs no test file and never pulls a tail batch.
   */
  readonly token: string | null
  /** The last try of timed-out files (sharded-gate-cross-host-retry.mts): one test process at a time, each file once. */
  readonly alone: boolean
}
/**
 * The merged tree's ONE lane decision (`worker-gate.sh --print-plan`) for every lane whose fast suites run, or
 * `residual`: that selection restricted to a caller residual (merge-batch-shard-request.mts `requestSelection`).
 */
export type ShardLane = 'full' | 'graph' | 'scripts-only' | 'residual'
const SHARD_LANES: ReadonlySet<string> = new Set<ShardLane>(['full', 'graph', 'scripts-only'])
/** worker-gate.sh `--shard-files` grammar minus the separator: a pool node's plan answer must keep to it. */
const SHARD_FILE_RE = /^tests\/[A-Za-z0-9_./-]+$/
/** The merged tree's authoritative fast-test selection, resolved once per gate (`worker-gate.sh --print-plan`). */
export type GateSelection =
  | {
      readonly kind: 'selected'
      readonly lane: ShardLane
      /** The lane classifier's reason (why full, or what the graph / scripts selection covered). */
      readonly reason: string
      /** Selected runnable fast-test files (a subset of the runnable inventory). */
      readonly files: readonly string[]
      /** Size of the runnable fast-test inventory. */
      readonly total: number
      /**
       * The selected files that read build/ (worker-gate `test_needs_build`, via `--print-build-consumers` on the
       * merged tree): all go to shard 1's head, so shards 2..K run with KOVO_GATE_SKIP_PREBUILD=1. Always set by
       * `selectInTipWorktree`; an injected selection that omits it declares no build consumer.
       */
      readonly buildConsumers?: readonly string[]
    }
  | { readonly kind: 'fallback'; readonly reason: string }
type SelectedFiles = Extract<GateSelection, { kind: 'selected' }>
/** A first shard the gate holds (`req.placeFirst` placed it). */
export type HeldFirstShard = Exclude<FirstShard, { kind: 'unavailable' }>
/**
 * The pool refused the plan's own node for capacity (pick `cause: 'capacity'`): the gate places shard 1 first
 * (`req.placeFirst`) and plans in its checkout, so a saturated pool never turns into a single-node gate.
 */
export interface DeferredSelection {
  readonly kind: 'deferred'
  readonly reason: string
  /** The selection planned on `first`'s node; once per deferred selection (a gate sharing it reuses the answer). */
  planOn(first: HeldFirstShard): Promise<GateSelection>
}
/** `selectFiles`' answer: the merged tip's selection, or a plan deferred to shard 1's node. */
export type TipSelection = GateSelection | DeferredSelection
export type ShardPlan =
  | {
      readonly kind: 'planned'
      readonly lane: ShardLane
      /** The lane classifier's reason (why full, or what the graph / scripts selection covered). */
      readonly reason: string
      /** Selected fast-test files across all shards / the runnable fast-test inventory. */
      readonly files: number
      readonly total: number
      /** Static heads by shard spec (`--shard-files`). */
      readonly lists: Record<string, readonly string[]>
      /** The coordinator-held tail queue (slowest first) idle shards pull (`gate-batch-dispatch.mts`). */
      readonly batches: readonly (readonly string[])[]
    }
  | { readonly kind: 'fallback'; readonly reason: string }
  | { readonly kind: 'invalid'; readonly reason: string }
/** One shard-node placement round: the leased picks, and whether its final pick recorded a gate demand. */
export type ShardPlacement =
  | {
      readonly nodes: ShardNode[]
      /**
       * Online headless pool nodes (`headlessPool`) this round left unplaced (busy, or not admitted now): with
       * `nodes`, the gate's pool width, so a start below it plans one late-join slot per node that may free later.
       */
      readonly unplaced: readonly string[]
      /**
       * The round ended below SHARD_MIN_NODES of >= SHARD_MIN_NODES online headless nodes and its wait recorded the
       * merge-gate `gateDemand` in the placement ledger (non-gate heavy admissions pause, so an attach probe may shard).
       */
      readonly demand: boolean
    }
  /** Full lane with exactly one eligible headless remote: nothing leased, the single-node gate runs it solo. */
  | {
      readonly solo: SoloEligible
      readonly nodes: readonly []
      readonly unplaced: readonly []
      readonly demand: false
    }
/** The one eligible headless remote of a full-lane gate kept solo (`GATE_PLACEMENT reason=solo_only_one_eligible`). */
export interface SoloEligible {
  readonly node: string
  readonly host: string
}
export interface ShardHandle {
  readonly done: Promise<number>
  cancel(): void
}
/** `start()`'s process, cancelled as soon as `dropped` aborts; never started once it has. */
function untilDropped(dropped: AbortSignal | null, start: () => ShardHandle): ShardHandle {
  if (!dropped) return start()
  if (dropped.aborted)
    return {
      done: Promise.resolve(exitStatus({ kind: 'signaled', signal: 'SIGTERM' })),
      cancel() {},
    }
  const handle = start()
  const cancel = () => handle.cancel()
  dropped.addEventListener('abort', cancel, { once: true })
  void handle.done.then(() => dropped.removeEventListener('abort', cancel))
  return handle
}
/** Every seam is required; `defaultShardedGateDeps()` is the production wiring. */
export interface ShardedGateDeps {
  /**
   * Lease up to `maxShards` (the selected file count) shard nodes: every online headless node passing
   * SHARD_GATE_MIN_HEADROOM, best first, then every other demand-eligible headless node that can take a shard
   * (`selectShardFloorNode`), every lane (< 2 records a gate demand). The `full` lane with exactly one eligible
   * remote leases nothing (`solo`). `held`: the gate's nodes already leased (a deferred plan's shard 1), never picked.
   */
  placeNodes(
    lane: ShardLane,
    maxShards: number,
    held: readonly ShardNode[],
  ): Promise<ShardPlacement>
  /**
   * Late-join attach probe: one pick over the online headless nodes not `held` (the same headroom-then-floor rule;
   * below SHARD_MIN_NODES held its wait refreshes the gate demand, its placement clears it). `node` null when no
   * node can take a shard, or `open()` turned false before it placed; `demand` true when its wait recorded the gate demand (the gate end
   * must then clear it).
   */
  attachNode(
    held: readonly ShardNode[],
    open: () => boolean,
  ): Promise<{ readonly node: ShardNode | null; readonly demand: boolean }>
  /**
   * A calm online headless node outside `busy` for a last try (`placeCalmNode`), never an overloaded one. `idle`: nodes
   * this gate holds without running anything there: one of them keeps its lease, which counts as no load of the node; any
   * other pick is newly leased, booked for a last try (`book`). Never records a gate demand.
   */
  idleNode(
    busy: readonly ShardNode[],
    idle: readonly ShardNode[],
    open: () => boolean,
  ): Promise<CalmPick>
  /** The load other work puts on `node`, where a last try just ended (`othersLoadCheck`); `dropped` ends the reading. */
  othersLoad(node: ShardNode, dropped: AbortSignal | null): Promise<ForeignLoadCheck>
  /** Book `node`'s lease for what starts there now: a last try's one core (`alone`), or a whole shard's cores. */
  book(node: ShardNode, alone: boolean): void
  /** Attach probe period: the merge-gate placement poll (`placementTunables`), capped by GATE_DEMAND_TTL_MS. */
  attachPollMs(): Promise<number>
  /**
   * End of a late-join gate no node attached to whose start or any attach probe recorded a gate demand: drop it
   * (`holder` = the shard-1 node it ran on).
   */
  clearDemand(holder: ShardNode): void
  /**
   * A placement wait: its timer holds the process open (a caller awaits the result), and `signal` ends it early
   * (clears the timer, resolves) so an abandoned wait never keeps an ended gate's process alive.
   */
  sleep(ms: number, signal: AbortSignal): Promise<void>
  now(): number
  release(node: ShardNode): void
  heartbeat(node: ShardNode): () => void
  /** Resolve the merged tip's fast-test selection (called at most once per gate, only when it is needed). */
  selectFiles(req: ShardedGateRequest): Promise<TipSelection>
  /**
   * Plan K = capacities.length shards of `selection`; shard i's predicted ms is weighted by capacities[i]. `held`: the
   * tests-only machines whose slow files stay queued (`planDynamicShards`); null: none.
   */
  planShards(
    req: ShardedGateRequest,
    capacities: readonly number[],
    selection: SelectedFiles,
    held: PlannedBeside | null,
  ): Promise<ShardPlan>
  /**
   * How many of the shards of `capacities`, first ones first, the gate needs beside `held` (`fewestShards`), and how
   * long it may take for leaving files to them (`leaveUntilMs`).
   */
  shardsBeside(
    req: ShardedGateRequest,
    capacities: readonly number[],
    selection: SelectedFiles,
    held: HeldMachines,
  ): { readonly shards: number; readonly leaveUntilMs: number | null }
  /** The tests-only machines that may take tail batches of this gate, or null (tests-only-gate.mts). */
  testsOnly(req: ShardedGateRequest, selection: SelectedFiles): Promise<TestsOnlySide | null>
  shardArgv(req: ShardedGateRequest, shard: Shard): readonly string[]
  spawnShard(argv: readonly string[], logPath: string): ShardHandle
  /** Answer a shard's WANT: write tail batch `n` (null = END) into its inbox (`deliverGateBatch`). */
  deliverBatch: DeliverBatch
  log(message: string): void
}
export interface ShardedGateResult {
  readonly ok: boolean
  readonly host: string
  readonly rc: number
  readonly logPath: string
  /** No verdict on the code (a shard killed / lost, or its batches unaccounted): merge-batch GATE_UNAVAILABLE. */
  readonly unavailable: boolean
}

interface PoolNode extends TieredNode {
  readonly name: string
  readonly host?: string
  readonly online?: boolean
  readonly local?: boolean
  readonly interactive?: boolean
  /** Registry lifecycle (pool-registry `nodeLifecycle`: unset = `online`); an untyped probe row field. */
  readonly state?: string
}
interface PickDecision {
  readonly action: string
  readonly host: string
  readonly leaseId: string
  readonly node: string
  readonly reason: string
}
interface PlacementState {
  readonly lastPlacedAt: Record<string, number>
  readonly leases: readonly unknown[]
  readonly inflightByNode: Record<string, unknown>
}
interface PoolLibs {
  /** pool-headroom: the per-shard-node effective headroom floor. */
  SHARD_GATE_MIN_HEADROOM: number
  probePool(o: { nodes: readonly PoolNode[] }): Promise<{ nodes: PoolNode[] }>
  /** pool-headroom: remotes the merge gate could drain to (online, admitted): the one gate-demand eligibility rule. */
  gateDemandRemotes(nodes: readonly PoolNode[]): PoolNode[]
  loadPoolConfig(): PoolNode[]
  selectNode(nodes: PoolNode[], job: string, inflight: unknown, o: object): object
  /** pool-headroom: full-lane floor pick (admission + gate cap + RAM, no CPU headroom floor). */
  selectShardFloorNode(
    nodes: PoolNode[],
    inflight: unknown,
    o: { lastPlacedAt: unknown; cleanHeldShards: number; fitHeldShards: number },
  ): object
  /** pool-headroom: the floor pick that takes only a node `shardCores` more fit (`checkFloorLoad`), else a wait. */
  selectCheckFloorNode(
    nodes: PoolNode[],
    inflight: unknown,
    o: {
      lastPlacedAt: unknown
      cleanHeldShards: number
      checksByNode: ReadonlyMap<string, RunningChecks>
      shardCores: number
    },
  ): {
    readonly check?: CheckFloorLoad
    readonly overCapacity?: readonly CheckFloorLoad[]
  }
  /** pool-headroom: one node's straggler floor verdict (containers / CPU PSI thresholds). */
  shardFloorStragglerCheck(node: PoolNode): FloorStragglerCheck
  /** pool-headroom: one node's non-yielding load verdict for one billed merge-gate shard. */
  shardForeignLoadCheck(node: PoolNode): ForeignLoadCheck
  leaseTtlMs(job: string): number
  /** pool-leases: leases folded into `inflightByNode`. */
  leasesToInflight(leases: readonly unknown[], now: number): Record<string, unknown>
  /** pool-leases: the file ledger is off (KOVO_POOL_LEASES_OFF / test runner): no gate demand is ever recorded. */
  leasesDisabled(): boolean
  /** merge-gate-placement: the single-node gate's bounded placement wait / poll, in seconds. */
  placementTunables(): { maxSec: number; pollSec: number }
  /** merge-gate-placement: a pick refused for capacity (pool-headroom CAPACITY_WAIT_REASONS), not a fault. */
  isTransientWait(d: PickDecision): boolean
  JOB_PROFILES: Record<string, { cores: number; ramGb: number; containers: number }>
  transactPlacement(o: {
    wait?: JobWait | null
    jobKind: string
    now: number
    trackGateDemand: boolean
    journal?: boolean
    select: (s: PlacementState) => object
    lease: (decision: object) => object | null
  }): { decision: object; lease: { id: string } | null }
  withContainerReservations(nodes: PoolNode[], leases: readonly unknown[], now: number): PoolNode[]
  releasePlacementLease(id: string): boolean
  /** pool-leases: null when the lease is gone. */
  renewPlacementLease(id: string, o: { cores: number }): object | null
  parsePickDecision(stdout: string): PickDecision
  startLeaseHeartbeat(id: string, o: { tag: string; log: (m: string) => void }): () => void
  planGateShards(o: {
    root: string
    total: number
    env: NodeJS.ProcessEnv
  }):
    | { ok: false; reason: string }
    | { ok: true; all: string[]; shards: string[][]; cover: CoverCheck }
  verifyExactCover(all: readonly string[], shards: readonly (readonly string[])[]): CoverCheck
  aggregateGateShards(
    results: readonly { shard: string; node: string; exitCode: number; output: string }[],
    o: { expected: Record<string, number> },
  ): { ok: boolean; errors: string[] }
}
interface CoverCheck {
  readonly ok: boolean
  readonly missing: readonly string[]
  readonly duplicated: readonly string[]
  readonly extraneous: readonly string[]
}

const sibling = (rel: string) => new URL(rel, import.meta.url).href
let libs: Promise<PoolLibs> | null = null
/** Lazy: merge-batch only pays the pool / sharding imports when a sharded gate is attempted. */
export function poolLibs(): Promise<PoolLibs> {
  libs ??= Promise.all([
    import(sibling('../pool-scheduler.mjs')),
    import(sibling('./pool-headroom.mjs')),
    import(sibling('./pool-leases.mjs')),
    import(sibling('./merge-gate-placement.mjs')),
    import(sibling('./remote-sharded-gate.mjs')),
  ]).then(([ps, ph, pl, mgp, rsg]) => ({ ...ps, ...ph, ...pl, ...mgp, ...rsg }) as PoolLibs)
  return libs
}

const say = (m: string) => process.stderr.write(`${m}\n`)
const errLine = (err: unknown) =>
  `${(err as Error)?.name ?? 'Error'}: ${String((err as Error)?.message ?? err).split('\n')[0]}`

/** Drop one shard lease; a ledger throw (lock busy) is logged, never raised (the lease lapses by TTL). */
function releaseLease(lib: Pick<PoolLibs, 'releasePlacementLease'>, leaseId: string): void {
  try {
    lib.releasePlacementLease(leaseId)
  } catch (err) {
    say(
      `merge-batch: sharded gate lease ${leaseId} release failed (${errLine(err)}); TTL reclaims it`,
    )
  }
}

/**
 * Leased picks of distinct online headless nodes, up to `o.limit`: those passing SHARD_GATE_MIN_HEADROOM best first,
 * then floor picks (`placeFloorInto`) of the eligible nodes the headroom pass left, the ONE shard placement rule of
 * a gate start (no `held`) and a late-join attach probe (one more beside `held`). The rule is lane-independent except
 * the full lane's `solo`. With >= 2 possible shards (held + free) and a live ledger, a pick that
 * waits while fewer than SHARD_MIN_NODES are held records (refreshes) the gate demand in its own placement transaction
 * (pool-gate-demand `nextGateDemand`; any remote place clears it). A probe failure, a ledger throw, or a pick without
 * a probed capacity releases every lease taken and returns no nodes and no demand. `open()` false after the probe:
 * no placement transaction at all (an ended gate neither leases nor records a demand). `lane`: a speculative gate newly
 * takes no node a landing's Docker suite waits for (`openToGate`); those stay in `unplaced`, for a later probe.
 */
async function placeHeadlessNodes(
  lib: PoolLibs,
  held: readonly ShardNode[],
  open: () => boolean,
  o: {
    readonly fullLane: boolean
    readonly limit: number
    /** The gate's wait for one more shard node, kept across its probes. */
    readonly wait: JobWait
    readonly lane: GatePriorityLane
  },
): Promise<ShardPlacement> {
  let nodes: PoolNode[]
  try {
    // Drained hosts (host-specific failures, lib/gate-worker-health.mts) never take a shard.
    nodes = drainUnhealthyGateNodes((await lib.probePool({ nodes: lib.loadPoolConfig() })).nodes)
  } catch (err) {
    say(`merge-batch: sharded gate pool probe failed (${errLine(err)})`)
    return { nodes: [], unplaced: [], demand: false }
  }
  if (!open()) return { nodes: [], unplaced: [], demand: false }
  // Demand-eligible remotes only (the pool-scheduler pick's rule); a shard additionally needs a headless node.
  const headless = lib.gateDemandRemotes(nodes).filter(n => !n.interactive)
  const [only, ...rest] = headless
  // Full-lane solo is a gate-start rule over the eligible set, a held shard 1 (deferred plan) included.
  if (o.fullLane && only && !rest.length) {
    const solo = { node: only.name, host: only.host ?? only.name }
    return { solo, nodes: [], unplaced: [], demand: false }
  }
  const heldNames = new Set(held.map(h => h.name))
  const free = openToGate(
    o.lane,
    headless.filter(n => !heldNames.has(n.name)),
  )
  const pool = headlessPool(nodes).filter(n => !heldNames.has(n.name))
  // `held` may be a local shard 1 (not a headless row): the gate can still reach SHARD_MIN_NODES shards.
  const track = held.length + free.length >= SHARD_MIN_NODES && !lib.leasesDisabled()
  const limit = Math.min(free.length, o.limit)
  const picked: ShardNode[] = []
  try {
    const { wait } = o
    const demand = placeInto(lib, free, picked, { track, held: held.length, limit, wait })
    // Every lane: a busy eligible node still takes a shard (kovo-gates.slice outweighs worker load; the tail queue
    // balances it), so K is the eligible node count, not the instantaneous CPU-headroom count (a floor place clears
    // the demand).
    const heldNames = held.map(h => h.name)
    const floor =
      picked.length < limit
        ? placeFloorInto(lib, free, picked, { limit, headless, heldNames, wait })
        : 0
    const placed = new Set(picked.map(p => p.name))
    const unplaced = pool.filter(n => !placed.has(n.name)).map(n => n.name)
    return { nodes: picked, unplaced, demand: demand && floor === 0 }
  } catch (err) {
    say(
      `merge-batch: sharded gate placement failed (${errLine(err)}); releasing ${picked.length} lease(s)`,
    )
    for (const p of picked) releaseLease(lib, p.leaseId)
    // The pool width survives a busy ledger: shard 1 starts elsewhere and the pool's nodes stay late-join slots.
    return { nodes: [], unplaced: pool.map(n => n.name), demand: false }
  }
}

/**
 * The online headless pool: every reachable, registry-`online` headless remote (drained hosts already dropped), the
 * nodes that could take a shard over a gate's life. Unlike `gateDemandRemotes` it ignores the transient admission
 * refusals (the disk floor): a node refused at gate start may pass a later attach probe.
 */
function headlessPool(nodes: readonly PoolNode[]): PoolNode[] {
  return nodes.filter(
    n => !n.local && !n.interactive && n.online === true && (n.state ?? 'online') === 'online',
  )
}

/**
 * Whether `n` is already held by a pick: the same node name, or a host alias of a picked node's host (two pool rows on
 * one machine must never split a gate's shards), matching pre-enqueue-shard-run `placePreEnqueuePeers`.
 */
function heldBy(picked: readonly ShardNode[], n: PoolNode): boolean {
  return picked.some(p => p.name === n.name || p.host === (n.host ?? n.name))
}

/**
 * The node of a last try (`ShardedGateDeps.idleNode`): one whose whole load plus that one task is at or under one
 * runnable task per core (pool-headroom `selectCheckFloorNode`), lowest tier then least loaded, or the nodes that are over.
 * The gate's own `idle` nodes stay open to it in every lane and are judged without their leases: nothing of theirs runs any
 * more, so the gate never waits for itself. A probe or ledger fault finds no node: the caller asks again.
 */
async function placeCalmNode(
  lib: PoolLibs,
  busy: readonly ShardNode[],
  idle: readonly ShardNode[],
  open: () => boolean,
  lane: GatePriorityLane,
): Promise<CalmPick> {
  const none = (over: readonly CheckFloorLoad[] = []): CalmPick => ({ kind: 'none_calm', over })
  const own = (name: string | undefined) => idle.find(n => n.name === name)
  try {
    const probed = await lib.probePool({ nodes: lib.loadPoolConfig() })
    if (!open()) return none()
    const headless = lib
      .gateDemandRemotes(drainUnhealthyGateNodes(probed.nodes))
      .filter(n => !n.interactive && !heldBy(busy, n))
    const others = openToGate(
      lane,
      headless.filter(n => !own(n.name)),
    )
    const free = [...headless.filter(n => own(n.name)), ...others]
    const mine = new Set(idle.map(n => n.leaseId))
    const now = Date.now()
    let over: readonly CheckFloorLoad[] = []
    let load: CheckFloorLoad | undefined
    const { decision, lease } = lib.transactPlacement({
      jobKind: 'merge-gate',
      now,
      wait: null,
      trackGateDemand: false,
      select: ({ lastPlacedAt, leases: all }) => {
        const leases = all.filter(l => !mine.has((l as { id: string }).id))
        const d = lib.selectCheckFloorNode(
          lib.withContainerReservations(free, leases, now),
          lib.leasesToInflight(leases, now),
          // Another gate's lease is no load by itself: two gates that wait on idle leases would wait for each other.
          {
            lastPlacedAt,
            cleanHeldShards: 0,
            checksByNode: new Map(),
            shardCores: LAST_TRY_CORES,
          },
        )
        over = d.overCapacity ?? []
        load = d.check
        return d
      },
      // A shard's memory: what one test file takes is not measured.
      lease: d =>
        own((d as { node?: string }).node) ? null : { ...shardLease(lib), cores: LAST_TRY_CORES },
    })
    const d = lib.parsePickDecision(
      JSON.stringify({ ...decision, ...(lease ? { leaseId: lease.id } : {}) }),
    )
    if (d.action !== 'place' || !d.host || !load) {
      if (d.leaseId) releaseLease(lib, d.leaseId)
      return none(over)
    }
    const capacity = () => probedCapacity(decision, d.node, lib.SHARD_GATE_MIN_HEADROOM)
    return { kind: 'calm', node: own(d.node) ?? pickedNode(decision, d, capacity, lib), load }
  } catch (err) {
    say(`merge-batch: sharded gate found no node for a last try (${errLine(err)})`)
    return none()
  }
}

/** What a gate that runs, or is about to, on `own` nodes asks for with its next pick. */
const asksBeside = (own: number): WaitAsks => (own === 0 ? 'first' : 'more')

/** Fill `picked` (up to `limit`); true when the final pick waited with gate-demand tracking on (demand recorded). */
function placeInto(
  lib: PoolLibs,
  headless: readonly PoolNode[],
  picked: ShardNode[],
  o: {
    track: boolean
    held: number
    limit: number
    wait: JobWait
  },
): boolean {
  while (picked.length < Math.min(o.limit, headless.length)) {
    const now = Date.now()
    const tracked = o.track && o.held + picked.length < SHARD_MIN_NODES
    o.wait.asks = asksBeside(o.held + picked.length)
    const { decision, lease } = lib.transactPlacement({
      jobKind: 'merge-gate',
      now,
      wait: o.wait,
      trackGateDemand: tracked,
      select: ({ lastPlacedAt, leases, inflightByNode }) => {
        const free = headless.filter(n => !heldBy(picked, n))
        const nodes = lib.withContainerReservations(free, leases, now)
        return lib.selectNode(nodes, 'merge-gate', inflightByNode, {
          minHeadroom: lib.SHARD_GATE_MIN_HEADROOM,
          lastPlacedAt,
        })
      },
      lease: () => shardLease(lib),
    })
    const d = lib.parsePickDecision(
      JSON.stringify({ ...decision, ...(lease ? { leaseId: lease.id } : {}) }),
    )
    if (d.action !== 'place' || !d.host || heldBy(picked, { name: d.node, host: d.host })) {
      if (d.leaseId) releaseLease(lib, d.leaseId)
      return tracked && d.action !== 'place'
    }
    // A gate placed beside a pre-queue check on its own node (selectNode reason `floor`) may probe no free CPU: weigh it
    // at the shard floor, like a floor pick. Every other pick here already has at least that much.
    const floor = lib.SHARD_GATE_MIN_HEADROOM
    const capacity = () => probedCapacity(decision, d.node, floor)
    picked.push(pickedNode(decision, d, capacity, lib))
  }
  return false
}

/** The merge-gate placement lease of one shard pick. */
function shardLease(lib: PoolLibs): object {
  const prof = lib.JOB_PROFILES['merge-gate']
  return {
    jobKind: 'merge-gate',
    pid: process.pid,
    caller: 'merge-batch:sharded-gate',
    ttlMs: lib.leaseTtlMs('merge-gate'),
    cores: prof.cores,
    ramGb: prof.ramGb,
    containers: prof.containers,
  }
}

/** A placed pick as a shard node; a capacity throw releases its lease first (the caller releases the rest). */
function pickedNode(
  decision: object,
  d: PickDecision,
  capacity: () => number,
  lib: PoolLibs,
): ShardNode {
  try {
    return { name: d.node, host: d.host, leaseId: d.leaseId, capacity: capacity() }
  } catch (err) {
    releaseLease(lib, d.leaseId)
    throw err
  }
}

/**
 * Shard floor: add demand-eligible `headless` nodes the headroom pass left that can take a shard
 * (`selectShardFloorNode`), up to `limit` picks, until one cannot. A floor pick is weighted as a node at the shard
 * headroom floor when it has less free. Returns how many floor picks were leased.
 */
function placeFloorInto(
  lib: PoolLibs,
  headless: readonly PoolNode[],
  picked: ShardNode[],
  o: {
    limit: number
    headless: readonly PoolNode[]
    heldNames: readonly string[]
    wait: JobWait
  },
): number {
  let placed = 0
  while (picked.length < o.limit) {
    const now = Date.now()
    const holding = [...o.heldNames, ...picked.map(p => p.name)]
    o.wait.asks = asksBeside(holding.length)
    const cleanHeldShards = countCleanHeldShards(o.headless, holding, n =>
      lib.shardFloorStragglerCheck(n),
    )
    const fitHeldShards = countFitHeldShards(o.headless, holding, n => lib.shardForeignLoadCheck(n))
    const { decision, lease } = lib.transactPlacement({
      jobKind: 'merge-gate',
      now,
      wait: o.wait,
      trackGateDemand: false,
      select: ({ lastPlacedAt, leases, inflightByNode }) =>
        lib.selectShardFloorNode(
          lib.withContainerReservations(
            headless.filter(n => !heldBy(picked, n)),
            leases,
            now,
          ),
          inflightByNode,
          { lastPlacedAt, cleanHeldShards, fitHeldShards },
        ),
      lease: () => shardLease(lib),
    })
    logFloorStragglerChecks(decision, cleanHeldShards, say)
    logForeignLoadChecks(decision, fitHeldShards, say)
    const d = lib.parsePickDecision(
      JSON.stringify({ ...decision, ...(lease ? { leaseId: lease.id } : {}) }),
    )
    if (d.action !== 'place' || !d.host || heldBy(picked, { name: d.node, host: d.host })) {
      if (d.leaseId) releaseLease(lib, d.leaseId)
      say(
        `merge-batch: sharded gate floor pick: none (${d.reason || d.action}); ${picked.length} shard node(s)`,
      )
      return placed
    }
    const floor = lib.SHARD_GATE_MIN_HEADROOM
    const capacity = () => probedCapacity(decision, d.node, floor)
    picked.push(pickedNode(decision, d, capacity, lib))
    placed += 1
    say(`merge-batch: sharded gate floor pick ${d.node} (below shard headroom)`)
  }
  return placed
}

/**
 * Drop the gate demand a late-join gate recorded and no attach cleared: the same locked transaction records a
 * merge-gate non-local placement decision for `holder` (shard 1's node), which `nextGateDemand` answers with a
 * clear. No lease, no journal event; a ledger throw is logged (the demand then lapses by GATE_DEMAND_TTL_MS).
 */
function clearGateDemand(lib: PoolLibs, holder: ShardNode): void {
  try {
    lib.transactPlacement({
      jobKind: 'merge-gate',
      now: Date.now(),
      trackGateDemand: false,
      journal: false,
      select: () => ({ action: 'place', local: false, node: holder.name, host: holder.host }),
      lease: () => null,
    })
  } catch (err) {
    say(`merge-batch: sharded gate demand clear failed (${errLine(err)}); its TTL reclaims it`)
  }
}

/**
 * A place decision's free core-equivalents (`shardPickCapacity`: `effectiveFreeRatio` x `headroom.usableCores`, a
 * floor pick raised toward `minRatio` as far as its non-yielding load leaves room).
 */
function probedCapacity(decision: object, node: string, minRatio = 0): number {
  const capacity = shardPickCapacity(decision, minRatio)
  if (!Number.isFinite(capacity) || capacity <= 0)
    throw new Error(`pick for ${node} carries no probed free capacity`)
  return capacity
}

/**
 * Authoritative scope -> selected runnable fast-test files of the merged tip. `tipExecutor` decides where: a
 * throwaway local worktree, or (registry parks `local`) the tip's own `tip-plan` CLI on a pool node: never a local
 * tip worktree then. A pool plan refused for capacity is `deferred` to shard 1's node (`DeferredSelection`); an
 * unreadable registry or any other unplaced / failed pool plan is a `fallback` (single-node gate).
 */
export async function selectInTipWorktree(req: ShardedGateRequest): Promise<TipSelection> {
  const where = tipExecutor()
  switch (where.kind) {
    case 'unplaced':
      return { kind: 'fallback', reason: `gate plan unplaced: ${where.reason}` }
    case 'pool': {
      const p = await planOnPoolTip(tipPlanRun(req))
      if (p.kind === 'planned') {
        say(`merge-batch: gate plan for ${req.label} ran on pool node ${p.node}`)
        return gateSelectionOf(p.value)
      }
      const reason = `pool gate plan: ${p.reason}`
      switch (p.cause) {
        case 'capacity':
          return deferredSelection(reason, first => planOnFirstShard(req, first))
        case 'fault':
          return { kind: 'fallback', reason }
        default:
          return assertNever(p.cause)
      }
    }
    case 'local':
      return selectInLocalWorktree(req)
    default:
      return assertNever(where)
  }
}

/** The pool run of `req`'s `tip-plan` CLI (this module's `cli`) under its plan env. */
function tipPlanRun(req: ShardedGateRequest): Omit<PoolTipRun, 'logPath' | 'timeoutMs'> {
  const tip = `KOVO_MERGE_BATCH_TIP=${shellQuote(req.tipSha)}`
  const cmd = `${shardRequestExports(req.shardRequest)}${SELECT_PLAN_ENV} ${tip} node scripts/lib/remote-sharded-gate.mts tip-plan`
  return { ...tipOf(req), cmd, label: `gate plan ${req.label}` }
}

function deferredSelection(
  reason: string,
  plan: (first: HeldFirstShard) => Promise<GateSelection>,
): DeferredSelection {
  let planned: Promise<GateSelection> | null = null
  return {
    kind: 'deferred',
    reason,
    planOn: first => (planned ??= plan(first)),
  }
}

/** The gate selection planned where shard 1 runs: its held pool node (no pick), or the local worktree. */
async function planOnFirstShard(
  req: ShardedGateRequest,
  first: HeldFirstShard,
): Promise<GateSelection> {
  switch (first.kind) {
    case 'remote': {
      const p = await planOnPoolNode(tipPlanRun(req), first.node)
      if (p.kind === 'failed')
        return {
          kind: 'fallback',
          reason: `gate plan on shard 1 node ${first.node.name}: ${p.reason}`,
        }
      say(`merge-batch: gate plan for ${req.label} ran on shard 1 node ${p.node}`)
      return gateSelectionOf(p.value)
    }
    case 'local':
      return selectInLocalWorktree(req)
    default:
      return assertNever(first)
  }
}

/** The gate selection in a local tip checkout: a verified warm pool slot, else a fresh ephemeral worktree. */
async function selectInLocalWorktree(req: ShardedGateRequest): Promise<GateSelection> {
  let lease: WarmGateLease
  try {
    const emit = (e: WarmPoolEvent) => say(`merge-batch: gate plan worktree ${JSON.stringify(e)}`)
    lease = acquireWarmGateWorktree(warmGatePoolFor(req.repo, emit), req.tipSha)
  } catch (err) {
    return { kind: 'fallback', reason: `plan worktree failed: ${errLine(err)}` }
  }
  try {
    return await selectInTip(lease.worktree, req)
  } finally {
    try {
      lease.release()
    } catch (err) {
      say(`merge-batch: gate plan worktree release failed (${errLine(err)})`)
    }
  }
}

/** The gate selection of tip checkout `wt` under `req`'s plan env (merge-tip-plan.mts: one checkout per tip). */
export function selectInTip(
  wt: string,
  req: Pick<ShardedGateRequest, 'baseSha' | 'tipSha' | 'baseRef' | 'shardRequest'>,
): Promise<GateSelection> {
  const env = ensureKovoTmpEnv({
    ...process.env,
    KOVO_GATE_SHARD_CHILD: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_CONTRACT_BASE: req.baseSha,
    KOVO_GATE_BASE_REF: req.baseSha,
    KOVO_MERGE_STREAM_BASE: req.baseRef,
    KOVO_MERGE_BATCH_TIP: req.tipSha,
    ...shardRequestEnv(req.shardRequest),
  })
  return selectInCheckout(wt, env)
}

/**
 * The plan's graph-cache lookup lines (test-impact-graph-cache.mts `test-impact: graph_cache ...`), forwarded verbatim
 * to this process's stderr (the merge-train log): the plan's own stderr / pool plan log is otherwise dropped.
 */
function forwardGraphCacheLines(text: string): void {
  for (const line of text.split('\n')) if (line.startsWith('test-impact: graph_cache ')) say(line)
}

/** The plan env of a tip checkout (remote-gate already exports the base / stream refs). */
const SELECT_PLAN_ENV = 'KOVO_GATE_SHARD_CHILD=1 KOVO_GATE_SHARD_NODES=0'

/** The gate's lane + selected runnable files + build consumers, computed inside checkout `root` under `env`. */
async function selectInCheckout(root: string, env: NodeJS.ProcessEnv): Promise<GateSelection> {
  const lib = await poolLibs()
  const p = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan'], {
    cwd: root,
    env,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  })
  forwardGraphCacheLines(p.stderr ?? '')
  let scope: {
    mode?: unknown
    reason?: unknown
    fastTestMode?: unknown
    scopedTestFiles?: unknown
  }
  try {
    scope = JSON.parse(p.stdout) as typeof scope
  } catch (err) {
    return { kind: 'fallback', reason: `gate plan unreadable (${(err as Error).message})` }
  }
  // Any lane whose fast suites run (full, or a scoped graph / scripts selection) shards; a skip lane cannot.
  // An unknown lane never shards: the single-node gate re-derives it with its own (identical) classifier.
  const scopedList = scope.fastTestMode === 'scoped' && Array.isArray(scope.scopedTestFiles)
  if ((scope.fastTestMode !== 'full' && !scopedList) || !SHARD_LANES.has(String(scope.mode)))
    return {
      kind: 'fallback',
      reason: `gate scope '${String(scope.mode)}' runs no shardable fast suites`,
    }
  const lane = String(scope.mode) as ShardLane
  // Runnable inventory (quarantine/tier exclusions applied, validated); the selection is a subset of it.
  const inv = lib.planGateShards({ root, total: 1, env })
  if (!inv.ok) return { kind: 'fallback', reason: inv.reason }
  const scoped = new Set(scopedList ? (scope.scopedTestFiles as unknown[]).map(String) : inv.all)
  const files = inv.all.filter(f => scoped.has(f))
  const consumers = spawnSync('bash', ['scripts/worker-gate.sh', '--print-build-consumers'], {
    cwd: root,
    env,
    encoding: 'utf8',
    input: files.join('\n') + '\n',
    maxBuffer: 64 * 1024 * 1024,
  })
  if (consumers.status !== 0)
    return {
      kind: 'fallback',
      reason: `build-consumer classification failed (rc=${consumers.status}): ${consumers.stderr.trim()}`,
    }
  const buildConsumers = consumers.stdout.split('\n').filter(f => f !== '')
  const total = inv.all.length
  return {
    kind: 'selected',
    lane,
    reason: String(scope.reason ?? ''),
    files,
    total,
    buildConsumers,
  }
}

const isStrings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')

/** A pool node's `tip-plan` / `tip-plans` (merge-tip-plan.mts) selection as a GateSelection; anything off-contract is a `fallback`. */
export function gateSelectionOf(v: unknown): GateSelection {
  const o = (v ?? {}) as Record<string, unknown>
  if (o.kind === 'fallback' && typeof o.reason === 'string')
    return { kind: 'fallback', reason: o.reason }
  const { lane, reason, files, total, buildConsumers } = o
  const ok =
    o.kind === 'selected' &&
    SHARD_LANES.has(String(lane)) &&
    typeof reason === 'string' &&
    isStrings(files) &&
    files.every(f => SHARD_FILE_RE.test(f)) &&
    Number.isInteger(total) &&
    isStrings(buildConsumers) &&
    buildConsumers.every(f => files.includes(f))
  if (!ok) return { kind: 'fallback', reason: 'pool gate plan off-contract' }
  return {
    kind: 'selected',
    lane: lane as ShardLane,
    reason,
    files,
    total: total as number,
    buildConsumers,
  }
}

/** `ShardedGateDeps.shardsBeside` from the timings `planSelection` plans with. */
function shardsBeside(
  req: ShardedGateRequest,
  capacities: readonly number[],
  selection: SelectedFiles,
  held: HeldMachines,
): { shards: number; leaveUntilMs: number | null } {
  const timings = readPlacementTimings(req.timingsPath, req.repo, process.env)
  // Build consumers are among the files these machines may not run.
  const poolMs = readShard1PreloadMs(req.timingsPath)
  const work = { files: selection.files, timings, poolMs }
  return {
    shards: fewestShards(work, capacities, held),
    leaveUntilMs: leaveUntilMs(work, capacities, held),
  }
}

/** Exact-cover dynamic plan of `selection`: capacity-weighted LPT heads + the pulled tail batches. */
async function planSelection(
  req: ShardedGateRequest,
  capacities: readonly number[],
  selection: SelectedFiles,
  held: PlannedBeside | null,
): Promise<ShardPlan> {
  const total = capacities.length
  const files = selection.files
  // Build consumers pin to shard 1's head (never the pulled tail): shards 2..K then skip the vite prebuild.
  const pinned = new Set(selection.buildConsumers ?? [])
  const spread = files.filter(f => !pinned.has(f))
  if (spread.length < total)
    return {
      kind: 'fallback',
      reason: `${spread.length} selected non-build fast-test file(s) < ${total} shards`,
    }
  let lists: string[][]
  let batches: string[][]
  try {
    const timings = readPlacementTimings(req.timingsPath, req.repo, process.env)
    const msOf = medianExpectedMs(timings)
    const head1 = files.filter(f => pinned.has(f))
    // Shard 1 also runs static/tsc (worker-gate --shard 1/K) and every build consumer before its share.
    const preloadMs = head1.reduce((ms, f) => ms + msOf(f), readShard1PreloadMs(req.timingsPath))
    const plan = planDynamicShards(spread, capacities, timings, preloadMs, held)
    lists = plan.heads.map((s, i) => (i === 0 ? [...head1, ...s.files] : s.files))
    batches = plan.batches
  } catch (err) {
    return { kind: 'invalid', reason: `shard balancing failed: ${(err as Error).message}` }
  }
  // Exact cover of the selection is proven for every plan by runShardedRemoteGate (`planCoverFault`).
  if (lists.length !== total)
    return { kind: 'invalid', reason: `shard plan has ${lists.length} heads for ${total} shards` }
  const spec = (i: number) => `${i + 1}/${total}`
  return {
    kind: 'planned',
    lane: selection.lane,
    reason: selection.reason,
    files: files.length,
    total: selection.total,
    lists: Object.fromEntries(lists.map((f, i) => [spec(i), f])),
    batches,
  }
}

/** The per-shard gate command: worker-gate's role contract (worker-gate-roles.sh: the `0/K` check shard runs every
 * check and no test; `--shard-role tests` shards run only their suites; the shared layout's 1/N lead does both), its
 * head and tail-batch token, build consumers on test shard 1 only (so k>1 skips the vite prebuild), in the gate's
 * priority lane, under the gate request's worker-gate env (KOVO_GATE_SELECT_BASE_REF / KOVO_GATE_FULL). */
export function shardGateCmd(
  req: Pick<ShardedGateRequest, 'gateCmd' | 'priorityLane' | 'shardRequest'>,
  shard: Shard,
): string {
  const sel = shardSelectionArgs(shard)
  const skip =
    shard.role === 'checks' || shard.spec.startsWith('1/') ? '' : 'KOVO_GATE_SKIP_PREBUILD=1 '
  const env = shardRequestExports(req.shardRequest)
  // Each file runs exactly once: a warm run's isolated re-run or a flake retry would hide a timeout of the last try.
  const alone = shard.alone ? 'KOVO_FAST_TEST_JOBS=1 KOVO_WARM_POOL=0 KOVO_NO_FLAKE_RETRY=1 ' : ''
  return mergeGateLaneCmd(
    req.priorityLane,
    `${env}${skip}${alone}KOVO_GATE_SHARD_CHILD=1 KOVO_GATE_SHARD_NODES=0 ${req.gateCmd} ${sel}`,
  )
}

/**
 * argv for one shard: `pool-scheduler.mjs remote-gate` (bundle ship, tsc seeds, build/ reuse, seed pull-back).
 * No `--full`: the lane was decided once on the merged tree (`selectInTipWorktree`); a shard runs its explicit list.
 */
export function remoteShardArgv(req: ShardedGateRequest, shard: Shard): string[] {
  const sched = new URL('../pool-scheduler.mjs', import.meta.url).pathname
  return [
    process.execPath,
    sched,
    'remote-gate',
    '--host',
    shard.node.host,
    '--node-name',
    shard.node.name,
    '--repo',
    req.repo,
    '--sha',
    req.tipSha,
    '--base-sha',
    req.baseSha,
    '--base-ref',
    req.baseRef,
    '--gate-cmd',
    shardGateCmd(req, shard),
    '--gate-role',
    gateUnitRoleOfLane(req.priorityLane),
  ]
}

/**
 * Spawn one shard in its own process group, output to `logPath`; cancel() kills the whole group. `o` (a local
 * shard 1): its worktree cwd and gate env over process.env.
 */
export function spawnShardProcess(
  argv: readonly string[],
  logPath: string,
  o: { readonly cwd: string; readonly env: NodeJS.ProcessEnv } = { cwd: process.cwd(), env: {} },
): ShardHandle {
  const fd = openSync(logPath, 'a')
  let child: ReturnType<typeof spawn>
  try {
    child = spawn(argv[0], argv.slice(1), {
      cwd: o.cwd,
      detached: true,
      env: ensureKovoTmpEnv({ ...process.env, ...o.env }),
      stdio: ['ignore', fd, fd],
    })
  } catch (err) {
    // spawn throws synchronously for E2BIG (an argv over MAX_ARG_STRLEN) and friends: the same inconclusive
    // spawn_error as an async 'error' event, never an exception out of the gate.
    const message = (err as Error)?.message ?? String(err)
    appendFileSync(fd, `\n[sharded-gate] spawn failed: ${message}\n`)
    closeSync(fd)
    return { done: Promise.resolve(exitStatus({ kind: 'spawn_error', message })), cancel() {} }
  }
  let killTimer: NodeJS.Timeout | null = null
  const done = new Promise<number>(resolveP => {
    child.on('error', err => {
      appendFileSync(logPath, `\n[sharded-gate] spawn failed: ${err.message}\n`)
      resolveP(exitStatus({ kind: 'spawn_error', message: err.message }))
    })
    child.on('close', (code, signal) => {
      if (killTimer) clearTimeout(killTimer)
      resolveP(exitStatus(closeExit(code, signal, ''))) // a kill is 128 + n (inconclusive), never a plain 1
    })
  }).finally(() => closeSync(fd))
  const signalGroup = (sig: NodeJS.Signals) => {
    if (child.exitCode !== null || child.signalCode !== null) return
    signalGroupOrThrow(child.pid, sig)
  }
  return {
    done,
    cancel() {
      signalGroup('SIGTERM')
      killTimer ??= setTimeout(() => signalGroup('SIGKILL'), SHARD_CANCEL_GRACE_MS)
      killTimer.unref()
    },
  }
}

/**
 * Production wiring over the lazily imported pool libs (`libs`: the loader, replaceable for ledger-failure
 * tests). Release / heartbeat never reject: merge-batch calls them after the gate verdict, and an unhandled
 * rejection there would kill the batch before landing. `lane`: the gate's (a MAIN_RED base re-run is the landing's).
 */
export function defaultShardedGateDeps(
  libs: () => Promise<PoolLibs> = poolLibs,
  lane: GatePriorityLane = 'landing',
): ShardedGateDeps {
  const wait = newJobWait('merge-gate', false)
  return {
    placeNodes: async (shardLane, maxShards, held) =>
      placeHeadlessNodes(await libs(), held, () => true, {
        fullLane: shardLane === 'full',
        limit: maxShards,
        wait,
        lane,
      }),
    attachNode: async (held, open) => {
      // One node per probe: each attach fills the next late-join slot.
      const o = { fullLane: false, limit: 1, wait, lane }
      const p = await placeHeadlessNodes(await libs(), held, open, o)
      return { node: p.nodes[0] ?? null, demand: p.demand }
    },
    idleNode: async (busy, idle, open) => placeCalmNode(await libs(), busy, idle, open, lane),
    othersLoad: async (node, dropped) =>
      othersLoadAfter(await libs(), node, dropped, { sleep: abortableSleep, say }),
    book: (node, alone) => {
      libs()
        .then(l =>
          l.renewPlacementLease(node.leaseId, {
            cores: alone ? LAST_TRY_CORES : l.JOB_PROFILES['merge-gate'].cores,
          }),
        )
        .catch(err =>
          say(`merge-batch: sharded gate lease ${node.leaseId} not rebooked (${errLine(err)})`),
        )
    },
    attachPollMs: async () =>
      Math.min((await libs()).placementTunables().pollSec * 1000, GATE_DEMAND_TTL_MS),
    clearDemand: holder => {
      libs().then(
        l => clearGateDemand(l, holder),
        err => say(`merge-batch: sharded gate demand clear skipped (${errLine(err)})`),
      )
    },
    sleep: abortableSleep,
    now: () => Date.now(),
    release: node => {
      if (!node.leaseId) return
      libs().then(
        l => releaseLease(l, node.leaseId),
        err =>
          say(`merge-batch: sharded gate lease ${node.leaseId} release skipped (${errLine(err)})`),
      )
    },
    heartbeat: node => {
      let stop: () => void = () => {}
      let stopped = false
      libs().then(
        l => {
          if (!stopped) stop = l.startLeaseHeartbeat(node.leaseId, { tag: 'merge-batch', log: say })
        },
        err =>
          say(
            `merge-batch: sharded gate lease ${node.leaseId} heartbeat skipped (${errLine(err)})`,
          ),
      )
      return () => {
        stopped = true
        stop()
      }
    },
    selectFiles: selectInTipWorktree,
    planShards: planSelection,
    shardsBeside,
    testsOnly: (req, selection) =>
      openTestsOnlySide(req, selection, line => say(`merge-batch: ${line} for ${req.label}`)),
    shardArgv: remoteShardArgv,
    spawnShard: spawnShardProcess,
    deliverBatch: deliverGateBatch,
    log: say,
  }
}

/**
 * Run the merge gate for `req` sharded across every leased shard node (K >= 2; headroom then floor picks), packed by
 * each node's probed capacity. Below the pool width (held + unplaced online headless nodes) the gate late-joins: the held
 * shards start at once (with no pick, shard 1 on `req.placeFirst`'s node, local included) and each eligible node
 * that frees attaches as the next provisional shard while the queued work pays for it. A plan the pool refused for
 * capacity (`DeferredSelection`) places shard 1 first and plans on its node, then shards the same way. Resolves
 * `null` when the single-node gate must run instead (custom gate command, a lane without fast suites, plan
 * unavailable or faulted, or a shard node unreachable); every lease taken here is released and a late-join demand
 * cleared before returning. A gate the train dropped (`req.dropped`) is `unavailable`, never null: no other gate runs.
 */
export async function runShardedRemoteGate(
  req: ShardedGateRequest,
  deps: ShardedGateDeps = defaultShardedGateDeps(undefined, req.priorityLane),
): Promise<ShardedGateResult | null> {
  if (req.gateCmd !== DEFAULT_GATE_CMD) return null
  const fallback = (why: string) => {
    deps.log(`merge-batch: sharded gate skipped for ${req.label} (${why}); single-node gate`)
    return null
  }
  const asked = req.shardRequest
  if (asked.kind === 'residual' && asked.files.length < SHARD_MIN_NODES)
    return fallback(`residual of ${asked.files.length} file(s) < ${SHARD_MIN_NODES} shards`)
  const logStart = existsSync(req.logPath) ? statSync(req.logPath).size : 0
  const nodes: ShardNode[] = []
  const stops = new Map<ShardNode, () => void>()
  const hold = (n: ShardNode) => {
    nodes.push(n)
    stops.set(n, deps.heartbeat(n))
  }
  let local: Extract<FirstShard, { kind: 'local' }> | null = null
  let open = true
  // Any round that may have recorded the pool-wide gate demand: the start (placeFirst included) or an attach probe.
  let demanded = false
  const drop = (gone: readonly ShardNode[]) => {
    for (const n of gone) {
      stops.get(n)?.()
      stops.delete(n)
      deps.release(n)
    }
  }
  /** The tests-only machines of the plan. */
  let machines: Promise<PlannedMachines> | null = null
  const giveBackMachines = async () => {
    for (const m of (await machines)?.nodes ?? []) void m.release()
  }
  const placeFirst = async (): Promise<FirstShard> => {
    const placed = await req.placeFirst()
    if (placed.kind === 'unavailable') return placed
    hold(placed.node)
    return placed
  }
  const unavailable = ({ host, rc }: { host: string; rc: number }): ShardedGateResult => ({
    ok: false,
    host,
    rc,
    logPath: req.logPath,
    unavailable: true,
  })
  const isDropped = () => req.dropped?.aborted === true
  const droppedGate = () => {
    deps.log(`merge-batch: sharded gate for ${req.label} dropped by the train; no verdict`)
    return unavailable({ host: 'dropped', rc: INFRA_FAULT_EXIT })
  }
  try {
    // The lane is decided before any shard-node lease: placement depends on it (full lane floor / solo). A plan the
    // pool refused for capacity runs on shard 1's node instead, placed first where the single-node gate would run.
    const tip = await deps.selectFiles(req)
    let resolved: GateSelection
    if (tip.kind === 'deferred') {
      const placed = await placeFirst()
      if (placed.kind === 'unavailable') return unavailable(placed)
      if (placed.kind === 'local') local = placed
      deps.log(
        `merge-batch: gate plan for ${req.label} deferred to shard 1 (${placed.node.name}): ${tip.reason}`,
      )
      resolved = await tip.planOn(placed)
    } else resolved = tip
    if (isDropped()) return droppedGate()
    const selection = requestSelection(resolved, asked)
    if (selection.kind === 'fallback') return fallback(selection.reason)
    let opened: ReturnType<ShardedGateDeps['testsOnly']> | null = null
    const testsOnly = () => (opened ??= deps.testsOnly(req, selection))
    const lease = () =>
      leaseForPlan(testsOnly, line => deps.log(`merge-batch: ${line} for ${req.label}`))
    machines = lease() // beside the placement: the plan needs both
    // K never exceeds the selection: a plan with fewer files than shards falls back to the single-node gate. A
    // deferred plan's shard 1 is already held: placement never leases its node a second time.
    const first = await deps.placeNodes(
      selection.lane,
      selection.files.length - nodes.length,
      nodes,
    )
    if (isDropped()) {
      nodes.push(...first.nodes) // released below with the rest
      return droppedGate()
    }
    if ('solo' in first) {
      const p = { ...first.solo, reason: 'solo_only_one_eligible', scores: [] }
      writeGateLogPlacement(req.logPath, p)
      deps.log(
        `merge-batch: ${formatGateLogPlacement(p)} (${req.label}: full lane, single-node gate)`,
      )
      return null
    }
    const startNodes = first.nodes.length
    demanded = first.demand || startNodes === 0
    first.nodes.forEach(hold)
    if (nodes.length === 0) {
      const givenBack = giveBackMachines() // the wait for a pool node may be long
      const placed = await placeFirst()
      if (isDropped()) return droppedGate()
      if (placed.kind === 'unavailable') return unavailable(placed)
      if (placed.kind === 'local') local = placed
      machines = givenBack.then(lease)
    }
    // Provisional K: the pool width (held + unplaced online headless), scaled up for a large selection
    // (`plannedShardCount`), within [SHARD_MIN_NODES, spreadable files].
    const held = new Set(nodes.map(n => n.name))
    const width = nodes.length + first.unplaced.filter(n => !held.has(n)).length
    // Check lane (worker-gate --shard 0/K) on the freest held node beside K = N-1 `--shard-role tests` shards.
    let checkLane = decideCheckLane(selection.buildConsumers ?? [], nodes.length)
    const lanes = checkLane.kind === 'dedicated' ? 1 : 0
    const spreadable = selection.files.length - (selection.buildConsumers?.length ?? 0) + lanes
    let total = plannedShardCount({
      minNodes: SHARD_MIN_NODES,
      held: nodes.length,
      width,
      spreadable,
    })
    const capsOf = (k: number) =>
      Array.from({ length: k }, (_, i) => (nodes[i] ?? nodes[0]).capacity)
    const beside = await machines
    // A shard 1 from `placeFirst` may weigh 1 for want of a probe (sharded-gate-first-shard.mts), which compares with no
    // machine's cores: such a gate is planned for its pool nodes alone, and the machines only take from its queue.
    const machinesHeld = nodes.length === startNodes ? beside.held : null
    let plannedBeside: PlannedBeside | null = null
    if (machinesHeld) {
      const online = Math.min(total, width) // no node is there for a slot beyond the pool width
      const need = deps.shardsBeside(req, capsOf(online), selection, machinesHeld)
      const fewest = need.shards
      // None held, and none free before the gate would end alone: it is planned for its pool nodes.
      if (need.leaveUntilMs !== null || beside.nodes.length > 0)
        plannedBeside = { ...machinesHeld, leaveUntilMs: need.leaveUntilMs }
      if (fewest < online) {
        total = fewest
        drop(nodes.splice(fewest))
        checkLane = decideCheckLane(selection.buildConsumers ?? [], nodes.length)
      }
      const names = beside.nodes.map(n => n.name).join(',') || '-'
      const coming = machinesHeld.coming.map(c => Math.round(c.inMs / 1000)).join(',')
      deps.log(
        `merge-batch: TESTS_ONLY_PLAN nodes=${names} shards=${fewest}/${online}` +
          `${coming && ` coming_s=${coming}`} for ${req.label}`,
      )
    }
    if (checkLane.kind === 'dedicated') freestFirst(nodes)
    const lateJoin = nodes.length < total
    if (demanded && !lateJoin) {
      deps.clearDemand(nodes[0]) // the machines stand in for the node it waited for
      demanded = false
    }
    const planned = await planWithCheckLane(checkLane, capsOf(total), selection, (c, s) =>
      deps.planShards(req, c, s, plannedBeside),
    )
    if (planned.kind === 'fallback') return fallback(planned.reason)
    const lib = await poolLibs()
    const invalid =
      planned.kind === 'invalid'
        ? planned.reason
        : planCoverFault(lib.verifyExactCover, selection.files, planned)
    if (invalid !== null || planned.kind === 'invalid') {
      appendFileSync(req.logPath, `[sharded-gate] FAIL: ${invalid}\n`)
      return { ok: false, host: 'sharded', rc: 1, logPath: req.logPath, unavailable: false }
    }
    // Late join: the provisional shards' heads lead the tail queue (shard 1 pulls them when no node attaches).
    const unheld = Array.from(
      { length: total - nodes.length },
      (_, i) => shardSlot(checkLane, nodes.length + i, total).spec,
    )
    const plan = {
      ...planned,
      lists: Object.fromEntries(Object.entries(planned.lists).filter(([k]) => !unheld.includes(k))),
      batches: [...unheld.map(k => planned.lists[k]).filter(h => h.length > 0), ...planned.batches],
    }
    const gateId = randomBytes(6).toString('hex')
    const io = (i: number) => ({
      logPath: `${req.logPath}.shard-${i + 1}`,
      token: `${gateId}-${i + 1}`,
    })
    const shardOf = (i: number) => ({ ...shardSlot(checkLane, i, total), ...io(i) })
    // Dedicated lane: the check node rejoins the tail after its PASS, as one more slot after every planned one.
    const runLane: RunCheckLane =
      checkLane.kind === 'dedicated'
        ? { kind: 'dedicated', rejoin: { ...rejoinSlot(total), ...io(total) } }
        : checkLane
    const shards: Shard[] = nodes.map((node, i) => {
      const slot = shardOf(i)
      const token = slot.role === 'checks' ? null : slot.token
      return { node, ...slot, token, files: plan.lists[slot.spec] ?? [], alone: false }
    })
    const late: LateJoin | null = lateJoin
      ? {
          slots: unheld.map((_, i) => {
            const slot = shardOf(nodes.length + i) // index >= held >= 1: never the 0/K check shard
            if (slot.role === 'checks')
              throw new Error(`late-join slot ${slot.spec} is the check shard`)
            return { ...slot, role: slot.role }
          }),
          startNodes,
          pollMs: await deps.attachPollMs(),
          probe: async () => {
            const { node: n, demand } = await deps.attachNode(nodes, () => open)
            demanded ||= demand
            if (!open) {
              // Resolved after the gate end: release its lease, or clear the demand its wait recorded.
              if (n) deps.release(n)
              else if (demand) deps.clearDemand(nodes[0])
              return null
            }
            if (!n) return null
            hold(n)
            return n
          },
        }
      : null
    const fan = shards.map(s => `${s.spec}@${s.node.name}=${s.files.length}`).join(', ')
    const weights = `K=${total} weights=${formatShardWeights(nodes)}`
    const heads = shards.reduce((n, s) => n + s.files.length, 0)
    const lane =
      `FAST_LANE=${plan.lane} selected=${plan.files}/${plan.total} (${plan.reason}) ${weights} ` +
      `dynamic=heads:${heads},batches:${plan.batches.length}`
    const slots = late?.slots.map(s => s.spec).join(',')
    const joining =
      (late
        ? ` + ${slots} late-joins when a node passes shard headroom (SHARD_GATE_DEMAND nodes=${startNodes})`
        : '') +
      (runLane.kind === 'dedicated'
        ? ` + ${runLane.rejoin.spec}@${shards[0].node.name} rejoins after its check shard PASSes`
        : '')
    deps.log(`merge-batch: sharded gate for ${req.label}: ${lane} -> ${fan}${joining}`)
    appendFileSync(
      req.logPath,
      `[sharded-gate] ${lane}\n[sharded-gate] CHECK_LANE=${formatCheckLane(checkLane)}\n`,
    )
    // Every shard process of this gate starts here: planned, late-joined, continued or a cross-host retry.
    const spawn = (s: Shard) => {
      bookFor(s)
      return untilDropped(req.dropped, () =>
        local && s.node === local.node
          ? local.spawn(shardGateCmd(req, s), s.logPath)
          : deps.spawnShard(deps.shardArgv(req, s), s.logPath),
      )
    }
    /** The nodes whose lease is booked for a last try. A whole shard that goes on there needs its own cores again. */
    const bookedAlone = new Set<string>()
    const bookFor = ({ node, alone }: Shard) => {
      if (alone === bookedAlone.has(node.name)) return
      if (alone) bookedAlone.add(node.name)
      else bookedAlone.delete(node.name)
      deps.book(node, alone)
    }
    // Cross-host retry host: a held node other than the failed one, one running no shard or retry first (a retry beside
    // a live gate runs while its siblings do), else a fresh pick. A last try's node runs nothing else of this gate.
    const crossHost: CrossHostRetry = {
      host: async (failed, busy, closed) => {
        const held = nodes.filter(
          n => n.name !== failed.name && !closed.has(n.name) && n !== local?.node,
        )
        const host = held.find(n => !busy.has(n.name)) ?? held[0]
        if (host) return host
        const { node: n, demand } = await deps.attachNode(nodes, () => open)
        demanded ||= demand
        if (!n) return null
        hold(n)
        return n
      },
      idle: async busy => {
        const idle = nodes.filter(n => !busy.has(n.name) && n !== local?.node)
        const using = nodes.filter(n => !idle.includes(n))
        const pick = await deps.idleNode(using, idle, () => open)
        if (pick.kind !== 'calm' || nodes.includes(pick.node)) return pick
        // Two last tries that looked at once may both have leased it: the gate keeps one lease.
        const held = nodes.find(n => n.name === pick.node.name)
        if (held) deps.release(pick.node)
        else {
          hold(pick.node)
          bookedAlone.add(pick.node.name)
        }
        return held ? { ...pick, node: held } : pick
      },
    }
    const run = {
      req,
      deps,
      lib,
      shards,
      plan,
      selection: selection.files,
      checkLane: runLane,
      total,
      late,
      spawn,
      testsOnly: {
        open: testsOnly,
        planned: beside.nodes,
        leaveUntilMs: plannedBeside?.leaveUntilMs ?? null,
        pollMs: () => deps.attachPollMs(),
        spawn: (argv: readonly string[], logPath: string) =>
          untilDropped(req.dropped, () => deps.spawnShard(argv, logPath)),
      },
      crossHost,
    }
    const outcome = await runShardSet(run)
    if (isDropped() || outcome.kind === 'dropped') return droppedGate()
    if (outcome.kind === 'unreachable') return fallback(`shard node ${outcome.node} unreachable`)
    return outcome.result
  } finally {
    open = false
    if (nodes.length === 1 && demanded) deps.clearDemand(nodes[0])
    void giveBackMachines()
    drop(nodes)
    local?.release()
    // Leases are released first: the flake-row harvest is telemetry; its fault is one line, never a gate verdict.
    try {
      const written =
        !isDropped() && existsSync(req.logPath) ? readFileSync(req.logPath).subarray(logStart) : ''
      recordShardFlakeRows(written.toString(), process.env, line =>
        deps.log(`merge-batch: ${line}`),
      )
    } catch (err) {
      deps.log(
        `merge-batch: WARN: shard flake rows not harvested (${errLine(err)}); no ledger write`,
      )
    }
  }
}

// --- Tip work off the merge host (merge-train-local-pins-e42af462) -------------------------------------------------

/**
 * Where merge-gate tip planning and the post-merge full sweep run. `local`: this host (pool off, the registry
 * enables `local`, or a `node --test` run without an explicit KOVO_COMPUTE_POOL, which never reads the operator's
 * registry). `pool`: the registry parks `local`, so the work runs on a pool node (`runOnPoolTip`) and never here.
 * `unplaced`: an unreadable registry (fail closed: no local run, no verdict).
 */
export type TipExecutor =
  | { readonly kind: 'local' }
  | { readonly kind: 'pool' }
  | { readonly kind: 'unplaced'; readonly reason: string }

export function tipExecutor(env: NodeJS.ProcessEnv = process.env): TipExecutor {
  if (underTestRunner(env) && !env.KOVO_COMPUTE_POOL?.trim()) return { kind: 'local' }
  try {
    return isLocalNodeDisabled(undefined, env) ? { kind: 'pool' } : { kind: 'local' }
  } catch (err) {
    return { kind: 'unplaced', reason: `pool registry unreadable (${errLine(err)})` }
  }
}

/** One command in a pool node's detached worktree of `tipSha` (`pool-scheduler.mjs remote-gate`). */
export interface PoolTipRun {
  readonly repo: string
  readonly tipSha: string
  /** Exported on the node as KOVO_CONTRACT_BASE / KOVO_GATE_BASE_REF (remote-gate `--base-sha`). */
  readonly baseSha: string
  /** Exported on the node as KOVO_MERGE_STREAM_BASE (remote-gate `--base-ref`). */
  readonly baseRef: string
  /** Shell command run in the tip worktree. */
  readonly cmd: string
  /** The pick's and the node's combined output are appended here. */
  readonly logPath: string
  readonly label: string
  /** Wall clock after which the run's process group is killed (an inconclusive 128 + n); null: remote-gate's own. */
  readonly timeoutMs: number | null
  /** The lane of the gate it plans or runs for: a speculative one's pick yields to a landing's waiting Docker suite. */
  readonly priorityLane: GatePriorityLane
  /** Aborted once nobody wants the answer: the run is cancelled, or never placed (absent: never). */
  readonly dropped?: AbortSignal | null
}
/**
 * `ran`: the node ran it; `status` is remote-gate's shell status (75 = no gate ran, 124 / > 128 = killed: read it
 * through merge-infra-verdict `gateVerdict`). `unplaced`: no pool node took it (nothing ran anywhere).
 */
export type PoolTipOutcome =
  | { readonly kind: 'ran'; readonly node: string; readonly status: number }
  | { readonly kind: 'unplaced'; readonly cause: MissCause; readonly reason: string }
/** Why no pool answer: `capacity` = the pick waited on pool headroom (a later or held node can serve it), else `fault`. */
export type MissCause = 'capacity' | 'fault'

const POOL_SCHEDULER = new URL('../pool-scheduler.mjs', import.meta.url).pathname
const shellQuote = (v: string) => `'${v.replace(/'/g, `'\\''`)}'`

/**
 * Run `o.cmd` on a pool node at `o.tipSha`: a lease-recording remote-only pick (`pick --job merge-gate
 * --exclude-node local`), heartbeated while `remote-gate` runs, released after. Never runs anything on this host.
 */
export async function runOnPoolTip(o: PoolTipRun): Promise<PoolTipOutcome> {
  if (o.dropped?.aborted) return { kind: 'unplaced', cause: 'fault', reason: 'dropped' }
  const lib = await poolLibs()
  const argv = ['pick', '--job', 'merge-gate', '--exclude-node', 'local']
  argv.push('--priority', gatePickPriority(o.priorityLane), '--lease-pid')
  const pick = spawnSync(
    process.execPath,
    [POOL_SCHEDULER, ...argv, String(process.pid), '--json'],
    {
      cwd: o.repo,
      encoding: 'utf8',
      env: ensureKovoTmpEnv(process.env),
      maxBuffer: 16 << 20,
    },
  )
  const d = lib.parsePickDecision(pick.stdout)
  appendPickLog(o.logPath, String(pick.stderr ?? ''), d.leaseId, id => releaseLease(lib, id))
  if (d.action !== 'place' || !d.host || d.node === 'local') {
    if (d.leaseId) releaseLease(lib, d.leaseId)
    const why = d.reason || `no placement decision (exit ${pick.status ?? pick.signal})`
    const cause: MissCause = lib.isTransientWait(d) ? 'capacity' : 'fault'
    return { kind: 'unplaced', cause, reason: `pick: ${why}` }
  }
  const stop = lib.startLeaseHeartbeat(d.leaseId, { tag: 'merge-batch', log: say })
  try {
    return await runOnPoolNode(o, { name: d.node, host: d.host })
  } finally {
    stop()
    if (d.leaseId) releaseLease(lib, d.leaseId)
  }
}

/** Append a pick's stderr to the run log; a failed write releases the pick's lease (finally), then rethrows. */
export function appendPickLog(
  logPath: string,
  text: string,
  leaseId: string | null | undefined,
  release: (leaseId: string) => void,
): void {
  let logged = false
  try {
    appendFileSync(logPath, text)
    logged = true
  } finally {
    if (!logged && leaseId) release(leaseId)
  }
}

/** `o.cmd` at `o.tipSha` on a node the caller already holds (and heartbeats): `pool-scheduler.mjs remote-gate`. */
async function runOnPoolNode(
  o: PoolTipRun,
  node: Pick<ShardNode, 'name' | 'host'>,
): Promise<PoolTipOutcome> {
  const gate = [POOL_SCHEDULER, 'remote-gate', '--host', node.host, '--node-name', node.name]
  gate.push('--repo', o.repo, '--sha', o.tipSha, '--base-sha', o.baseSha)
  gate.push('--base-ref', o.baseRef, '--gate-cmd', o.cmd)
  appendFileSync(o.logPath, `[tip-on-pool] ${o.label}: node=${node.name} sha=${o.tipSha}\n`)
  const run = untilDropped(o.dropped ?? null, () =>
    spawnShardProcess([process.execPath, ...gate], o.logPath, { cwd: o.repo, env: {} }),
  )
  const timer = o.timeoutMs === null ? null : setTimeout(() => run.cancel(), o.timeoutMs)
  timer?.unref()
  const status = await run.done.finally(() => timer && clearTimeout(timer))
  return { kind: 'ran', node: node.name, status }
}

/** The line a tip-side plan CLI prints its one JSON answer on (stdout); read back from the pool run's log. */
const TIP_PLAN_MARKER = 'KOVO_TIP_PLAN '
/** Print a tip-side plan CLI's answer (`planOnPoolTip` reads the last such line). */
export function emitTipPlan(value: unknown): void {
  process.stdout.write(`${TIP_PLAN_MARKER}${JSON.stringify(value)}\n`)
}
export type PoolTipPlan =
  | { readonly kind: 'planned'; readonly node: string; readonly value: unknown }
  | { readonly kind: 'failed'; readonly cause: MissCause; readonly reason: string }

/** Plan wall clock on a node (the tip checkout's `--print-plan` / inventory / graph walk), as the local plan's. */
const POOL_PLAN_TIMEOUT_MS = 120_000

/**
 * Run a tip-side plan CLI (`cmd` prints `emitTipPlan`) on a pool node: its parsed answer, or why there is none
 * (unplaced, a non-zero / killed run, no answer line). The plan log is scratch, removed after.
 */
export function planOnPoolTip(o: Omit<PoolTipRun, 'logPath' | 'timeoutMs'>): Promise<PoolTipPlan> {
  return planOnPool(o, runOnPoolTip)
}

/** `planOnPoolTip` with `o.cmd` run on `node`, already held by the caller (no pick). */
function planOnPoolNode(
  o: Omit<PoolTipRun, 'logPath' | 'timeoutMs'>,
  node: ShardNode,
): Promise<PoolTipPlan> {
  return planOnPool(o, r => runOnPoolNode(r, node))
}

async function planOnPool(
  o: Omit<PoolTipRun, 'logPath' | 'timeoutMs'>,
  runOn: (r: PoolTipRun) => Promise<PoolTipOutcome>,
): Promise<PoolTipPlan> {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-pool-tip-plan-'))
  const logPath = join(dir, 'plan.log')
  try {
    writeFileSync(logPath, '')
    const r = await runOn({ ...o, logPath, timeoutMs: POOL_PLAN_TIMEOUT_MS })
    if (r.kind === 'unplaced') return { kind: 'failed', cause: r.cause, reason: r.reason }
    const log = readFileSync(logPath, 'utf8')
    forwardGraphCacheLines(log)
    const lines = log.split('\n')
    let parseError: string | undefined
    // The tip plan is printed only by a run that exited 0; any other exit names no plan.
    const plan = verdictExitsReading([0], () => {
      const line = lines.findLast(l => l.startsWith(TIP_PLAN_MARKER))
      if (line === undefined) return null
      try {
        const value: unknown = JSON.parse(line.slice(TIP_PLAN_MARKER.length))
        return { value }
      } catch (err) {
        parseError = `plan line unreadable (${errLine(err)})`
        return null
      }
    })
    const verdict = gateVerdict(r.status, `${o.label} on ${r.node}`, plan)
    if (verdict.kind === 'inconclusive') {
      const context = parseError ?? lines.filter(Boolean).slice(-3).join(' | ')
      const reason = context ? `${verdict.detail}: ${context}` : verdict.detail
      return { kind: 'failed', cause: 'fault', reason }
    }
    return { kind: 'planned', node: r.node, value: verdict.value.value }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** The pool-run fields of a gate request. */
const tipOf = (req: ShardedGateRequest) => ({
  repo: req.repo,
  tipSha: req.tipSha,
  baseSha: req.baseSha,
  baseRef: req.baseRef,
  dropped: req.dropped,
  priorityLane: req.priorityLane,
})

/** `node scripts/lib/remote-sharded-gate.mts tip-plan`: this checkout's gate selection (`planOnPoolTip`). */
async function cli(argv: readonly string[]): Promise<number> {
  if (argv[0] !== 'tip-plan' || argv.length !== 1)
    throw new Error('usage: remote-sharded-gate.mts tip-plan')
  emitTipPlan(await selectInCheckout(process.cwd(), ensureKovoTmpEnv(process.env)))
  return 0
}

const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  cli(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    (err: unknown) => {
      process.stderr.write(`remote-sharded-gate: ${errLine(err)}\n`)
      process.exitCode = 2
    },
  )
}
