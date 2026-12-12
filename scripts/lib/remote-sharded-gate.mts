/**
 * Merge-gate K-node sharded remote gate: the merge-batch transport over the EXISTING sharding primitives.
 *
 * Sharding semantics are not re-implemented here: `worker-gate.sh --shard k/K` already runs the static /
 * strict-scope / prod-deps / tsc / unwired phases only on shard 1 (fast-test shard k everywhere), and
 * `remote-sharded-gate.mjs` owns the exact-disjoint-cover plan (`planGateShards`) and the fail-closed
 * per-shard verdict/count aggregation (`aggregateGateShards`). This adapter only:
 *   1. leases EVERY online headless pool node passing pool-headroom SHARD_GATE_MIN_HEADROOM (K = their count),
 *      recording each pick's probed free capacity (effective free ratio x usable cores). K < 2 of >= 2 online
 *      headless nodes records the merge-gate `gateDemand` (pool-gate-demand, GATE-CAPACITY=a) in the SAME locked
 *      placement transaction (pool-leases `transactPlacement`), so non-gate heavy admissions pause; the gate then
 *      re-probes every merge-gate placement poll only while the wait can still pay for itself: elapsed < the
 *      predicted fast-suite savings of K=2 over one node (`predictFastSuiteMs` over the selection and the same
 *      gate timings the balancer packs by, best pick's capacity), capped by the merge-gate placement wait and
 *      GATE_DEMAND_TTL_MS (no new constant). It logs `SHARD_GATE_DEMAND nodes= waited_ms= outcome=sharded|single
 *      predicted_single_ms= predicted_sharded_ms= bound_ms=` in the gate header and GATE_TIMING. Still K < 2 =>
 *      `null`: the caller's single-node gate runs unchanged (a ledger throw while placing releases what it
 *      picked and never waits);
 *   2. resolves the authoritative gate scope (`worker-gate.sh --print-plan`) in a temp tip worktree and
 *      shards every scope whose fast suites run (full, or a scoped graph / scripts selection; a docs-only
 *      scope runs no fast suites and stays on one node). That is the gate's ONE lane decision: shards get no
 *      `--full`, and the lane + selected/total head the gate log (`[sharded-gate] FAST_LANE=`) and GATE_TIMING:
 *      the selected runnable files are LPT-packed by historical gate timings weighted by each node's capacity
 *      (`gate-shard-balance.mts`: a busier node gets proportionally less predicted ms; K and the per-node
 *      weights head the gate log and GATE_TIMING) and every shard gets its explicit list (`--shard-files`),
 *      proven an exact disjoint cover of the selection;
 *   3. ships the merged tip to all K nodes in parallel through `pool-scheduler.mjs remote-gate` (git bundle,
 *      tsc seeds, stamped build/ reuse, and node 1's green tsc buildinfo pull-back/promotion all stay there);
 *   4. fails fast: the first non-zero shard cancels its siblings (process-group SIGTERM, SIGKILL after a
 *      grace), and its exact failing test lines head the unified gate log. A shard exiting 75 (node
 *      unreachable before its gate ran) cancels the rest and falls back to the single-node gate;
 *   5. logs one `GATE_TIMING` line (merge-batch harvests the shards' `GATE_FILE_MS` timings from the gate log).
 */
import { spawn, spawnSync } from 'node:child_process'
import {
  appendFileSync,
  closeSync,
  existsSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
} from 'node:fs'
import { join } from 'node:path'
import {
  balanceShardsByCapacity,
  predictFastSuiteMs,
  readGateTimings,
  readShard1PreloadMs,
} from './gate-shard-balance.mts'
import { formatGateTiming, sampleGateLog } from './gate-timing-report.mts'
import { GATE_DEMAND_TTL_MS } from './pool-gate-demand.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import { DEFAULT_GATE_CMD } from './merge-batch-landing.mts'

export const SHARD_MIN_NODES = 2
/** Cancelled shards get this long after SIGTERM (remote cleanup traps) before their group is SIGKILLed. */
export const SHARD_CANCEL_GRACE_MS = 5_000
const FAILING_LINE_RE = /^\s*FAIL\s.*$|^worker-gate: FAILED_PHASES=.*$/gm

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
  /** Gate timings store (`gate-shard-balance.mts`) the shard balancer reads. */
  readonly timingsPath: string
}
export interface Shard {
  readonly node: ShardNode
  readonly spec: string
  readonly logPath: string
  /** The coordinator-balanced fast-test files this shard runs (`--shard-files`). */
  readonly files: readonly string[]
}
/** The merged tree's ONE lane decision (`worker-gate.sh --print-plan`) for every lane whose fast suites run. */
export type ShardLane = 'full' | 'graph' | 'scripts-only'
const SHARD_LANES: ReadonlySet<string> = new Set<ShardLane>(['full', 'graph', 'scripts-only'])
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
    }
  | { readonly kind: 'fallback'; readonly reason: string }
type SelectedFiles = Extract<GateSelection, { kind: 'selected' }>
export type ShardPlan =
  | {
      readonly kind: 'planned'
      readonly lane: ShardLane
      /** The lane classifier's reason (why full, or what the graph / scripts selection covered). */
      readonly reason: string
      /** Selected fast-test files across all shards / the runnable fast-test inventory. */
      readonly files: number
      readonly total: number
      readonly expected: Record<string, number>
      readonly lists: Record<string, readonly string[]>
    }
  | { readonly kind: 'fallback'; readonly reason: string }
  | { readonly kind: 'invalid'; readonly reason: string }
/** One shard-node placement round: the leased picks, and whether its final pick recorded a gate demand. */
export interface ShardPlacement {
  readonly nodes: ShardNode[]
  /**
   * The round ended below SHARD_MIN_NODES of >= SHARD_MIN_NODES online headless nodes and its wait recorded the
   * merge-gate `gateDemand` in the placement ledger (non-gate heavy admissions pause, so a re-probe may shard).
   */
  readonly demand: boolean
}
/** Gate-demand re-probe ceilings: re-place every `pollMs` while elapsed < min(maxMs, predicted savings). */
export interface ShardDemandWait {
  readonly maxMs: number
  readonly pollMs: number
}
export interface ShardHandle {
  readonly done: Promise<number>
  cancel(): void
}
/** Every seam is required; `defaultShardedGateDeps()` is the production wiring. */
export interface ShardedGateDeps {
  /** Lease every online headless node passing SHARD_GATE_MIN_HEADROOM, best first (< 2 records a gate demand). */
  placeNodes(): Promise<ShardPlacement>
  /** The merge-gate placement wait / poll (merge-gate-placement `placementTunables`), max capped by GATE_DEMAND_TTL_MS. */
  demandWait(): Promise<ShardDemandWait>
  sleep(ms: number): Promise<void>
  now(): number
  release(node: ShardNode): void
  heartbeat(node: ShardNode): () => void
  /** Resolve the merged tip's fast-test selection (called at most once per gate, only when it is needed). */
  selectFiles(req: ShardedGateRequest): Promise<GateSelection>
  /** Plan K = capacities.length shards of `selection`; shard i's predicted ms is weighted by capacities[i]. */
  planShards(
    req: ShardedGateRequest,
    capacities: readonly number[],
    selection: SelectedFiles,
  ): Promise<ShardPlan>
  shardArgv(req: ShardedGateRequest, shard: Shard): readonly string[]
  spawnShard(argv: readonly string[], logPath: string): ShardHandle
  log(message: string): void
}
export interface ShardedGateResult {
  readonly ok: boolean
  readonly host: string
  readonly rc: number
  readonly logPath: string
}

interface PoolNode {
  readonly name: string
  readonly online?: boolean
  readonly local?: boolean
  readonly interactive?: boolean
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
  /** pool-scheduler remote-gate: ssh / remote repo unreachable before the gate ran (never a gate failure). */
  REMOTE_UNREACHABLE_EXIT_CODE: number
  /** pool-headroom: the per-shard-node effective headroom floor. */
  SHARD_GATE_MIN_HEADROOM: number
  probePool(o: { nodes: readonly PoolNode[] }): Promise<{ nodes: PoolNode[] }>
  loadPoolConfig(): PoolNode[]
  selectNode(nodes: PoolNode[], job: string, inflight: unknown, o: object): object
  leaseTtlMs(job: string): number
  /** pool-leases: the file ledger is off (KOVO_POOL_LEASES_OFF / test runner): no gate demand is ever recorded. */
  leasesDisabled(): boolean
  /** merge-gate-placement: the single-node gate's bounded placement wait / poll, in seconds. */
  placementTunables(): { maxSec: number; pollSec: number }
  JOB_PROFILES: Record<string, { cores: number; ramGb: number; containers: number }>
  transactPlacement(o: {
    jobKind: string
    now: number
    trackGateDemand: boolean
    select: (s: PlacementState) => object
    lease: () => object
  }): { decision: object; lease: { id: string } | null }
  withContainerReservations(nodes: PoolNode[], leases: readonly unknown[], now: number): PoolNode[]
  releasePlacementLease(id: string): boolean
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
 * Leased picks of every distinct online headless node passing SHARD_GATE_MIN_HEADROOM, best first. With >= 2 online
 * headless nodes and a live ledger, a pick that waits while fewer than SHARD_MIN_NODES are held records the gate
 * demand in its own placement transaction (pool-gate-demand `nextGateDemand`; any remote place clears it). A probe
 * failure, a ledger throw, or a pick without a probed capacity releases every lease taken and returns no nodes
 * and no demand (single-node gate, no wait).
 */
async function placeHeadlessNodes(lib: PoolLibs): Promise<ShardPlacement> {
  let nodes: PoolNode[]
  try {
    nodes = (await lib.probePool({ nodes: lib.loadPoolConfig() })).nodes
  } catch (err) {
    say(`merge-batch: sharded gate pool probe failed (${errLine(err)})`)
    return { nodes: [], demand: false }
  }
  const headless = nodes.filter(n => n?.online && !n.local && !n.interactive)
  const prof = lib.JOB_PROFILES['merge-gate']
  const track = headless.length >= SHARD_MIN_NODES && !lib.leasesDisabled()
  const picked: ShardNode[] = []
  try {
    return { nodes: picked, demand: placeInto(lib, headless, prof, picked, track) }
  } catch (err) {
    say(
      `merge-batch: sharded gate placement failed (${errLine(err)}); releasing ${picked.length} lease(s)`,
    )
    for (const p of picked) releaseLease(lib, p.leaseId)
    return { nodes: [], demand: false }
  }
}

/** Fill `picked`; true when the final pick waited with gate-demand tracking on (the ledger recorded a demand). */
function placeInto(
  lib: PoolLibs,
  headless: readonly PoolNode[],
  prof: { cores: number; ramGb: number; containers: number },
  picked: ShardNode[],
  track: boolean,
): boolean {
  while (picked.length < headless.length) {
    const taken = new Set(picked.map(p => p.name))
    const now = Date.now()
    const tracked = track && picked.length < SHARD_MIN_NODES
    const { decision, lease } = lib.transactPlacement({
      jobKind: 'merge-gate',
      now,
      trackGateDemand: tracked,
      select: ({ lastPlacedAt, leases, inflightByNode }) =>
        lib.selectNode(
          lib.withContainerReservations(
            headless.filter(n => !taken.has(n.name)),
            leases,
            now,
          ),
          'merge-gate',
          inflightByNode,
          { minHeadroom: lib.SHARD_GATE_MIN_HEADROOM, lastPlacedAt },
        ),
      lease: () => ({
        jobKind: 'merge-gate',
        pid: process.pid,
        caller: 'merge-batch:sharded-gate',
        ttlMs: lib.leaseTtlMs('merge-gate'),
        cores: prof.cores,
        ramGb: prof.ramGb,
        containers: prof.containers,
      }),
    })
    const d = lib.parsePickDecision(
      JSON.stringify({ ...decision, ...(lease ? { leaseId: lease.id } : {}) }),
    )
    if (d.action !== 'place' || !d.host || taken.has(d.node)) {
      if (d.leaseId) releaseLease(lib, d.leaseId)
      return tracked && d.action !== 'place'
    }
    let capacity: number
    try {
      capacity = probedCapacity(decision, d.node)
    } catch (err) {
      releaseLease(lib, d.leaseId)
      throw err
    }
    picked.push({ name: d.node, host: d.host, leaseId: d.leaseId, capacity })
  }
  return false
}

/** Fast-suite ms of the selection on one node of `capacity` vs K=SHARD_MIN_NODES such nodes (0/0: unshardable). */
function predictSavings(
  deps: ShardedGateDeps,
  selection: GateSelection,
  timings: ReadonlyMap<string, number>,
  preloadMs: number,
  capacity: number,
): { singleMs: number; shardedMs: number } {
  if (selection.kind !== 'selected' || selection.files.length < SHARD_MIN_NODES)
    return { singleMs: 0, shardedMs: 0 }
  try {
    return predictFastSuiteMs(selection.files, capacity, SHARD_MIN_NODES, timings, preloadMs)
  } catch (err) {
    deps.log(`merge-batch: sharded gate savings unpredictable (${errLine(err)}); no demand wait`)
    return { singleMs: 0, shardedMs: 0 }
  }
}

/**
 * Place shard nodes; a round that recorded a gate demand releases its picks and re-places while
 * elapsed < bound, sleeping min(`pollMs`, bound - elapsed) (the paused admissions let headroom drain back).
 * The bound is re-derived every probe: min(`maxMs`, predicted single-node minus K=2 fast-suite ms), using the
 * latest round's best pick capacity (a round without picks keeps the last one; none yet => `maxMs`). Selection
 * time counts as waited. `demand` is the `SHARD_GATE_DEMAND` line when a demand was recorded, else null.
 */
async function placeWithDemandWait(
  deps: ShardedGateDeps,
  req: ShardedGateRequest,
  select: () => Promise<GateSelection>,
): Promise<{ nodes: ShardNode[]; demand: string | null }> {
  const first = await deps.placeNodes()
  if (!first.demand || first.nodes.length >= SHARD_MIN_NODES)
    return { nodes: first.nodes, demand: null }
  const { maxMs, pollMs } = await deps.demandWait()
  const t0 = deps.now()
  const selection = await select()
  const timings = selection.kind === 'selected' ? readGateTimings(req.timingsPath) : new Map()
  const preloadMs = selection.kind === 'selected' ? readShard1PreloadMs(req.timingsPath) : 0
  let round = first
  let capacity: number | null = null
  let predicted: { singleMs: number; shardedMs: number } | null =
    selection.kind === 'selected' ? null : { singleMs: 0, shardedMs: 0 }
  let bound = maxMs
  for (;;) {
    const best: number | null = round.nodes[0]?.capacity ?? capacity
    if (best !== null && best !== capacity) {
      capacity = best
      predicted = predictSavings(deps, selection, timings, preloadMs, best)
    }
    bound = predicted
      ? Math.max(0, Math.min(maxMs, predicted.singleMs - predicted.shardedMs))
      : maxMs
    const elapsed = deps.now() - t0
    if (!round.demand || round.nodes.length >= SHARD_MIN_NODES || elapsed >= bound) break
    for (const n of round.nodes) deps.release(n)
    await deps.sleep(Math.min(pollMs, bound - elapsed))
    round = await deps.placeNodes()
  }
  const outcome = round.nodes.length >= SHARD_MIN_NODES ? 'sharded' : 'single'
  const waited = Math.max(0, Math.round(deps.now() - t0))
  const ms = (v: number | undefined) => (v === undefined ? '-' : String(Math.round(v)))
  const prediction =
    `predicted_single_ms=${ms(predicted?.singleMs)} predicted_sharded_ms=${ms(predicted?.shardedMs)} ` +
    `bound_ms=${Math.round(bound)}`
  return {
    nodes: round.nodes,
    demand: `SHARD_GATE_DEMAND nodes=${first.nodes.length} waited_ms=${waited} outcome=${outcome} ${prediction}`,
  }
}

/** A place decision's free core-equivalents: `effectiveFreeRatio` x `headroom.usableCores` (selectNode output). */
function probedCapacity(decision: object, node: string): number {
  const d = decision as { effectiveFreeRatio?: unknown; headroom?: { usableCores?: unknown } }
  const ratio = d.effectiveFreeRatio
  const cores = d.headroom?.usableCores
  const capacity = typeof ratio === 'number' && typeof cores === 'number' ? ratio * cores : NaN
  if (!Number.isFinite(capacity) || capacity <= 0)
    throw new Error(`pick for ${node} carries no probed free capacity`)
  return capacity
}

/** `name:w,...` with w = capacity relative to the roomiest node (2 decimals): the logged per-node weights. */
function formatShardWeights(nodes: readonly ShardNode[]): string {
  const max = Math.max(...nodes.map(n => n.capacity))
  return nodes.map(n => `${n.name}:${(n.capacity / max).toFixed(2)}`).join(',')
}

function git(repo: string, args: string[]): { ok: boolean; err: string } {
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
  return { ok: r.status === 0, err: String(r.stderr ?? r.error ?? '').trim() }
}

/** Authoritative scope -> selected runnable fast-test files, resolved in a throwaway worktree of the merged tip. */
async function selectInTipWorktree(req: ShardedGateRequest): Promise<GateSelection> {
  const lib = await poolLibs()
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-sharded-gate-plan-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    const add = git(req.repo, ['worktree', 'add', '--quiet', '--detach', wt, req.tipSha])
    if (!add.ok) return { kind: 'fallback', reason: `plan worktree failed: ${add.err}` }
    linkWorktreeDeps(req.repo, wt)
    const env = ensureKovoTmpEnv({
      ...process.env,
      KOVO_GATE_SHARD_CHILD: '1',
      KOVO_GATE_SHARD_NODES: '0',
      KOVO_CONTRACT_BASE: req.baseSha,
      KOVO_GATE_BASE_REF: req.baseSha,
      KOVO_MERGE_STREAM_BASE: req.baseRef,
      KOVO_MERGE_BATCH_TIP: req.tipSha,
    })
    const p = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan'], {
      cwd: wt,
      env,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    })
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
    const inv = lib.planGateShards({ root: wt, total: 1, env })
    if (!inv.ok) return { kind: 'fallback', reason: inv.reason }
    const scoped = new Set(scopedList ? (scope.scopedTestFiles as unknown[]).map(String) : inv.all)
    return {
      kind: 'selected',
      lane,
      reason: String(scope.reason ?? ''),
      files: inv.all.filter(f => scoped.has(f)),
      total: inv.all.length,
    }
  } finally {
    git(req.repo, ['worktree', 'remove', '--force', wt])
    rmSync(wt, { recursive: true, force: true })
  }
}

/** Exact-cover shard plan of `selection`: LPT-packed by gate timings weighted by each node's capacity. */
async function planSelection(
  req: ShardedGateRequest,
  capacities: readonly number[],
  selection: SelectedFiles,
): Promise<ShardPlan> {
  const total = capacities.length
  const files = selection.files
  if (files.length < total)
    return {
      kind: 'fallback',
      reason: `${files.length} selected fast-test file(s) < ${total} shards`,
    }
  let lists: string[][]
  try {
    const timings = readGateTimings(req.timingsPath)
    const preloadMs = readShard1PreloadMs(req.timingsPath) // shard 1 also runs static/tsc (worker-gate --shard 1/K)
    lists = balanceShardsByCapacity(files, capacities, timings, preloadMs).map(s => s.files)
  } catch (err) {
    return { kind: 'invalid', reason: `shard balancing failed: ${(err as Error).message}` }
  }
  const c = (await poolLibs()).verifyExactCover(files, lists)
  if (!c.ok || lists.length !== total) {
    const why = `missing=${c.missing.length}, duplicated=${c.duplicated.length}`
    return {
      kind: 'invalid',
      reason: `shard plan is not an exact disjoint cover (${why}, extraneous=${c.extraneous.length})`,
    }
  }
  const spec = (i: number) => `${i + 1}/${total}`
  return {
    kind: 'planned',
    lane: selection.lane,
    reason: selection.reason,
    files: files.length,
    total: selection.total,
    expected: Object.fromEntries(lists.map((f, i) => [spec(i), f.length])),
    lists: Object.fromEntries(lists.map((f, i) => [spec(i), f])),
  }
}

/** The per-shard gate command: worker-gate's `--shard k/K` contract (static/tsc/unwired on k=1 only) + its files. */
export function shardGateCmd(gateCmd: string, spec: string, files: readonly string[]): string {
  return `KOVO_GATE_SHARD_CHILD=1 KOVO_GATE_SHARD_NODES=0 ${gateCmd} --shard ${spec} --shard-files ${files.join(',')}`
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
    shardGateCmd(req.gateCmd, shard.spec, shard.files),
  ]
}

/** Spawn one shard in its own process group, output to `logPath`; cancel() kills the whole group. */
export function spawnShardProcess(argv: readonly string[], logPath: string): ShardHandle {
  const fd = openSync(logPath, 'a')
  const child = spawn(argv[0], argv.slice(1), {
    detached: true,
    env: ensureKovoTmpEnv({ ...process.env }),
    stdio: ['ignore', fd, fd],
  })
  let killTimer: NodeJS.Timeout | null = null
  const done = new Promise<number>(resolveP => {
    child.on('error', err => {
      appendFileSync(logPath, `\n[sharded-gate] spawn failed: ${err.message}\n`)
      resolveP(127)
    })
    child.on('close', (code, signal) => {
      if (killTimer) clearTimeout(killTimer)
      resolveP(code ?? (signal ? 128 + 15 : 1))
    })
  }).finally(() => closeSync(fd))
  const signalGroup = (sig: NodeJS.Signals) => {
    if (child.pid === undefined || child.exitCode !== null || child.signalCode !== null) return
    try {
      process.kill(-child.pid, sig)
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
    }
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
 * rejection there would kill the batch before landing.
 */
export function defaultShardedGateDeps(libs: () => Promise<PoolLibs> = poolLibs): ShardedGateDeps {
  return {
    placeNodes: async () => placeHeadlessNodes(await libs()),
    demandWait: async () => {
      const t = (await libs()).placementTunables()
      return { maxMs: Math.min(t.maxSec * 1000, GATE_DEMAND_TTL_MS), pollMs: t.pollSec * 1000 }
    },
    sleep: ms => new Promise(resolveP => setTimeout(resolveP, ms)),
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
    shardArgv: remoteShardArgv,
    spawnShard: spawnShardProcess,
    log: say,
  }
}

function readLog(path: string): string {
  return existsSync(path) ? readFileSync(path, 'utf8') : ''
}

/**
 * Run the merge gate for `req` sharded across every leased headless node with shard headroom (K >= 2), packed by
 * each node's probed capacity. Resolves `null` when the
 * single-node gate must run instead (custom gate command, < 2 placeable nodes, a lane without fast suites, plan
 * unavailable, or a shard node unreachable); every lease taken here is released before returning.
 */
export async function runShardedRemoteGate(
  req: ShardedGateRequest,
  deps: ShardedGateDeps = defaultShardedGateDeps(),
): Promise<ShardedGateResult | null> {
  if (req.gateCmd !== DEFAULT_GATE_CMD) return null
  let selected: Promise<GateSelection> | null = null
  const select = () => (selected ??= deps.selectFiles(req))
  const { nodes, demand } = await placeWithDemandWait(deps, req, select)
  if (demand) {
    deps.log(`merge-batch: ${demand} for ${req.label}`)
    appendFileSync(req.logPath, `[sharded-gate] ${demand}\n`)
  }
  const fallback = (why: string) => {
    deps.log(`merge-batch: sharded gate skipped for ${req.label} (${why}); single-node gate`)
    return null
  }
  if (nodes.length < SHARD_MIN_NODES) {
    for (const n of nodes) deps.release(n)
    return fallback(`${nodes.length} headless node(s) with shard headroom`)
  }
  const stops = nodes.map(n => deps.heartbeat(n))
  try {
    const total = nodes.length
    const selection = await select()
    if (selection.kind === 'fallback') return fallback(selection.reason)
    const plan = await deps.planShards(
      req,
      nodes.map(n => n.capacity),
      selection,
    )
    if (plan.kind === 'fallback') return fallback(plan.reason)
    if (plan.kind === 'invalid') {
      appendFileSync(req.logPath, `[sharded-gate] FAIL: ${plan.reason}\n`)
      return { ok: false, host: 'sharded', rc: 1, logPath: req.logPath }
    }
    const shards: Shard[] = nodes.map((node, i) => ({
      node,
      spec: `${i + 1}/${total}`,
      logPath: `${req.logPath}.shard-${i + 1}`,
      files: plan.lists[`${i + 1}/${total}`] ?? [],
    }))
    const host = `sharded:${nodes.map(n => n.name).join('+')}`
    const fan = shards.map(s => `${s.spec}@${s.node.name}=${plan.expected[s.spec]}`).join(', ')
    const weights = `K=${total} weights=${formatShardWeights(nodes)}`
    const lane = `FAST_LANE=${plan.lane} selected=${plan.files}/${plan.total} (${plan.reason}) ${weights}`
    deps.log(`merge-batch: sharded gate for ${req.label}: ${lane} -> ${fan}`)
    appendFileSync(req.logPath, `[sharded-gate] ${lane}\n`)
    const handles = shards.map(s => deps.spawnShard(deps.shardArgv(req, s), s.logPath))
    let first = -1
    const codes = await Promise.all(
      handles.map((h, i) =>
        h.done.then(code => {
          if (code !== 0 && first < 0) {
            first = i
            handles.forEach((o, j) => j !== i && o.cancel())
          }
          return code
        }),
      ),
    )
    const outputs = shards.map(s => readLog(s.logPath))
    const timing = sampleGateLog('', outputs)
    const timingLine = `${formatGateTiming({
      phases: Object.entries(timing?.phases ?? {}),
      selected: plan.files,
      total: plan.total,
      shardsMs: (timing?.shardFastS ?? []).map(sec => sec * 1000),
    })} ${weights}${demand ? ` ${demand}` : ''}`
    deps.log(`merge-batch: ${timingLine}`)
    appendFileSync(req.logPath, `${timingLine}\n`)
    const section = (i: number) => {
      const note = first >= 0 && i !== first && codes[i] !== 0 ? ', cancelled' : ''
      const s = shards[i]
      return `\n==== shard ${s.spec} @ ${s.node.name} (exit ${codes[i]}${note})\n${outputs[i]}\n`
    }
    if (first >= 0) {
      const s = shards[first]
      const unreachable = codes[first] === (await poolLibs()).REMOTE_UNREACHABLE_EXIT_CODE
      const failing = outputs[first].match(FAILING_LINE_RE) ?? []
      const head = unreachable
        ? `[sharded-gate] shard ${s.spec} node ${s.node.name} unreachable; siblings cancelled\n`
        : `[sharded-gate] FAIL: shard ${s.spec} @ ${s.node.name} exited ${codes[first]}; ` +
          `siblings cancelled\n${failing.map(l => `  ${l.trim()}`).join('\n')}\n`
      const order = [first, ...shards.map((_, i) => i).filter(i => i !== first)]
      appendFileSync(req.logPath, head + order.map(section).join(''))
      if (unreachable) return fallback(`shard node ${s.node.name} unreachable`)
      return { ok: false, host, rc: codes[first], logPath: req.logPath }
    }
    const agg = (await poolLibs()).aggregateGateShards(
      shards.map((s, i) => ({ shard: s.spec, node: s.node.name, exitCode: 0, output: outputs[i] })),
      { expected: plan.expected },
    )
    const verdict = agg.ok ? 'PASS' : `FAIL\n${agg.errors.map(e => `  FAIL ${e}`).join('\n')}`
    appendFileSync(
      req.logPath,
      `[sharded-gate] ${verdict}\n${shards.map((_, i) => section(i)).join('')}`,
    )
    return { ok: agg.ok, host, rc: agg.ok ? 0 : 1, logPath: req.logPath }
  } finally {
    for (const stop of stops) stop()
    for (const n of nodes) deps.release(n)
  }
}
