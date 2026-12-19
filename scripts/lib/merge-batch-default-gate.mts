/**
 * merge-batch's default merge gate and its pool placement (moved out of scripts/merge-batch.mjs, which re-exports
 * every name here): leased pool-scheduler picks with a bounded transient re-pick, headless rescue, the solo fan-out /
 * bisect node pickers, the remote gate with one sibling retry, the leased local worktree gate, the sharded gate's
 * first-shard placement, and the gate tree cache / pre-enqueue attestation shortcuts.
 * With `local` parked in the compute-pool registry (`localGateState()`), no gate ever runs on this host: `auto` and
 * `off` behave like `force` (an unplaceable / unreachable remote is a typed GATE_UNAVAILABLE retry).
 */
import { spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { formatGatePlacementLine, planGatePlacement } from './merge-gate-load-placement.mts'
import { localGateReason, writeGateLogPlacement } from './merge-gate-log-placement.mts'
import { drainUnhealthyGateNodes } from './gate-worker-health.mts'
import { leaseLocalGate } from './merge-gate-local-lease.mts'
import { gateOutcome, logTailSince, runLogged, type GateOutcome } from './merge-batch-gate-exit.mts'
import { shardFilesGateCmd, stageShardFilesList } from './merge-batch-shard-files.mts'
import { markScopedGatePass } from './post-merge-full-sweep-mark.mts'
import {
  type ChildExit,
  INFRA_FAULT_EXIT,
  gateVerdict,
  spawnSyncExit,
} from './merge-infra-verdict.mts'
import { promoteCheckoutSeeds } from './tsc-seed.mts'
import { buildReusable, type BuildCache } from './merge-batch-build-cache.mts'
import { WORKTREE_DEP_LINKS, linkWorktreeDeps } from './link-worktree-deps.mts'
import { identityEnv, mergeGateCmd } from './merge-batch-landing.mts'
import { gateCacheKey, lookupGateCache, recordGatePass } from './gate-tree-cache.mts'
import { ownSelectionMiss, resolveAttestedGate } from './pre-enqueue-tree-attestation.mts'
import { createTipPlans, type TipPlans, withTipPlan } from './merge-tip-plan.mts'
import { receiptSuites, recordMergeGatePassReceipt } from './merge-gate-pass-receipt.mts'
import {
  type FastImpactPlan,
  type FastImpactRequest,
  admitFastImpactGate,
} from './post-merge-full-sweep.mts'
import { GATE_TIMINGS_FILE, harvestGateLogTimings } from './gate-shard-balance.mts'
import { localFirstShard, remoteFirstShard } from './sharded-gate-first-shard.mts'
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'
import type { LocalGate } from './merge-batch-solo-fanout.mts'
import type { FirstShard, ShardedGateRequest, ShardedGateResult } from './remote-sharded-gate.mts'
import type { ShardRequest } from './merge-batch-shard-request.mts'
import { isShardRequest, shardRequestExports, withResidual } from './merge-batch-shard-request.mts'
import { formatGateCacheHitLine, formatGateStartLine } from './merge-batch-gate-log-lines.mts'
import { mergeLogFileName } from './merge-log-clock.mts'
import {
  isGatePriorityLane,
  mergeGateLaneCmd,
  type GatePriorityLane,
} from './gate-priority-lane.mts'
import { gateUnitRoleOfLane, type GateUnitRole } from './gate-unit-cache-store.mts'

type Env = NodeJS.ProcessEnv
const SCRIPT_DIR = join(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(SCRIPT_DIR, 'pool-scheduler.mjs')
export const REMOTE_UNREACHABLE = INFRA_FAULT_EXIT
const LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/
const short = (sha: string) => (sha ? sha.slice(0, 8) : '-')
const slug = (s: string) => s.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 60)
const say = (m: string) => void process.stderr.write(`${m}\n`)

export interface GitResult {
  readonly ok: boolean
  readonly status: number | null
  /** How git ended: only an `exited` run carries a git verdict code; a kill / spawn / ENOBUFS fault named none. */
  readonly exit: ChildExit
  readonly out: string
  readonly err: string
}
/** merge-batch's git runner: throws with git's last stderr lines on a non-zero exit unless `allowFail`. */
export function git(
  cwd: string,
  args: string[],
  { env, allowFail = false }: { env?: Env | undefined; allowFail?: boolean } = {},
): GitResult {
  const childEnv = ensureKovoTmpEnv(env ? { ...process.env, ...env } : process.env)
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: childEnv, maxBuffer: 64 << 20 })
  const tail = () => (r.stderr || '').trim().split('\n').slice(-3).join(' | ')
  if (r.status !== 0 && !allowFail)
    throw new Error(`git ${args.join(' ')} failed (${r.status}): ${tail()}`)
  return {
    ok: r.status === 0,
    status: r.status,
    exit: spawnSyncExit(r),
    out: (r.stdout || '').trim(),
    err: (r.stderr || '').trim(),
  }
}

/**
 * Whether a merge gate may run on this host: post-job-remote-offload `isLocalNodeDisabled` (the one registry reader)
 * parks `local` -> 'disabled'. An unreadable / malformed registry fails closed ('disabled', reported on stderr).
 */
export function localGateState(): LocalGate {
  try {
    return isLocalNodeDisabled() ? 'disabled' : 'enabled'
  } catch (err) {
    const msg = String((err as Error)?.message ?? err).split('\n')[0]
    say(`merge-batch: compute-pool registry unreadable (${msg}); no local gate (fail closed)`)
    return 'disabled'
  }
}

/** parsePickDecision() (merge-gate-placement.mjs): `host` is '' unless a remote node was placed. */
export interface PickDecision {
  readonly action: 'place' | 'wait'
  readonly host: string
  readonly leaseId: string
  readonly node: string
  readonly reason: string
  readonly bestNode: string
  readonly bestHeadroom: number | null
  readonly scores: readonly {
    readonly node: string
    readonly free: number
    readonly reserve: number
  }[]
}
type RenewLease = (id: string) => unknown
interface PlacementWaitOpts {
  readonly sleep?: ((ms: number) => Promise<void>) | undefined
  readonly now?: (() => number) | undefined
  readonly tag: string
}
const placement = (await import(new URL('./merge-gate-placement.mjs', import.meta.url).href)) as {
  parsePickDecision(stdout: unknown): PickDecision
  pickWithBoundedWait(
    pickOnce: () => PickDecision | Promise<PickDecision>,
    o: PlacementWaitOpts,
  ): Promise<PickDecision>
  startLeaseHeartbeat(
    id: string,
    o: { renew?: RenewLease | undefined; tag: string; log: (m: string) => void },
  ): () => void
}
const { parsePickDecision, pickWithBoundedWait, startLeaseHeartbeat } = placement

/** A probed pool node (pool-scheduler.mjs probePool) as these pickers read it. */
export interface PoolNode {
  readonly name: string
  readonly host?: string
  readonly online?: boolean
  readonly local?: boolean
  readonly interactive?: boolean
  readonly load1?: number
  readonly nproc?: number
}
interface NodeDecision {
  readonly action: string
  readonly effectiveFreeRatio?: number
}
type Inflight = Record<string, unknown>
interface PlacementLedgerView {
  readonly lastPlacedAt: Record<string, number>
  readonly leases: readonly object[]
  readonly inflightByNode: Inflight
}
const scheduler = (await import(new URL('../pool-scheduler.mjs', import.meta.url).href)) as {
  JOB_PROFILES: Record<string, { cores: number; ramGb: number; containers?: number }>
  leaseTtlMs(jobKind: string): number
  loadPoolConfig(): PoolNode[]
  resolveProfile(jobKind: string): { cores: number }
  probePool(o: { nodes: readonly PoolNode[] }): Promise<{ nodes: PoolNode[] }>
  pickWithLeases(
    state: { nodes: readonly PoolNode[] },
    o: { job: string; leasePid: number; nodeName?: string; excludeNode?: string },
    leaseOpts: { store?: object },
  ): { decision: NodeDecision; lease: { id: string } | null }
  selectNode(
    nodes: readonly PoolNode[],
    jobKind: string,
    inflightByNode?: Inflight,
    o?: { minHeadroom?: number; lastPlacedAt?: Record<string, number> },
  ): NodeDecision
}
type Transact = (o: {
  jobKind: string
  now: number
  select: (view: PlacementLedgerView) => NodeDecision
  lease: () => object
}) => { decision: NodeDecision; lease: { id: string } | null }
const leasesLib = (await import(new URL('./pool-leases.mjs', import.meta.url).href)) as {
  transactPlacement: Transact
  releasePlacementLease(id: string): unknown
  leasesDisabled(): boolean
  createMemoryLeaseStore(): object
  withContainerReservations(
    nodes: readonly PoolNode[],
    leases: readonly object[],
    now: number,
  ): PoolNode[]
}

/** `<Name>: <first message line>` of a caught error (stderr telemetry). */
const errorText = (err: unknown): string => {
  const e = err as Error | undefined
  return `${e?.name || 'Error'}: ${String(e?.message ?? err).split('\n')[0]}`
}

/**
 * Pick a merge-gate pool node: a parsePickDecision() decision `{ action, host, leaseId, reason, bestNode, ... }`.
 * `node` pins the pick to one pool node, `excludeNode` skips one (name or ssh host). `host` is '' unless a remote
 * node was placed; `leaseId` is the placement lease pool-scheduler recorded (the caller MUST releasePoolLease it).
 * In-process: the `pick --json` CLI's own probePool + pickWithLeases, owned by this process (no node child per
 * pick); a ledger-off run gets a fresh process-local store per pick, as each CLI child had. A config / probe throw is
 * reported and is a `pool_scheduler_failed` wait.
 */
export async function pickPoolHost({
  node = '',
  excludeNode = '',
}: { node?: string; excludeNode?: string } = {}): Promise<PickDecision> {
  try {
    const state = await scheduler.probePool({ nodes: scheduler.loadPoolConfig() })
    const pin = { ...(node ? { nodeName: node } : {}), ...(excludeNode ? { excludeNode } : {}) }
    const leaseOpts = leasesLib.leasesDisabled()
      ? { store: leasesLib.createMemoryLeaseStore() }
      : {}
    const pick = { job: 'merge-gate', leasePid: process.pid, ...pin }
    const { decision, lease } = scheduler.pickWithLeases(state, pick, leaseOpts)
    const leaseId = lease ? { leaseId: lease.id } : {}
    // The CLI's JSON line: its scores -> the gate log GATE_PLACEMENT header.
    return parsePickDecision(JSON.stringify({ job: 'merge-gate', ...decision, ...leaseId }))
  } catch (err) {
    say(`merge-batch: pool-scheduler pick failed (${errorText(err)})`)
    return { ...parsePickDecision('{}'), reason: 'pool_scheduler_failed' }
  }
}

/**
 * Headless rescue floor: below the scheduler's 15% gate floor, any online headless node >= 5% still beats `local`.
 * Gates run in kovo-gates.slice (CPUWeight 400 vs workers 100, worker-memcap SLICE_CAPS) with a 4800% quota on headless
 * nodes, while local's gate slice is capped at 1200%: a full gate took 250-295 s on local vs 100-145 s on a busy worker.
 * Same floor as SHARD_GATE_MIN_HEADROOM (pool-headroom.mjs).
 */
export const HEADLESS_RESCUE_MIN_RATIO = 0.05

/**
 * Pure: a merge-gate selectNode() decision over ONLINE headless (non-local, non-interactive) nodes only, admitted
 * down to `minRatio` headroom (normal capability / disk / Docker / core / RAM admission still applies).
 */
export function selectHeadlessRescue(
  nodes: readonly PoolNode[] | null | undefined,
  inflightByNode: Inflight = {},
  {
    lastPlacedAt = {},
    minRatio = HEADLESS_RESCUE_MIN_RATIO,
  }: { lastPlacedAt?: Record<string, number>; minRatio?: number } = {},
): NodeDecision {
  const headless = (nodes ?? []).filter(n => n?.online && !n.local && !n.interactive)
  return scheduler.selectNode(headless, 'merge-gate', inflightByNode, {
    minHeadroom: minRatio,
    lastPlacedAt,
  })
}

/**
 * Leased headless rescue for a merge gate the scheduler would run on `local` (or not place): probe the pool,
 * then ONE pool-leases transaction over selectHeadlessRescue(). Returns a parsePickDecision() shape; a config,
 * probe, or ledger error is reported on stderr and is a `headless_rescue_failed` wait (the caller goes local, or
 * returns GATE_UNAVAILABLE when `local` is disabled).
 */
export async function placeHeadlessRescue({
  probe = scheduler.probePool,
  loadNodes = scheduler.loadPoolConfig,
  transact = leasesLib.transactPlacement,
}: {
  probe?: typeof scheduler.probePool
  loadNodes?: () => PoolNode[]
  transact?: Transact
} = {}): Promise<PickDecision> {
  try {
    const nodes = drainUnhealthyGateNodes((await probe({ nodes: loadNodes() })).nodes) // TRAIN-RELIABILITY f
    const now = Date.now()
    const prof = scheduler.JOB_PROFILES['merge-gate']
    const { decision, lease } = transact({
      jobKind: 'merge-gate',
      now,
      select: ({ lastPlacedAt, leases, inflightByNode }) =>
        selectHeadlessRescue(
          leasesLib.withContainerReservations(nodes, leases, now),
          inflightByNode,
          { lastPlacedAt },
        ),
      lease: () => ({
        jobKind: 'merge-gate',
        pid: process.pid,
        caller: 'merge-batch:headless-rescue',
        ttlMs: scheduler.leaseTtlMs('merge-gate'),
        cores: prof.cores,
        ramGb: prof.ramGb,
        containers: prof.containers,
      }),
    })
    return parsePickDecision(
      JSON.stringify({ ...decision, ...(lease ? { leaseId: lease.id } : {}) }),
    )
  } catch (err) {
    say(`merge-batch: headless rescue failed (${errorText(err)})`)
    return { ...parsePickDecision('{}'), reason: 'headless_rescue_failed' }
  }
}

/** Release a pool-scheduler placement lease in-process (best-effort: a failed release only warns; leases also expire). */
export function releasePoolLease(leaseId: string): void {
  try {
    if (leaseId) leasesLib.releasePlacementLease(leaseId)
  } catch (err) {
    say(`merge-batch: warning: pool lease ${leaseId} release failed (${errorText(err)})`)
  }
}

/**
 * Fan-out placement over probePool() state: EVERY eligible headless remote for a merge gate; `local` is a candidate
 * only when < 2 remotes are eligible. Load-aware (lib/merge-gate-load-placement.mts): ranked by the scheduler's own CPU
 * load per core with the gate added, then headroom; a node whose load plus this gate's billed cores exceeds one per core
 * is skipped while another fits; `local` pads last. One
 * GATE_PLACEMENT stderr line per candidate. null when no remote is eligible (the gate's own placement applies).
 * Solo fan-out uses all picks; the bisect pins its two halves to the top-2 (one pick: both halves on it).
 */
export function pickSoloFanoutNodes(
  poolState: readonly PoolNode[] | { nodes?: readonly PoolNode[] } | null | undefined,
  { jobKind = 'merge-gate' }: { jobKind?: string } = {},
): string[] | null {
  const nodes = Array.isArray(poolState)
    ? poolState
    : ((poolState as { nodes?: readonly PoolNode[] })?.nodes ?? [])
  const cand = (n: PoolNode, d: NodeDecision | null) => ({
    name: n.local ? 'local' : n.name,
    local: !!n.local,
    probe: n,
    freeRatio: d?.effectiveFreeRatio ?? 0,
  })
  const remotes = nodes
    .filter(n => !n.local)
    .map(n => [n, scheduler.selectNode([n], jobKind)] as const)
    .filter(([, d]) => d?.action === 'place')
    .map(([n, d]) => cand(n, d))
  if (!remotes.length) return null
  // `local` pads only when the registry lists it (loadPoolConfig drops a disabled `local`): never invented.
  const pad = remotes.length >= 2 ? [] : nodes.filter(n => n.local).map(n => cand(n, null))
  const plan = planGatePlacement([...remotes, ...pad], scheduler.resolveProfile(jobKind).cores)
  for (const d of plan.decisions) say(`merge-batch: ${formatGatePlacementLine(d)}`)
  return [...plan.hosts]
}
export const pickBisectNodes = (
  poolState: Parameters<typeof pickSoloFanoutNodes>[0],
  o: Parameters<typeof pickSoloFanoutNodes>[1] = {},
): string[] | null => {
  const p = pickSoloFanoutNodes(poolState, o)
  return p && (p.length >= 2 ? p.slice(0, 2) : [p[0], p[0]])
}

/** Pure: map picked pool node names to SSH host aliases (`local` stays `local`; unknown names pass through). */
export function resolveBisectHosts(
  picked: readonly string[] | null,
  nodes: readonly PoolNode[] | null | undefined,
): string[] | null {
  if (!picked) return null
  const byName = new Map((nodes ?? []).map(n => [n.name, n]))
  return picked.map(name => (name === 'local' ? 'local' : (byName.get(name)?.host ?? name)))
}

/**
 * Fan-out / bisect placement: probe the pool once per round and resolve `pick`'s nodes to hosts. null (no eligible
 * remote, or a config/probe error) leaves gates on the gate's own remote/local placement; an error is reported on
 * stderr so it is never confused with "no eligible node".
 */
async function probeHosts(
  pick: (nodes: PoolNode[]) => string[] | null,
  what: string,
): Promise<string[] | null> {
  try {
    const nodes = scheduler.loadPoolConfig()
    return resolveBisectHosts(
      pick(drainUnhealthyGateNodes((await scheduler.probePool({ nodes })).nodes)),
      nodes,
    )
  } catch (err) {
    const e = err as Error | undefined
    const msg = String(e?.message ?? err)
      .split('\n')[0]
      .slice(0, 200)
    say(
      `merge-batch: ${what} placement failed (${e?.name || 'Error'}: ${msg}); using the gate's remote/local placement`,
    )
    return null
  }
}
export const defaultBisectHosts = () => probeHosts(pickBisectNodes, 'bisect')
export const defaultSoloFanoutHosts = () => probeHosts(pickSoloFanoutNodes, 'solo fan-out')

export interface DefaultGateOpts {
  readonly repo: string
  readonly base: string
  readonly stateDir: string
  readonly remoteGate: 'auto' | 'force' | 'off' | string
  readonly dryRun?: boolean
  readonly buildCache?: BuildCache | null
}
export interface DefaultGateIo {
  readonly runLogged?: typeof runLogged
  readonly sleep?: (ms: number) => Promise<void>
  readonly now?: () => number
  readonly renewLease?: RenewLease
  readonly headlessRescue?: () => Promise<PickDecision>
  /** The sharded gate + the (base, tip) plans its selection reads (merge-tip-plan.mts `plannedShardedGate`): one value, so
   * the gate's held plan and the sharded selection can never live in different registries. Absent = no sharded gate. */
  readonly planned?: PlannedShardedGate | null
  readonly fastImpactPlan?: (req: FastImpactRequest) => Promise<FastImpactPlan>
}
interface PlannedShardedGate {
  readonly shardedGate: (req: ShardedGateRequest) => Promise<ShardedGateResult | null>
  readonly tipPlans: TipPlans
}
export interface GateRequest {
  readonly baseSha: string
  readonly tipSha: string
  readonly label: string
  readonly hint?: string
  readonly host?: string
  /** The gate's selection as data (merge-batch-shard-request.mts): a re-gate's `select_base` / `full`, else default. */
  readonly shardRequest: ShardRequest
  /** Batch members (merge-train ticket branches): an all-p0 batch may gate FAST_IMPACT_P0. */
  readonly branches?: readonly string[]
  readonly onStarted?: () => void
  /** GATE-CPU-PRIORITY lane (gate-priority-lane.mts); a JS caller without a valid lane is refused, never defaulted. */
  readonly priorityLane: GatePriorityLane
}
export type GateResult = (GateOutcome | ShardedGateResult) & {
  readonly logPath: string
  readonly cached?: true
  readonly fault?: string
  readonly placeMs?: number
}

/**
 * Default gate: remote via pool-scheduler remote-gate (exit 75 => unreachable: one sibling headless node via
 * `pick --exclude-node`, then the local worktree gate), else local worktree gate. `local` disabled in the registry
 * (localGateState, read per gate): never the local worktree gate; no remote verdict => `unavailable` (retried).
 * A PASS already recorded in refs/notes/gate-cache for the identical tip tree + base tree + gate fingerprint
 * skips the run (scripts/lib/gate-tree-cache.mts); every fresh PASS goes to `recordGatePass` (never on --dry-run).
 * Every placement is a leased pool-scheduler pick (bounded re-pick on transient capacity waits): bisect pins and `local`
 * halves pick on their pinned node (`--node-name`; an unplaceable remote pin re-picks unpinned); leases are renewed every
 * 60s while a remote or scheduler-held local gate runs and always released (lib/merge-gate-placement.mjs).
 * io (tests): { runLogged } replaces the gate process runner (picks / releases run in-process); { sleep, now,
 * renewLease } replace the placement-wait clock / lease renewal. io.planned.shardedGate (runBatch: lib/remote-sharded-gate.mts)
 * shards every gate of every fast-suite lane (decided once on the merged tip) over the headless nodes with shard
 * headroom; with none, its shard 1 runs on this gate's own placement (`placeFirst`: a solo fan-out / bisect pin, a
 * remote pick, or `local()`) and remote shards late-join (null => the single-node gate below, same placement).
 */
export function makeDefaultGate(
  opts: DefaultGateOpts,
  io: DefaultGateIo = {},
): (req: GateRequest) => Promise<GateResult> {
  const runGate = io.runLogged || runLogged
  const customCmd = process.env.KOVO_MERGE_BATCH_GATE_CMD || ''
  const gateCmd = mergeGateCmd()
  const logDir = join(opts.stateDir, 'merge-logs')
  type LocalRun = (wt: string, env: Env) => Promise<number>
  // `run(wt, env)`: the gate child in the tip worktree (a sharded gate's local shard 1 spawns its shard command).
  async function local(
    {
      baseSha,
      tipSha,
      logPath,
      cmd = gateCmd,
    }: { baseSha: string; tipSha: string; logPath: string; cmd?: string },
    run: LocalRun = (wt, env) => runGate('bash', ['-c', cmd], { cwd: wt, logPath, env }),
  ): Promise<GateOutcome> {
    const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-gate-'))
    rmSync(wt, { recursive: true, force: true })
    try {
      git(opts.repo, ['worktree', 'add', '--quiet', '--detach', wt, tipSha])
      const reuse = buildReusable(opts.repo, baseSha, tipSha)
      linkWorktreeDeps(opts.repo, wt, [...WORKTREE_DEP_LINKS, ...(reuse.ok ? ['build'] : [])])
      if (!reuse.ok && existsSync(join(opts.repo, 'build'))) {
        say(
          `merge-batch: not sharing build/ with the gate worktree (${reuse.reason}); gate prebuilds fresh`,
        )
      }
      const env = {
        KOVO_CONTRACT_BASE: baseSha,
        KOVO_GATE_BASE_REF: baseSha,
        KOVO_MERGE_STREAM_BASE: opts.base,
        KOVO_MERGE_BATCH_TIP: tipSha,
      }
      const rc = await run(wt, env)
      const out = gateOutcome(rc, 'local') // exit 75 / a kill / a spawn failure: unavailable, never blame
      if (out.ok) {
        const seeds = promoteCheckoutSeeds(wt, tipSha, opts.base)
        for (const [slot, seed] of Object.entries(seeds))
          if (seed.promoted)
            say(`merge-batch: promoted the green gate ${slot} tsc buildinfo to ${seed.file}`)
          else if (seed.reason !== 'non_main_base' && seed.reason !== 'no_buildinfo')
            say(`merge-batch: ${slot} tsc seed not promoted (${seed.reason})`)
        // runMergeBatch owns the cache (promoted only once tipSha lands); bare makeDefaultGate callers never land.
        if (opts.buildCache && !opts.dryRun) opts.buildCache.stage(wt, tipSha)
      }
      return out
    } finally {
      git(opts.repo, ['worktree', 'remove', '--force', wt], { allowFail: true })
      rmSync(wt, { recursive: true, force: true })
    }
  }
  const markAt = (req: GateRequest) => ({
    repo: opts.repo,
    tipSha: req.tipSha,
    baseSha: req.baseSha,
    stateDir: opts.stateDir,
  })
  const idEnv = identityEnv(opts.repo, process.env)
  const timingsPath = join(opts.stateDir, GATE_TIMINGS_FILE)
  // The pre-pair seam fields (a JS caller passing a lone `shardedGate`) fail closed: a split pair memoizes the sharded
  // selection in a registry this gate never holds, so every sharded PASS would lose its suites receipt.
  for (const k of ['shardedGate', 'tipPlans'])
    if (Object.hasOwn(io, k))
      throw new TypeError(
        `makeDefaultGate: io.${k} is retired; pass io.planned = plannedShardedGate()`,
      )
  const shardedGate = io.planned?.shardedGate ?? null
  const tipPlans = io.planned?.tipPlans ?? createTipPlans() // no sharded gate: nothing shares this gate's plans
  const treeGit = (cwd: string, args: string[]) => git(cwd, args, { allowFail: true })
  const tipAt = (req: GateRequest) => ({
    repo: opts.repo,
    baseSha: req.baseSha,
    tipSha: req.tipSha,
    baseRef: opts.base,
  })
  // One tip plan per (base, tip) for the whole gate call: attestation, sharding and the PASS receipt share it.
  return async function gate(req) {
    return withTipPlan(tipPlans, tipAt(req), async (): Promise<GateResult> => {
      if (!isGatePriorityLane(req.priorityLane))
        throw new TypeError(
          `merge-batch gate ${req.label}: priorityLane must be landing|speculative|advisory`,
        )
      if (!isShardRequest(req.shardRequest))
        throw new TypeError(`merge-batch gate ${req.label}: shardRequest is off-contract`)
      const asked = req.shardRequest.kind !== 'default' // a re-gate's own selection: no attestation / FAST_IMPACT_P0
      const key = gateCacheKey(git, opts.repo, {
        baseSha: req.baseSha,
        tipSha: req.tipSha,
        gateCmd,
      })
      const cached = lookupGateCache(git, opts.repo, key)
      // A cached PASS does not record its fast lane: the tip owes the post-merge full sweep (unmarkable => run the gate).
      // A custom (hermetic) gate command has no fast lane to scope, like FAST_IMPACT_P0 admission below: never marked.
      const sweepMarks = !opts.dryRun && !customCmd
      const cacheMark =
        cached.hit && sweepMarks ? markScopedGatePass({ ...markAt(req), logPath: null }) : null
      if (cacheMark?.line) process.stderr.write(`[merge-batch] ${cacheMark.line}\n`)
      if (cached.hit && cacheMark?.ok !== false) {
        say(formatGateCacheHitLine(short(key.tree), short(key.baseTree), gateCmd))
        return { ok: true, host: 'cache', cached: true, rc: 0, logPath: '' }
      }
      // An exact-tree PRE_ENQUEUE_CHECK pass cuts the fast suites to the residual (lib/pre-enqueue-tree-attestation.mts).
      // One GATE_TREE_CACHE_* line per gate (`saved_tests=<n>`): a gate on its own selection never consults receipts.
      const att =
        customCmd || asked
          ? ownSelectionMiss(
              customCmd ? 'custom_gate_cmd' : `own_selection:${req.shardRequest.kind}`,
            )
          : await resolveAttestedGate({ ...tipAt(req), git: treeGit }, { plan: tipPlans.required })
      process.stderr.write(`[merge-batch] ${att.line}\n`)
      // FAST_IMPACT_P0 (lib/post-merge-full-sweep.mts): an all-p0 non-kernel batch gates on its bounded closure.
      const fast =
        customCmd || asked || att.hit || opts.dryRun
          ? null
          : await admitFastImpactGate(
              {
                repo: opts.repo,
                baseSha: req.baseSha,
                tipSha: req.tipSha,
                branches: req.branches ?? [],
              },
              { stateDir: opts.stateDir },
              io.fastImpactPlan,
            )
      if (fast?.line) process.stderr.write(`[merge-batch] ${fast.line}\n`)
      // A reduced gate (attested residual / FAST_IMPACT_P0 closure) shards its residual; on one node it runs `--shard 1/1
      // --shard-files-from <list>`: a staged file (scp'd to a remote gate), never argv (MAX_ARG_STRLEN).
      const request = withResidual(req.shardRequest, att.hit ? att.files : (fast?.files ?? null))
      const t = Date.now()
      let placeMs = 0 // LANDING_TIMING gate_place: gate call -> first single-node placement header (pick waits, rescue)
      const started = () => {
        if (req.onStarted) setImmediate(req.onStarted) // after this tick's gate child spawn
      }
      const placed = () => {
        placeMs ||= Date.now() - t
        started()
      }
      const list = request.kind === 'residual' ? stageShardFilesList(request.files) : null
      let r: GateResult
      let sharded = false // the verdict came from the sharded gate (its selection = the tip plan's)
      try {
        r = await placedGate(
          req,
          request,
          { placed, started, sharded: () => (sharded = true) },
          list,
        )
      } finally {
        list?.dispose()
      }
      harvestGateLogTimings(r.logPath, timingsPath) // per-file GATE_FILE_MS -> shard balancing (placement only)
      // A PASS on a non-full fast lane owes the post-merge full sweep (FAST_IMPACT_P0 tips are marked at admission).
      const mark =
        r.ok && sweepMarks && !fast?.files
          ? markScopedGatePass({ ...markAt(req), logPath: r.logPath })
          : null
      if (mark?.line) process.stderr.write(`[merge-batch] ${mark.line}\n`)
      if (mark && !mark.ok) {
        const fault = `scoped gate PASS without its post-merge sweep mark (${mark.line})`
        return {
          ok: false,
          unavailable: true,
          host: r.host,
          rc: r.rc,
          logPath: r.logPath,
          fault,
          placeMs,
        }
      }
      // A PASS receipt names the tip plan's selection: any lane for the sharded gate (it shipped exactly it), the full
      // lane (the whole runnable inventory) for a solo / unsharded default gate; a custom gate command never.
      if (!opts.dryRun && !customCmd) {
        const at = tipAt(req)
        const { label, branches = [] } = req
        const planned = await tipPlans.shardedSuites(at, request)
        const suites = receiptSuites(sharded ? 'sharded' : 'single_node', planned)
        const receipt = recordMergeGatePassReceipt(
          { ...at, git: treeGit, label, branches, outcome: r, suites },
          process.env,
        )
        process.stderr.write(`[merge-batch] ${receipt.line}\n`)
      }
      const kind = fast?.files ? 'fast_impact_p0' : att.hit ? 'attested_residual' : 'full'
      // A caller's own residual (the parity-pin closer gate) is a scoped verdict, never a recorded full-gate PASS.
      if (r.ok && !opts.dryRun && req.shardRequest.kind !== 'residual')
        recordGatePass(git, opts.repo, key, { host: r.host, env: idEnv, kind })
      return { ...r, placeMs }
    })
  }
  /**
   * hooks.placed(): a single-node gate child spawns this tick; hooks.started(): a sharded attempt began. `request`
   * (the sharded gate's and this one's selection); `shardList`: its residual staged as `--shard-files-from`.
   */
  async function placedGate(
    { baseSha, tipSha, label, hint, host: pinned, priorityLane }: GateRequest,
    request: ShardRequest,
    hooks: { placed(): void; started(): void; sharded(): void },
    shardList: { readonly path: string } | null,
  ): Promise<GateResult> {
    // The lane and the request env ride only on the spawned command: gate-cache keys see the bare `gateCmd`.
    const laneCmd = mergeGateLaneCmd(priorityLane, `${shardRequestExports(request)}${gateCmd}`)
    // A local gate reads the staged list in place; a remote gate gets it via `remote-gate --shard-files-from`.
    const localCmd = shardList ? shardFilesGateCmd(laneCmd, shardList.path) : laneCmd
    mkdirSync(logDir, { recursive: true })
    const logPath = join(logDir, mergeLogFileName(slug(label), Date.now()))
    // Every gate owns its log from the start (a placement wait included); GATE_PLACEMENT headers prepend above it.
    appendFileSync(logPath, `${formatGateStartLine(label, pinned, hint)}\n`)
    const mode = customCmd ? 'off' : opts.remoteGate
    // `force`, or `local` parked: an unplaced / unreachable remote is GATE_UNAVAILABLE, never a local gate.
    const localOff = localGateState() === 'disabled'
    const remoteOnly = mode === 'force' || localOff
    const unplacedFault = localOff
      ? { fault: 'local node disabled; no headless node placeable' }
      : {}
    const leases = new Set<string>()
    // One leased merge-gate pick (`pin`: { node, excludeNode }); `once` skips the bounded transient re-pick.
    const place = async (pin: { node?: string; excludeNode?: string }, once = false) => {
      const pickOnce = () => pickPoolHost(pin)
      const pick = once
        ? await pickOnce()
        : await pickWithBoundedWait(pickOnce, { sleep: io.sleep, now: io.now, tag: 'merge-batch' })
      if (pick.leaseId) leases.add(pick.leaseId)
      return pick
    }
    const drop = (id: string) => {
      if (leases.delete(id)) releasePoolLease(id)
    }
    const dropAll = () => {
      for (const id of [...leases]) drop(id)
    }
    // Every gate log starts with its GATE_PLACEMENT header (newest placement first: a sibling retry sits above).
    const header = (node: string, host: string, reason: string, p: PickDecision | null) =>
      writeGateLogPlacement(logPath, { node, host, reason, scores: p?.scores ?? [] })
    const mark = (node: string, host: string, reason: string, p: PickDecision | null) => {
      hooks.placed()
      header(node, host, reason, p)
    }
    // Headless-first: the scheduler chose `local` / could not place -> any online headless node >= 5% headroom.
    const rescued = async (pick: PickDecision) => {
      if (pick.host) return { pick, placedVia: '' }
      const rescue = await (io.headlessRescue || placeHeadlessRescue)()
      if (rescue.leaseId) leases.add(rescue.leaseId)
      if (!rescue.host) return { pick, placedVia: '' }
      if (pick.leaseId) drop(pick.leaseId)
      const was = pick.node || pick.reason || 'wait'
      say(
        `merge-batch: headless rescue placed ${label} on ${rescue.node || rescue.host} (scheduler: ${was})`,
      )
      return { pick: rescue, placedVia: `headless_rescue:${was}` }
    }
    // A held local pick is renewed like a remote one; else the one logged forced-lease path (lib/merge-gate-local-lease.mts).
    const leaseLocal = async (pick: PickDecision | null, retried: boolean) => {
      const held = pick?.action === 'place' && !pick.host && leases.has(pick.leaseId)
      const unlease = held
        ? startLeaseHeartbeat(pick.leaseId, { renew: io.renewLease, tag: 'merge-batch', log: say })
        : await leaseLocalGate({
            reason: mode === 'off' ? 'remote_gate_off' : 'no_remote_eligible',
            label,
          })
      return {
        unlease,
        reason: localGateReason({
          remoteGateOff: mode === 'off',
          held,
          retried,
          pickReason: pick?.reason,
        }),
      }
    }
    // Solo fan-out / bisect pins and `local` halves pick on that node; a remote pin that cannot place re-picks unpinned.
    const target = remoteOnly
      ? pinned && pinned !== 'local'
        ? pinned
        : ''
      : pinned || (hint === 'local' ? 'local' : '')
    // The ONE placement of a gate's first node: shard 1 of a zero-node sharded start, or the single-node gate.
    const placeTarget = async (): Promise<{ pick: PickDecision; placedVia: string }> => {
      const pinnedPick = target ? await place({ node: target }, target !== 'local') : null
      if (pinnedPick && target === 'local') return { pick: pinnedPick, placedVia: '' }
      return rescued(pinnedPick?.action === 'place' ? pinnedPick : await place({}))
    }
    // Sharded gate with no shard node at start: shard 1 goes exactly where this single-node gate would run it.
    const placeFirst = async (): Promise<FirstShard> => {
      const { pick, placedVia } = await placeTarget()
      if (pick.host) {
        leases.delete(pick.leaseId) // the sharded gate heartbeats + releases it with its own shard leases
        header(pick.node || pick.host, pick.host, placedVia || pick.reason || 'placed', pick)
        return remoteFirstShard(pick)
      }
      if (remoteOnly)
        return { kind: 'unavailable', host: 'no-headless-node', rc: REMOTE_UNREACHABLE }
      const { unlease, reason } = await leaseLocal(pick, false)
      header('local', 'local', reason, pick)
      const release = () => {
        unlease()
        dropAll()
      }
      return localFirstShard(
        pick,
        (shardCmd, shardLog, spawnNow) =>
          local(
            { baseSha, tipSha, logPath: shardLog },
            (wt, env) => spawnNow(['bash', '-c', shardCmd], shardLog, { cwd: wt, env }).done,
          ).then(o => o.rc),
        release,
      )
    }
    const shardedRun =
      shardedGate && mode !== 'off'
        ? shardedGate({
            repo: opts.repo,
            baseSha,
            tipSha,
            baseRef: opts.base,
            label,
            logPath,
            gateCmd,
            shardRequest: request,
            priorityLane,
            timingsPath,
            placeFirst,
          })
        : null
    // Its shards spawn only after async placement: the post-gate checks' blocking work may overlap that wait, and any
    // delay it adds to the shards is bounded by the post-gate time it takes off the critical path.
    if (shardedRun) hooks.started()
    const sharded = shardedRun ? await shardedRun.finally(dropAll) : null
    if (sharded) {
      header(sharded.host, sharded.host, 'sharded', null)
      hooks.sharded()
      return sharded
    }
    let host = ''
    let placedVia = ''
    let pick: PickDecision | null = null
    if (mode !== 'off') {
      ;({ pick, placedVia } = await placeTarget())
      host = pick.host
      const why =
        pick?.action === 'place' ? `placed ${pick.node || 'local'}` : pick?.reason || 'wait'
      const then = !remoteOnly
        ? 'gate runs locally'
        : `remote gate unavailable (${localOff ? 'local node disabled' : '--remote-gate force'})`
      if (!host && target !== 'local')
        say(`merge-batch: no headless pool node placeable for ${label} (${why}); ${then}`)
    }
    // The placement leases cover the whole gate (remote, sibling retry, or local fallback) and are always released.
    try {
      if (!host && remoteOnly) {
        if (mode === 'off') say(`merge-batch: local node disabled; no local gate for ${label}`)
        return {
          ok: false,
          unavailable: true,
          host: 'no-headless-node',
          rc: REMOTE_UNREACHABLE,
          logPath,
          ...unplacedFault,
        }
      }
      for (let attempt = 0; host && attempt < 2; attempt++) {
        mark(pick?.node || host, host, placedVia || pick?.reason || 'placed', pick)
        const r = await remote(host, pick?.leaseId, {
          tipSha,
          baseSha,
          label,
          logPath,
          cmd: laneCmd,
          shardList,
          role: gateUnitRoleOfLane(priorityLane),
        })
        const v = gateVerdict(r.rc, `remote gate @${host}`, code => code)
        if (v.kind === 'conclusive') return { ok: v.value === 0, host, rc: r.rc, logPath }
        // remote-gate's own last stderr lines (its `no verdict ... reason= error=` line) name the cause.
        const fault = r.tail ? `${v.detail}; remote-gate: ${r.tail}` : v.detail
        if (remoteOnly && attempt === 1)
          return { ok: false, unavailable: true, host, rc: r.rc, logPath, fault }
        // No verdict (75 unreachable / infra fault, kill): one sibling headless node before the local fallback; the
        // dead node's lease goes now.
        if (pick?.leaseId) drop(pick.leaseId)
        const failed = host
        pick = attempt === 0 ? await place({ excludeNode: failed }, true) : null
        host = pick?.action === 'place' && pick.host !== failed ? pick.host : ''
        placedVia = `sibling_retry:${failed}_unreachable`
        if (host) say(`merge-batch: ${fault}; retrying ${label} on sibling ${host}`)
        else if (remoteOnly)
          return { ok: false, unavailable: true, host: failed, rc: r.rc, logPath, fault }
      }
      const { unlease, reason } = await leaseLocal(pick, placedVia.startsWith('sibling_retry'))
      mark('local', 'local', reason, pick)
      try {
        return { ...(await local({ baseSha, tipSha, logPath, cmd: localCmd })), logPath }
      } finally {
        unlease()
      }
    } finally {
      dropAll()
    }
  }
  /**
   * Run the default gate on `host` via pool-scheduler remote-gate, renewing `leaseId` while it runs; resolves
   * { rc, tail }: `tail` = the last lines this run appended to the gate log (remote-gate's no-verdict reason).
   */
  async function remote(
    host: string,
    leaseId: string | undefined,
    {
      baseSha,
      tipSha,
      label,
      logPath,
      cmd,
      shardList,
      role,
    }: {
      baseSha: string
      tipSha: string
      label: string
      logPath: string
      cmd: string
      shardList: { readonly path: string } | null
      /** The run's dispatch-ledger role: it shadows the gate unit cache (gate-unit-cache-store.mts). */
      role: GateUnitRole
    },
  ): Promise<{ rc: number; tail: string }> {
    const args = [
      SCHEDULER,
      'remote-gate',
      '--host',
      host,
      '--repo',
      opts.repo,
      '--sha',
      tipSha,
      '--base-sha',
      baseSha,
    ]
    args.push('--base-ref', opts.base, '--gate-cmd', cmd, '--gate-role', role)
    if (shardList) args.push('--shard-files-from', shardList.path)
    if (LABEL_RE.test(label)) args.push('--branch', label)
    // runLogged is an async child, so the in-process heartbeat timer fires while the remote gate runs.
    const stopHeartbeat = startLeaseHeartbeat(leaseId ?? '', {
      renew: io.renewLease,
      tag: 'merge-batch',
      log: say,
    })
    const from = existsSync(logPath) ? statSync(logPath).size : 0
    try {
      const rc = await runGate(process.execPath, args, { cwd: opts.repo, logPath, env: {} })
      return { rc, tail: logTailSince(logPath, from) }
    } finally {
      stopHeartbeat()
    }
  }
}
