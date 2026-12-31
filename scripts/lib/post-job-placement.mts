/**
 * Post-job placement (POST-JOB-PLACEMENT: a). Everything kovo-dispatch runs AFTER a worker exits — the R3-05
 * reviewer session, the pre-merge self-repair session, the preflight gate, the pre-enqueue check
 * (pre-enqueue-check.mts `runPlacedPreEnqueueCheck`, also run by `merge-train-queue.mjs enqueue`) — is placed on the compute pool
 * the way coding workers are, never by default on the dispatcher host (whose load starves the merge gates):
 *   - `withPostJobPlacement`: ONE `pool-scheduler.mjs pick --job <kind> --exclude-node local` lease transaction
 *     (the load-aware `selectNode`), a `POST_JOB_PLACEMENT` log line, then the lease release.
 *   - Sessions (`runPostJobSession`): `pool-scheduler.mjs remote-exec` ships the branch head (git bundle), runs
 *     the SAME dispatch-worker argv + prompt in the isolated remote worktree, and REMOTE_PULLs any commit into a
 *     scratch branch that is fast-forwarded onto agents/<stream> in the local worktree, so every later
 *     dispatcher check (check-kernel-review, resolveRange, the note) runs on the pulled head. One that only some nodes
 *     can run (`runSessionOnNodes`: a Neon review) waits for those nodes only, in the same line and as long.
 *   - Gates (`postJobGateSpec`): `pool-scheduler.mjs remote-gate` (head + merge-base shipped, the merge-base bound
 *     to KOVO_GATE_BASE_REF remotely) as a spawn spec the caller may run beside other children.
 * Local is used only when no remote is eligible: `--post-job-pool local` (never `--pool local` alone: a local-only
 * Codex / agy worker still gates remote) / KOVO_POOL_OFF=1, a pick that places no remote node (a heavy gate
 * only on `no_eligible_node`: a pool fault re-probes, then is `unplaced`), or a remote reported unreachable before
 * anything ran (`fallbackLocal`). A transiently full pool
 * (pool-headroom CAPACITY_WAIT_REASONS: `pool_saturated`, `gate_priority`, `nodes_unavailable`, `insufficient_*`) never
 * spills a heavy gate onto even an unprotected dispatcher host before a 30s remote re-probe (`remote_headroom_wait`,
 * 6 x 5s), and never dumps the post-job on a protected dispatcher host (headroom below HEADLESS_FIRST_MIN_RATIO, or already running a heavy
 * post-job gate): a `pool_saturated` least-loaded remote with at least local's headroom is taken by a pinned lease pick,
 * else the remote-only pick is re-run every POST_JOB_WAIT_PROBE_MS (`local_protected_wait`) until it places, local
 * recovers, or KOVO_POST_JOB_REMOTE_WAIT_MAX_MS (default 10 min) runs out (`local_protected_wait_deadline`).
 * Every local preflight-review / pre-enqueue-check placement then holds the host's ONE local gate slot (a `local` lease
 * in the pool ledger, released after the run) or waits for it (`local_gate_busy`), so local heavy gates never overlap.
 * A remote run that ran and failed is never retried locally: its exit code is the result (fail closed).
 * Only a repo the pool serves is ever placed remote: pool nodes hold a clone of this repo's history and
 * remote-gate / remote-exec ship bundles on top of it, so a `repoRoot` without POOL_REPO_GENESIS (any temp fixture
 * repo, whatever env the spawning test handed it) places local with `repo-not-pool-served` before any pick.
 * Under `node --test` (this process or the env it was handed) placement is also local (`test-context`) for the real
 * repo, unless the caller injected its own transport: a non-default `spawnSync` (scripted scheduler) or an explicit
 * KOVO_SSH_BIN shim + KOVO_COMPUTE_POOL registry.
 * A registry that parks `local` (post-job-remote-offload `isLocalNodeDisabled`: `disabled: true` / no `local` entry;
 * never under KOVO_POOL_OFF=1) overrides every local rule above except the `isolated` skips (no pool to place
 * on): the remote-only pick is re-run every POST_JOB_WAIT_PROBE_MS whatever its reason until it places or
 * KOVO_POST_JOB_REMOTE_WAIT_MAX_MS runs out (the preflight gate waits out a full pool without that limit:
 * post-job-wait-limit.mts), and every local placement (pins, deadlines, an unreachable remote's
 * fallback, the local gate slot) becomes `unplaced` (LOCAL_DISABLED): the caller fails closed (inconclusive).
 */

import { spawnSync as nodeSpawnSync, type SpawnSyncOptions } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { type GitRun, gitRunOf } from './git-branch-cas.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import type { BlockingStep, PoolLeaseHold } from './pool-lease-hold.mts'
import { underTestRunner } from './pool-leases.mjs'
import {
  endJobWait,
  type JobWait,
  newJobWait,
  noteWaitAnswer,
  standJobWait,
  waitArgs,
} from './pool-critical-waiter.mts'
import type { PickLine } from './post-job-pick-turn.mts'
import {
  placeWake,
  placeWakeLine,
  type ReleaseMark,
  type WaitClock,
  wallClock,
} from './post-job-release-wake.mts'
import {
  lastJsonLine,
  runRemoteSession,
  type RemoteSessionPort,
  type SpawnResult,
} from './post-job-remote-session.mts'

export { type WaitClock, wallClock } from './post-job-release-wake.mts'
export {
  ANTHROPIC_ENV_FILE,
  remoteFallbackReason,
  type SpawnResult,
} from './post-job-remote-session.mts'

const { poolOffByEnv } = (await import(new URL('../run-batch.mjs', import.meta.url).href)) as {
  poolOffByEnv: (env: Env) => boolean
}
// Loaded like the pool modules below (top-level await): a static edge reorders the dispatch ESM graph (TDZ).
const { holdLeaseForWork } = (await import(
  new URL('./pool-lease-hold.mts', import.meta.url).href
)) as typeof import('./pool-lease-hold.mts')
const { isLocalNodeDisabled } = (await import(
  new URL('./post-job-remote-offload.mts', import.meta.url).href
)) as { isLocalNodeDisabled: (poolConfigFile: string | undefined, env: Env) => boolean }
const { waitLimitOf } = (await import(
  new URL('./post-job-wait-limit.mts', import.meta.url).href
)) as typeof import('./post-job-wait-limit.mts')
const { joinPickLine } = (await import(
  new URL('./post-job-pick-turn.mts', import.meta.url).href
)) as typeof import('./post-job-pick-turn.mts')
const { placementLane } = (await import(
  new URL('./pool-scheduler-priority.mts', import.meta.url).href
)) as typeof import('./pool-scheduler-priority.mts')
type Guarded<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly reason: string }
const { guardedPoolWrite, LEDGER_ERROR_REASON } = (await import(
  new URL('./run-batch-leases.mjs', import.meta.url).href
)) as {
  guardedPoolWrite: <T>(
    stderr: { write: (line: string) => unknown },
    tag: string,
    what: string,
    job: string,
    fn: () => T,
  ) => Guarded<T>
  LEDGER_ERROR_REASON: string
}
const {
  CAPACITY_WAIT_REASONS,
  GATE_PRIORITY_ADMISSION_RATIO,
  HEADLESS_FIRST_MIN_RATIO,
  billedProfile,
} = (await import(new URL('./pool-headroom.mjs', import.meta.url).href)) as {
  CAPACITY_WAIT_REASONS: readonly string[]
  GATE_PRIORITY_ADMISSION_RATIO: number
  HEADLESS_FIRST_MIN_RATIO: number
  billedProfile: (prof: unknown, kind: string) => { cores: number; ramGb: number }
}
const { leaseTtlMs, JOB_PROFILES } = (await import(
  new URL('./pool-profiles.mjs', import.meta.url).href
)) as {
  leaseTtlMs: (jobKind: string) => number
  JOB_PROFILES: Readonly<Record<string, unknown>>
}
/** A live pool-ledger lease row (pool-leases v2): only the fields the local gate slot reads. */
interface LeaseRow {
  readonly node: string
  readonly jobKind?: unknown
}
const { readLeaseSnapshot, releasePlacementLease, transactPlacement } = (await import(
  new URL('./pool-leases.mjs', import.meta.url).href
)) as {
  readLeaseSnapshot: (o: { env: Env }) => { leases: LeaseRow[] }
  releasePlacementLease: (id: string, o: { env: Env }) => boolean
  transactPlacement: (o: {
    env: Env
    jobKind: string
    select: (view: { leases: LeaseRow[] }) => Record<string, unknown> & { action: string }
    lease: () => Record<string, unknown>
    wait: JobWait
  }) => { decision: { action: string }; lease: { id: string } | null }
}

/** Pool job kinds (scripts/lib/pool-profiles.mjs): pinned sessions, the preflight gate, the pre-enqueue check. */
export const POST_JOB_KIND = Object.freeze({
  session: 'kernel-review',
  /** A session that writes the fix a review asked for: the coding job it is. */
  repair: 'coding-worker',
  gate: 'preflight-review',
  preEnqueue: 'pre-enqueue-check',
} as const)
export type PostJobKind = (typeof POST_JOB_KIND)[keyof typeof POST_JOB_KIND]
export type SessionKind = (typeof POST_JOB_KIND)['session' | 'repair']
/** The heavy post-job gates (tsc + tests): the dispatcher host runs at most ONE of them at a time (`holdLocalGateSlot`). */
const LOCAL_GATE_KINDS = Object.freeze([POST_JOB_KIND.gate, POST_JOB_KIND.preEnqueue] as const)
const isLocalGateKind = (kind: unknown): boolean =>
  (LOCAL_GATE_KINDS as readonly unknown[]).includes(kind)
/** The ledger node name of the dispatcher host's local gate slot (pool-profiles DEFAULT_POOL `local`). */
const LOCAL_NODE = 'local'
/** Safety re-probe of every placement wait (remote headroom, the local gate slot): each wait wakes on a lease release. */
export const POST_JOB_WAIT_PROBE_MS = 20_000
/** Operator bound on waiting for a remote while the dispatcher host is protected; env override in ms. */
const REMOTE_WAIT_BUDGET_MS = 600_000
const REMOTE_WAIT_MAX_ENV = 'KOVO_POST_JOB_REMOTE_WAIT_MAX_MS'
const LOCAL_PROTECTED_WAIT = 'local_protected_wait'
/** A session that only some nodes can run (`runSessionOnNodes`), waiting for one of them. */
const QUALIFIED_NODE_WAIT = 'qualified_node_wait'
/**
 * FIX-LOCAL-CPU-SATURATION b: a heavy gate (LOCAL_GATE_KINDS) never spills onto an unprotected dispatcher host the
 * moment every remote is momentarily full: it re-runs the remote-only pick every LOCAL_SPILL_PROBE_MS for up to
 * LOCAL_SPILL_GRACE_MS (6 x 5s, operator-approved; also bounded by KOVO_POST_JOB_REMOTE_WAIT_MAX_MS) first.
 */
const LOCAL_SPILL_GRACE_MS = 30_000
const LOCAL_SPILL_PROBE_MS = 5_000
const REMOTE_HEADROOM_WAIT = 'remote_headroom_wait'
/** A heavy gate waiting out a pool fault (`remoteFault`) on the remote-only pick: never spilled local. */
const REMOTE_FAULT_WAIT = 'remote_fault_wait'
/** The registry parks `local` (`isLocalNodeDisabled`): nothing post-job runs on the dispatcher host. */
const LOCAL_DISABLED = 'local_disabled'
/** The dispatcher checkout's scheduler (like the merge train), never the branch's possibly-edited copy. */
const POOL_SCHEDULER = fileURLToPath(new URL('../pool-scheduler.mjs', import.meta.url))
/**
 * The pool-served repo's identity: its root commit, present in every pool node's clone (layout.repo) and every
 * checkout the dispatcher runs from. A constant, not the dispatcher checkout's own root, so a fixture that copied
 * scripts/ into a fresh repo still never matches.
 */
export const POOL_REPO_GENESIS = '168ec17ba99e41d9ec7b8dc66f20261ad4c58ef1'
const MAX_BUFFER = 64 << 20

type Env = Record<string, string | undefined>
export type SpawnFn = (cmd: string, args: readonly string[], opts: SpawnSyncOptions) => SpawnResult
export interface PostJobDeps {
  readonly repoRoot: string
  readonly env?: Env
  readonly say?: (line: string) => void
  readonly spawnSync?: SpawnFn
  /** The saturated-pool wait's clock (default: `wallClock`, waking on a pool lease release). */
  readonly clock?: WaitClock
  /** Called when the wait for a node is over (default: nothing), right before the work starts there. */
  readonly onPlaced?: () => void
  /** True once the job is done and needs no node: the wait ends as `unplaced` (default: never). */
  readonly settled?: () => boolean
}
/** The job-done ctx fields placement reads (`postJobPool` is the dispatch `--post-job-pool`; absent = auto). */
export interface PostJobRef {
  readonly stream: string
  readonly branch: string
  readonly localWorktree: string
  readonly postJobPool?: string
}
export type PostJobPlacement =
  | {
      readonly where: 'remote'
      readonly node: string
      readonly host: string
      readonly leaseId: string | null
    }
  | { readonly where: 'local'; readonly why: string }
  /** No host may run it (`local` disabled, no remote placed in time): the caller fails closed, never runs local. */
  | { readonly where: 'unplaced'; readonly reason: string }

interface Ctx {
  readonly repoRoot: string
  readonly env: Env
  readonly say: (line: string) => void
  readonly spawn: SpawnFn
  readonly clock: WaitClock
  readonly onPlaced: () => void
  readonly settled: () => boolean
  /** The caller supplied its own scheduler transport (scripted spawn or ssh shim + registry). */
  readonly injectedTransport: boolean
  /** The registry parks `local` (read once per ctx; a malformed registry throws: fail closed). */
  readonly localDisabled: () => boolean
}
const defaultSpawn: SpawnFn = (cmd, args, opts) => nodeSpawnSync(cmd, args, opts)
const ctxOf = (deps: PostJobDeps): Ctx => {
  const env = deps.env ?? process.env
  const scripted = deps.spawnSync !== undefined && deps.spawnSync !== nodeSpawnSync
  let disabled: boolean | undefined
  return {
    repoRoot: deps.repoRoot,
    env,
    say: deps.say ?? (() => {}),
    spawn: deps.spawnSync ?? defaultSpawn,
    clock: deps.clock ?? wallClock,
    onPlaced: deps.onPlaced ?? (() => {}),
    settled: deps.settled ?? (() => false),
    injectedTransport: scripted || (!!env.KOVO_SSH_BIN && !!env.KOVO_COMPUTE_POOL),
    localDisabled: () => (disabled ??= isLocalNodeDisabled(undefined, env)),
  }
}
/**
 * `repoRoot`'s object store holds POOL_REPO_GENESIS. Read with the real git (never the injected transport) and
 * without inherited GIT_* repo overrides, so it is always the identity of `repoRoot` itself.
 */
export function poolServesRepo(repoRoot: string, env: Env): boolean {
  const gitEnv = Object.fromEntries(Object.entries(env).filter(([k]) => !k.startsWith('GIT_')))
  const args = ['-C', repoRoot, 'cat-file', '-e', `${POOL_REPO_GENESIS}^{commit}`]
  return nodeSpawnSync('git', args, { env: gitEnv, stdio: 'ignore' }).status === 0
}
/** `node --test` in this process or in the env handed to the placed children. */
const inTestContext = (env: Env): boolean => underTestRunner() || underTestRunner(env, [])
const text = (v: unknown): string => (v == null ? '' : String(v))

function scheduler(c: Ctx, args: readonly string[]): SpawnResult {
  const opts = { cwd: c.repoRoot, env: c.env, encoding: 'utf8' as const, maxBuffer: MAX_BUFFER }
  return c.spawn(process.execPath, [POOL_SCHEDULER, ...args], opts)
}

/**
 * A placement, the reason its log line prints, how long the placement waited (null = no wait), and how it relates to
 * the pool (`PoolUse`).
 */
interface Placed {
  readonly p: PostJobPlacement
  readonly reason: string
  readonly waitedMs: number | null
  readonly pool: PoolUse
}
/**
 * `consulted`: a pool pick ran (a local gate waiting for the local slot may still take a remote that frees up).
 * `pinned`: local before any pick (pin, `--pool local`, pool off): the local slot still applies.
 * `isolated`: a repo the pool does not serve, or the test runner: never touches the pool ledger (no slot either).
 */
type PoolUse = 'consulted' | 'pinned' | 'isolated'
/** A placement plus the local gate slot lease it holds while it runs (null = none held). */
interface Held {
  readonly placed: Placed
  readonly slot: string | null
}
const local = (why: string, waitedMs: number | null = null): Placed => ({
  p: { where: 'local', why },
  reason: `no_remote_eligible (${why})`,
  waitedMs,
  pool: 'consulted',
})
/** Local before any pool pick. */
const pinnedLocal = (why: string, pool: Exclude<PoolUse, 'consulted'> = 'pinned'): Placed => ({
  ...local(why),
  pool,
})
const unplaced = (why: string, waitedMs: number | null, pool: PoolUse = 'consulted'): Placed => ({
  p: { where: 'unplaced', reason: why },
  reason: `unplaced (${why})`,
  waitedMs,
  pool,
})
const remote = (p: PostJobPlacement, reason: string, waitedMs: number | null = null): Placed => ({
  p,
  reason,
  waitedMs,
  pool: 'consulted',
})

/** KOVO_POST_JOB_REMOTE_WAIT_MAX_MS (a non-negative integer ms), else REMOTE_WAIT_BUDGET_MS; malformed fails fast. */
export function remoteWaitMaxMs(env: Env): number {
  const raw = env[REMOTE_WAIT_MAX_ENV]
  if (raw === undefined || raw.trim() === '') return REMOTE_WAIT_BUDGET_MS
  const ms = Number(raw)
  if (Number.isSafeInteger(ms) && ms >= 0) return ms
  throw new Error(
    `${REMOTE_WAIT_MAX_ENV} must be a non-negative integer of ms (got ${JSON.stringify(raw)})`,
  )
}

type RemotePlacement = Extract<PostJobPlacement, { where: 'remote' }>
/** A `pick --json` place decision on a non-local node, else null. */
function remoteOf(d: Record<string, unknown> | null): RemotePlacement | null {
  if (d?.action !== 'place' || d.local === true || typeof d.node !== 'string') return null
  const host = typeof d.host === 'string' ? d.host : d.node
  const leaseId = typeof d.leaseId === 'string' ? d.leaseId : null
  return { where: 'remote', node: d.node, host, leaseId }
}

/**
 * The dispatcher host's effective free ratio as the scheduler measures it: the `local` row of
 * `pool-scheduler.mjs status --json` (pool-headroom `computeHeadroom` over the same probe + lease view). Null when
 * the status run or its local row is unreadable.
 */
function localHeadroom(c: Ctx): number | null {
  const status = lastJsonLine(scheduler(c, ['status', '--json']).stdout)
  const nodes = Array.isArray(status?.nodes) ? (status.nodes as Record<string, unknown>[]) : []
  const row = nodes.find(n => n?.local === true || n?.name === 'local')
  const ratio = (row?.headroom as Record<string, unknown> | undefined)?.effectiveFreeRatio
  return typeof ratio === 'number' && Number.isFinite(ratio) ? ratio : null
}

const ratio2 = (v: number | null): string => (v === null ? 'unknown' : v.toFixed(2))

/**
 * A scheduler pick run, its `--json` decision, the release journal position taken before it ran, and the nodes it chose
 * from ([] = every remote).
 */
interface PickResult {
  readonly r: SpawnResult
  readonly d: Record<string, unknown> | null
  readonly mark: ReleaseMark
  readonly nodes: readonly string[]
}
/** One `pick` of the placement `wait` belongs to: its process, and what it answered. */
function pickRun(c: Ctx, wait: JobWait, args: readonly string[]) {
  const r = scheduler(c, [...args, ...waitArgs(wait)])
  const d = lastJsonLine(r.stdout)
  noteWaitAnswer(wait, d)
  return { r, d }
}

/**
 * The lease-recording remote-only pick (`pick --exclude-node local`): its result and `--json` decision. A heavy
 * post-job gate (LOCAL_GATE_KINDS) is admitted at merge-gate's priority floor, never the stricter standard tier.
 */
function remoteOnlyPick(wait: JobWait, kind: PostJobKind, c: Ctx): PickResult {
  const leasePid = String(process.pid)
  const args = ['pick', '--job', kind, '--exclude-node', 'local', '--lease-pid', leasePid, '--json']
  if (isLocalGateKind(kind)) args.push('--min-headroom', String(GATE_PRIORITY_ADMISSION_RATIO))
  const mark = c.clock.mark(c.env)
  return { ...pickRun(c, wait, args), mark, nodes: [] }
}

/** The `pool_saturated` decision's least-loaded remote (`bestNode` + finite `bestHeadroom`), else null. */
function saturatedBest(d: Record<string, unknown> | null): { node: string; ratio: number } | null {
  if (d?.reason !== 'pool_saturated' || typeof d.bestNode !== 'string') return null
  const ratio = d.bestHeadroom
  return typeof ratio === 'number' && Number.isFinite(ratio) ? { node: d.bestNode, ratio } : null
}

const pickReason = (r: SpawnResult, d: Record<string, unknown> | null): string =>
  typeof d?.reason === 'string' ? d.reason : `no decision exit=${r.status ?? 'signal'}`

/**
 * `localRatio` as a `pick --min-headroom` value: clamped to 0..1 and rounded DOWN to 4 decimals, so a remote whose
 * measured headroom is >= local's never fails the floor on rounding.
 */
const pinnedFloorArg = (localRatio: number): string =>
  String(Math.floor(Math.min(1, Math.max(0, localRatio)) * 1e4) / 1e4)

/** The pinned lease pick on `node` whose admission floor is the dispatcher host's headroom (`--min-headroom`). */
function pinnedPick(
  wait: JobWait,
  kind: PostJobKind,
  c: Ctx,
  node: string,
  localRatio: number,
): PostJobPlacement | null {
  const leasePid = String(process.pid)
  const pinned = ['pick', '--job', kind, '--node-name', node, '--lease-pid', leasePid]
  pinned.push('--min-headroom', pinnedFloorArg(localRatio), '--json')
  return remoteOf(pickRun(c, wait, pinned).d)
}

/** A lease the ledger holds for one of the dispatcher host's heavy post-job gates. */
const holdsLocalGate = (l: LeaseRow): boolean => l.node === LOCAL_NODE && isLocalGateKind(l.jobKind)
/**
 * Every post-job pool-ledger op goes through run-batch's guarded ledger writer (`guardedPoolWrite`): a throw is
 * logged on `say` as `POST_JOB_LEASE <what> failed job=<job> (<message>)`, never propagated into the dispatcher.
 */
function guardedLedger<T>(c: Ctx, what: string, job: string, fn: () => T): Guarded<T> {
  return guardedPoolWrite({ write: line => c.say(line.trimEnd()) }, 'POST_JOB_LEASE', what, job, fn)
}

/**
 * A guarded ledger op whose transient failure (the ledger unavailable right now: LEDGER_ERROR_REASON) the caller
 * reads as "busy, re-probe"; a permanent fault (an uncoded throw no re-probe can heal) fails this one step.
 */
function ledgerOrBusy<T>(c: Ctx, what: string, job: string, fn: () => T): T | null {
  const r = guardedLedger(c, what, job, fn)
  if (r.ok) return r.value
  if (r.reason === LEDGER_ERROR_REASON) return null
  throw new Error(`post-job pool ledger ${what} failed permanently (${r.reason})`)
}

/** The dispatcher host already runs a heavy post-job gate (a live `local` gate lease in the pool ledger). */
function localGateBusy(c: Ctx): boolean {
  const snapshot = ledgerOrBusy(c, 'read', LOCAL_NODE, () => readLeaseSnapshot({ env: c.env }))
  return snapshot === null || snapshot.leases.some(holdsLocalGate)
}

/**
 * The dispatcher host must not take this post-job: its headroom is below the interactive desktop reserve
 * (HEADLESS_FIRST_MIN_RATIO), or it already runs a heavy post-job gate. Unreadable headroom alone keeps the pre-wait
 * local rule (the scheduler could not measure the pool either).
 */
const localProtected = (localRatio: number | null, c: Ctx): boolean =>
  (localRatio !== null && localRatio < HEADLESS_FIRST_MIN_RATIO) || localGateBusy(c)

function waitLine(job: PostJobRef, kind: PostJobKind, waited: number, why: string): string {
  return `[kovo-dispatch] POST_JOB_PLACEMENT_WAIT job=${job.stream} kind=${kind} waited_ms=${waited} reason=${why}`
}

const pause = (c: Ctx, job: PostJobRef, since: ReleaseMark, ms: number): void =>
  placeWake(c.clock, c.say, job.stream, since, ms)

/** The line of placements this pick competes with: same kind (so same admission floor) over the same registry. */
const pickLine = (job: PostJobRef, kind: PostJobKind, c: Ctx): PickLine | null =>
  joinPickLine({
    env: c.env,
    group: [kind, c.env.KOVO_COMPUTE_POOL ?? ''],
    job: job.stream,
    lane: placementLane(undefined, c.env as NodeJS.ProcessEnv),
    clock: c.clock,
    say: c.say,
  })

/**
 * Wait out one refused pick, then pick again. In a line (post-job-pick-turn) only the head runs the pick; the others
 * get its refusal as their answer. `ms`: the safety re-probe; `stopAt`: the caller's deadline; `again`: the pick to run,
 * null when it had no node to ask about: that refuses nothing, so nobody else is told anything.
 */
function nextPick<P extends PickResult | null>(
  job: PostJobRef,
  kind: PostJobKind,
  c: Ctx,
  line: PickLine | null,
  since: ReleaseMark,
  ms: number,
  stopAt: number,
  again: () => P,
): PickResult | P {
  if (line === null) {
    pause(c, job, since, Math.min(ms, stopAt - c.clock.now()))
    return again()
  }
  const t0 = c.clock.now()
  const turn = line.next(since, ms, stopAt, c.settled)
  // The caller reads `c.settled` before it looks at this pick, which never ran.
  if (turn.kind === 'settled') return { r: { status: null }, d: null, mark: since, nodes: [] }
  const at = c.clock.now()
  const reason = turn.kind === 'answered' ? 'shared_probe' : turn.reason
  c.say(placeWakeLine(job.stream, reason, at - t0))
  if (turn.kind === 'answered')
    return { r: { status: null }, d: turn.decision, mark: turn.mark, nodes: [] }
  const pick = again()
  if (pick !== null && pick.d?.action !== 'place') line.refused(pick.mark, at, pick.d, pick.nodes)
  return pick
}

const NO_ELIGIBLE_NODE = 'no_eligible_node'
const SETTLED_WITHOUT_NODE = 'settled_without_node'
/** An unplaced pick on a pool fault (ledger unavailable, scheduler fault), not capacity or NO_ELIGIBLE_NODE (no remote fits). */
const remoteFault = (d: Record<string, unknown> | null): boolean =>
  d?.reason !== NO_ELIGIBLE_NODE && !CAPACITY_WAIT_REASONS.includes(String(d?.reason))
/**
 * A remote-only pick that did not place. `no_eligible_node` (no remote can ever take the job), and any non-capacity
 * reason of a non-gate kind, places local. A heavy gate whose pick failed on a pool fault (`remoteFault`) re-runs
 * the pick every POST_JOB_WAIT_PROBE_MS (`remote_fault_wait`) until it places, the fault turns into a capacity wait
 * or `no_eligible_node`, or KOVO_POST_JOB_REMOTE_WAIT_MAX_MS runs out: `unplaced`, never local. On a
 * transiently full pool (pool-headroom CAPACITY_WAIT_REASONS) a `pool_saturated` least-loaded remote with at least the
 * dispatcher host's headroom is taken through a pinned pick (a saturated remote beats a more saturated local). Otherwise
 * the remote-only pick is re-run until it places or the pool stops reporting a capacity wait (the pre-wait local
 * rules): while the dispatcher host is protected (`localProtected`) every POST_JOB_WAIT_PROBE_MS until the host
 * recovers or KOVO_POST_JOB_REMOTE_WAIT_MAX_MS runs out (`local_protected_wait_deadline`: local, still behind the
 * one-gate local slot); a heavy gate on an unprotected host every LOCAL_SPILL_PROBE_MS for its spill grace
 * (`remote_headroom_wait`) before it falls back local.
 */
function placeOrWait(
  wait: JobWait,
  job: PostJobRef,
  kind: PostJobKind,
  c: Ctx,
  line: PickLine | null,
  first: PickResult,
): Placed {
  if (c.localDisabled()) return awaitRemote(wait, job, kind, c, line, first)
  const start = c.clock.now()
  const waitMax = remoteWaitMaxMs(c.env)
  const deadline = start + waitMax
  const isGate = isLocalGateKind(kind)
  const spillDeadline = start + (isGate ? Math.min(LOCAL_SPILL_GRACE_MS, waitMax) : 0)
  const again = () => remoteOnlyPick(wait, kind, c)
  let { r, d, mark } = first
  let waitedMs: number | null = null
  for (;;) {
    if (c.settled()) return unplaced(SETTLED_WITHOUT_NODE, c.clock.now() - start)
    if (isGate && remoteFault(d)) {
      const why = `${REMOTE_FAULT_WAIT} (pick: ${pickReason(r, d)})`
      if (c.clock.now() >= deadline)
        return unplaced(`${why}; remote wait deadline`, c.clock.now() - start)
      c.say(waitLine(job, kind, c.clock.now() - start, why))
      ;({ r, d, mark } = nextPick(
        job,
        kind,
        c,
        line,
        mark,
        POST_JOB_WAIT_PROBE_MS,
        deadline,
        again,
      ))
      waitedMs = c.clock.now() - start
      const p = remoteOf(d)
      if (p !== null) return remote(p, why, waitedMs)
      continue
    }
    if (!CAPACITY_WAIT_REASONS.includes(String(d?.reason)))
      return local(`pick: ${pickReason(r, d)}`, waitedMs)
    const localRatio = localHeadroom(c)
    const best = saturatedBest(d)
    const ratios = `local=${ratio2(localRatio)} best=${ratio2(best?.ratio ?? null)}`
    if (waitedMs === null && best !== null && localRatio !== null && best.ratio >= localRatio) {
      const p = pinnedPick(wait, kind, c, best.node, localRatio)
      if (p !== null) return remote(p, `saturated_least_loaded (${ratios})`)
    }
    const why = `pick: ${pickReason(r, d)}; ${ratios}`
    const guarded = localProtected(localRatio, c)
    const until = guarded ? deadline : spillDeadline
    if (c.clock.now() >= until) {
      if (!guarded) return local(why, waitedMs)
      const p: PostJobPlacement = {
        where: 'local',
        why: `${LOCAL_PROTECTED_WAIT}_deadline; ${why}`,
      }
      return {
        p,
        reason: `${LOCAL_PROTECTED_WAIT}_deadline (${why})`,
        waitedMs: c.clock.now() - start,
        pool: 'consulted',
      }
    }
    const waitWhy = `${guarded ? LOCAL_PROTECTED_WAIT : REMOTE_HEADROOM_WAIT} (${why})`
    c.say(waitLine(job, kind, c.clock.now() - start, waitWhy))
    const probeMs = guarded ? POST_JOB_WAIT_PROBE_MS : LOCAL_SPILL_PROBE_MS
    ;({ r, d, mark } = nextPick(job, kind, c, line, mark, probeMs, until, again))
    waitedMs = c.clock.now() - start
    const p = remoteOf(d)
    if (p !== null) return remote(p, waitWhy, waitedMs)
  }
}

/**
 * `local` disabled: re-run the remote-only pick every POST_JOB_WAIT_PROBE_MS until it places or the kind's wait limit
 * (post-job-wait-limit.mts) ends it, then `unplaced`. Never local.
 */
function awaitRemote(
  wait: JobWait,
  job: PostJobRef,
  kind: PostJobKind,
  c: Ctx,
  line: PickLine | null,
  first: PickResult,
): Placed {
  const start = c.clock.now()
  const limit = waitLimitOf(kind, start, remoteWaitMaxMs(c.env))
  const again = () => remoteOnlyPick(wait, kind, c)
  let { r, d, mark } = first
  for (;;) {
    if (c.settled()) return unplaced(SETTLED_WITHOUT_NODE, c.clock.now() - start)
    const why = `${LOCAL_DISABLED} (pick: ${pickReason(r, d)})`
    const stop = limit(d, c.clock.now())
    if (stop.kind === 'end') return unplaced(`${why}; ${stop.why}`, c.clock.now() - start)
    c.say(waitLine(job, kind, c.clock.now() - start, why))
    ;({ r, d, mark } = nextPick(job, kind, c, line, mark, POST_JOB_WAIT_PROBE_MS, stop.at, again))
    const p = remoteOf(d)
    if (p !== null) return remote(p, why, c.clock.now() - start)
  }
}

/** A local placement on a host whose registry parks `local` is `unplaced` (an `isolated` one never touches the pool). */
function refuseDisabledLocal(placed: Placed, c: Ctx): Placed {
  if (placed.p.where !== 'local' || placed.pool === 'isolated' || !c.localDisabled()) return placed
  return unplaced(`${LOCAL_DISABLED}: ${placed.p.why}`, placed.waitedMs, placed.pool)
}

/** The local placement of a `job` the pool never serves (`--post-job-pool local`, pool off, unserved repo, test runner), else null. */
function poolBypass(job: PostJobRef, c: Ctx): Placed | null {
  if (job.postJobPool === 'local') return pinnedLocal('dispatch --post-job-pool local')
  if (poolOffByEnv(c.env)) return pinnedLocal('KOVO_POOL_OFF=1')
  if (!poolServesRepo(c.repoRoot, c.env)) return pinnedLocal('repo-not-pool-served', 'isolated')
  if (!c.injectedTransport && inTestContext(c.env)) return pinnedLocal('test-context', 'isolated')
  return null
}

/** Whether the pool places `job` at all: work for it may start on pool machines before its placement. */
export const poolTakes = (job: PostJobRef, deps: PostJobDeps): boolean =>
  poolBypass(job, ctxOf(deps)) === null

/** One lease-recording pick that never selects the dispatcher host; `pin` (a reason) skips the pool entirely. */
function placePostJob(
  wait: JobWait,
  job: PostJobRef,
  kind: PostJobKind,
  c: Ctx,
  pin: string | null,
): Placed {
  if (pin) return pinnedLocal(pin)
  const bypass = poolBypass(job, c)
  if (bypass) return bypass
  const at = c.clock.now()
  const first = remoteOnlyPick(wait, kind, c)
  const p = remoteOf(first.d)
  if (p !== null) return remote(p, 'placed')
  const line = pickLine(job, kind, c)
  try {
    line?.refused(first.mark, at, first.d, first.nodes)
    return placeOrWait(wait, job, kind, c, line, first)
  } finally {
    line?.leave()
  }
}

type GateSlot =
  | { readonly kind: 'held'; readonly leaseId: string | null }
  | { readonly kind: 'busy' }
  | { readonly kind: 'refused'; readonly why: string }
/**
 * Take the dispatcher host's single heavy-gate slot: a `local` lease recorded only while no other one is live.
 * Refused outright while the registry parks `local`.
 */
function tryLocalGateSlot(wait: JobWait, kind: PostJobKind, c: Ctx): GateSlot {
  if (c.localDisabled()) return { kind: 'refused', why: `${LOCAL_DISABLED}: local gate slot` }
  const prof = billedProfile(JOB_PROFILES[kind], kind)
  const placed = ledgerOrBusy(c, 'place', kind, () =>
    transactPlacement({
      env: c.env,
      jobKind: kind,
      wait,
      select: ({ leases }) =>
        leases.some(holdsLocalGate)
          ? { action: 'wait', reason: 'local_gate_busy' }
          : { action: 'place', node: LOCAL_NODE, local: true },
      lease: () => ({
        jobKind: kind,
        caller: 'post-job-placement:local-gate',
        pid: process.pid,
        ttlMs: leaseTtlMs(kind),
        cores: prof.cores,
        ramGb: prof.ramGb,
        containers: 0,
      }),
    }),
  )
  if (placed === null || placed.decision.action !== 'place') return { kind: 'busy' }
  return { kind: 'held', leaseId: placed.lease?.id ?? null }
}

/**
 * A heavy post-job gate (preflight-review, pre-enqueue-check) placed local runs only while it holds the dispatcher
 * host's ONE local gate slot (`tryLocalGateSlot`); otherwise it waits, probing every POST_JOB_WAIT_PROBE_MS, and a
 * pool-consulted placement also re-runs the remote-only pick and takes a remote that frees up first. Each wait is
 * bounded by the holder's lease TTL (the slot is pruned when its owner dies or its TTL ends).
 */
function holdLocalGateSlot(
  wait: JobWait,
  job: PostJobRef,
  kind: PostJobKind,
  c: Ctx,
  placed: Placed,
): Held {
  if (placed.p.where !== 'local' || placed.pool === 'isolated') return { placed, slot: null }
  if (!isLocalGateKind(kind)) return { placed, slot: null }
  const start = c.clock.now()
  for (let probes = 0; ; probes++) {
    const mark = c.clock.mark(c.env)
    const slot = tryLocalGateSlot(wait, kind, c)
    const waited = c.clock.now() - start
    if (slot.kind === 'refused') return { placed: unplaced(slot.why, placed.waitedMs), slot: null }
    if (slot.kind === 'held') {
      if (probes === 0) return { placed, slot: slot.leaseId }
      return {
        placed: { ...placed, waitedMs: (placed.waitedMs ?? 0) + waited },
        slot: slot.leaseId,
      }
    }
    standJobWait(wait, { env: c.env })
    c.say(waitLine(job, kind, waited, `local_gate_busy (${placed.p.why})`))
    pause(c, job, mark, POST_JOB_WAIT_PROBE_MS)
    if (placed.pool !== 'consulted') continue
    const p = remoteOf(remoteOnlyPick(wait, kind, c).d)
    if (p !== null) {
      const waitedMs = (placed.waitedMs ?? 0) + c.clock.now() - start
      return { placed: remote(p, 'local_gate_busy_wait', waitedMs), slot: null }
    }
  }
}

const hostOf = (p: PostJobPlacement): string =>
  p.where === 'remote' ? p.host : p.where === 'local' ? 'local' : 'none'

function logPlacement(job: PostJobRef, kind: PostJobKind, placed: Placed, say: Ctx['say']): void {
  const { p } = placed
  const waited = placed.waitedMs === null ? '' : ` waited_ms=${placed.waitedMs}`
  say(
    `[kovo-dispatch] POST_JOB_PLACEMENT job=${job.stream} kind=${kind} host=${hostOf(p)} reason=${placed.reason}${waited}`,
  )
}

/** Where a remote that was unreachable before it ran may fall back: local, or nowhere (`local` disabled). */
export type PostJobFallback =
  | { readonly to: 'local' }
  | { readonly to: 'unplaced'; readonly reason: string }
/**
 * A remote that was unreachable before it ran: logged as the fallback the caller then takes, the local run, or
 * (`local` disabled) `unplaced`, which the caller fails closed on.
 */
export function logPostJobFallback(
  job: PostJobRef,
  kind: PostJobKind,
  p: PostJobPlacement,
  why: string,
  deps: PostJobDeps,
): PostJobFallback {
  const c = ctxOf(deps)
  const placed = refuseDisabledLocal(local(`remote ${hostOf(p)} ${why}`), c)
  logPlacement(job, kind, placed, c.say)
  return placed.p.where === 'unplaced'
    ? { to: 'unplaced', reason: placed.p.reason }
    : { to: 'local' }
}

const releasedSlot = (r: Guarded<boolean>): boolean => r.ok && r.value
/**
 * The ONE lease a placement holds while its work runs (pool-lease-hold): the remote pick's, released through the
 * scheduler, or the dispatcher host's local gate slot, released in the ledger (a remote placement never holds a slot).
 */
function placementHold(
  job: PostJobRef,
  p: PostJobPlacement,
  slot: string | null,
  kind: string,
  c: Ctx,
): PoolLeaseHold {
  const remoteLease = p.where === 'remote' ? p.leaseId : null
  return {
    leaseId: remoteLease ?? slot,
    jobKind: kind,
    env: c.env,
    now: c.clock.now,
    tag: '[kovo-dispatch] POST_JOB',
    say: c.say,
    release: id =>
      id === remoteLease
        ? scheduler(c, ['release', '--lease-id', id, '--json']).status === 0
        : releasedSlot(guardedLedger(c, 'release', job.stream, () => releasePlacementLease(id, c))),
  }
}

/** One placement and its whole wait: nothing of the wait is left once it placed, gave up or threw. */
function placeWaiting(job: PostJobRef, kind: PostJobKind, c: Ctx, pin: string | null): Held {
  const wait = newJobWait(kind, true)
  try {
    const admitted = refuseDisabledLocal(placePostJob(wait, job, kind, c, pin), c)
    return holdLocalGateSlot(wait, job, kind, c, admitted)
  } finally {
    endJobWait(wait, { env: c.env })
  }
}

/**
 * Place one post-job step (`pin` = why it must stay local), run it, and always release the placement lease. The lease
 * is held for the life of `run` (pool-lease-hold `blocking_steps`): `run` passes each blocking child through `step`
 * with that child's wall budget, so a run outliving the kind's TTL keeps its node / slot.
 */
export function withPostJobPlacement<T>(
  job: PostJobRef,
  kind: PostJobKind,
  deps: PostJobDeps,
  run: (p: PostJobPlacement, step: BlockingStep) => T,
  pin: string | null = null,
): T {
  const c = ctxOf(deps)
  const { placed, slot } = placeWaiting(job, kind, c, pin)
  logPlacement(job, kind, placed, c.say)
  c.onPlaced()
  const { p } = placed
  return holdLeaseForWork(placementHold(job, p, slot, kind, c), {
    kind: 'blocking_steps',
    run: step => run(p, step),
  })
}

export interface PostJobGateRange {
  readonly head: string
  readonly base: string
  /** The integration ref the stream diffs against (exported as KOVO_MERGE_STREAM_BASE remotely). */
  readonly baseRef: string
  readonly gateCmd: string
  readonly timeoutMs: number
}

/** `{ cmd, args, opts }` of `pool-scheduler.mjs remote-gate` running `gateCmd` on `head` at the placed node. */
export function postJobGateSpec(
  p: Extract<PostJobPlacement, { where: 'remote' }>,
  range: PostJobGateRange,
  deps: PostJobDeps,
): { cmd: string; args: string[]; opts: SpawnSyncOptions } {
  const c = ctxOf(deps)
  const args = [POOL_SCHEDULER, 'remote-gate', '--host', p.host, '--node-name', p.node]
  args.push('--repo', c.repoRoot, '--sha', range.head, '--base-sha', range.base)
  args.push('--base-ref', range.baseRef, '--gate-cmd', range.gateCmd, '--json')
  const opts = { cwd: c.repoRoot, env: c.env, encoding: 'utf8' as const, maxBuffer: MAX_BUFFER }
  return { cmd: process.execPath, args, opts: { ...opts, timeout: range.timeoutMs } }
}

export interface PostJobSessionSpec {
  readonly prompt: string
  /** dispatch-worker argv (script path first) for a worktree + prompt file: identical locally and remotely. */
  readonly argv: (at: { worktree: string; promptFile: string }) => string[]
  /** The same session on the dispatcher host (only when no remote is eligible and `local` is enabled). */
  readonly runLocal: () => SpawnResult
}

function git(c: Ctx, cwd: string, args: readonly string[]): GitRun {
  const r = c.spawn('git', ['-C', cwd, ...args], { env: c.env, encoding: 'utf8' })
  return gitRunOf(r, `git ${args.slice(0, 2).join(' ')}`)
}

const sessionPort = (c: Ctx, jobKind: SessionKind): RemoteSessionPort => ({
  repoRoot: c.repoRoot,
  jobKind,
  scheduler: args => scheduler(c, args),
  git: (cwd, args) => git(c, cwd, args),
  say: c.say,
})

/**
 * Why none of a session's nodes ran it: none is left that could (`no_qualified_node`), or none had room within the wait
 * bound (`wait_spent`).
 */
export type NodesUnavailable = {
  readonly kind: 'unavailable'
  readonly cause: 'no_qualified_node' | 'wait_spent'
  readonly detail: string
}
export type NodeSession = { readonly kind: 'ran'; readonly result: SpawnResult } | NodesUnavailable
type QualifiedPlacement = {
  readonly kind: 'placed'
  readonly placed: Placed
  /** The lease of a placement on the dispatcher host (a remote one carries its own). */
  readonly localLease: string | null
}

/** One lease-recording pick among `nodes`, best first: the first that admits the job takes it. No nodes, no pick (null). */
function qualifiedPick(
  wait: JobWait,
  kind: PostJobKind,
  c: Ctx,
  nodes: readonly string[],
): PickResult | null {
  if (nodes.length === 0) return null
  const mark = c.clock.mark(c.env)
  const args = ['pick', '--job', kind, '--lease-pid', String(process.pid), '--json']
  const pinned = nodes.flatMap(n => ['--node-name', n])
  return { ...pickRun(c, wait, [...args, ...pinned]), mark, nodes }
}

/**
 * Wait for any of `nodes()` to admit the session, in the line, at the pace and until the deadline of an unpinned one
 * (`awaitRemote`). `nodes()` is read again before each pick; it holds no lease while it waits.
 */
function awaitQualifiedNode(
  job: PostJobRef,
  kind: PostJobKind,
  c: Ctx,
  nodes: () => readonly string[],
  deadline: number,
): QualifiedPlacement | NodesUnavailable {
  const start = c.clock.now()
  const wait = newJobWait(kind, true)
  const pick = () => qualifiedPick(wait, kind, c, nodes())
  let line: PickLine | null = null
  try {
    let got = pick()
    for (let refusals = 0; ; refusals++) {
      if (got === null) {
        const detail = `${QUALIFIED_NODE_WAIT} (pick: ${NO_ELIGIBLE_NODE})`
        return { kind: 'unavailable', cause: 'no_qualified_node', detail }
      }
      const waited = c.clock.now() - start
      const waitedMs = refusals === 0 ? null : waited
      const why = `${QUALIFIED_NODE_WAIT} (pick: ${pickReason(got.r, got.d)})`
      const reason = refusals === 0 ? 'placed' : why
      const p = remoteOf(got.d)
      if (p !== null)
        return { kind: 'placed', placed: remote(p, reason, waitedMs), localLease: null }
      if (got.d?.action === 'place') {
        const localLease = typeof got.d.leaseId === 'string' ? got.d.leaseId : null
        return { kind: 'placed', placed: { ...local(reason, waitedMs), reason }, localLease }
      }
      const never = got.d?.action === 'refuse' || got.d?.reason === NO_ELIGIBLE_NODE
      if (never || nodes().length === 0)
        return { kind: 'unavailable', cause: 'no_qualified_node', detail: why }
      if (c.clock.now() >= deadline)
        return { kind: 'unavailable', cause: 'wait_spent', detail: `${why}; waited_ms=${waited}` }
      if (refusals === 0) {
        line = pickLine(job, kind, c)
        line?.refused(got.mark, start, got.d, got.nodes)
      }
      c.say(waitLine(job, kind, waited, why))
      got = nextPick(job, kind, c, line, got.mark, POST_JOB_WAIT_PROBE_MS, deadline, pick)
    }
  } finally {
    line?.leave()
    endJobWait(wait, { env: c.env })
  }
}

/**
 * Run a session that only `nodes()` can run (best first; pool node names, LOCAL_NODE = the dispatcher host, never while
 * `local` is disabled). A full pool is a wait for whichever of them has room first, bounded like an unpinned session's
 * (KOVO_POST_JOB_REMOTE_WAIT_MAX_MS). A node found unreachable before the session ran is not asked again.
 */
export function runSessionOnNodes(
  job: PostJobRef,
  spec: PostJobSessionSpec,
  deps: PostJobDeps,
  nodes: () => readonly string[],
): NodeSession {
  const c = ctxOf(deps)
  const kind = POST_JOB_KIND.session
  const lost = new Set<string>()
  const able = () => nodes().filter(n => !lost.has(n) && !(n === LOCAL_NODE && c.localDisabled()))
  const bypass = poolBypass(job, c)
  if (bypass) {
    if (!able().includes(LOCAL_NODE))
      return { kind: 'unavailable', cause: 'no_qualified_node', detail: bypass.reason }
    logPlacement(job, kind, bypass, c.say)
    c.onPlaced()
    return { kind: 'ran', result: spec.runLocal() }
  }
  const deadline = c.clock.now() + remoteWaitMaxMs(c.env)
  for (;;) {
    const got = awaitQualifiedNode(job, kind, c, able, deadline)
    if (got.kind === 'unavailable') return got
    const { p } = got.placed
    logPlacement(job, kind, got.placed, c.say)
    c.onPlaced()
    const ran = holdLeaseForWork(placementHold(job, p, got.localLease, kind, c), {
      kind: 'blocking_steps',
      run: step =>
        step('unbounded', () =>
          p.where === 'remote'
            ? runRemoteSession(job, spec, p, sessionPort(c, kind))
            : { result: spec.runLocal() },
        ),
    })
    if ('result' in ran) return { kind: 'ran', result: ran.result }
    const node = p.where === 'remote' ? p.node : LOCAL_NODE
    lost.add(node)
    c.say(
      `[kovo-dispatch] POST_JOB_NODE_UNREACHABLE job=${job.stream} kind=${kind} node=${node} reason=${ran.fellBack}`,
    )
  }
}

/**
 * Run one pinned dispatch-worker session for `job` on a placed pool node (remote-exec + pull-back), else
 * locally via `spec.runLocal`. Returns the spawnSync-shaped result of whichever host ran it.
 */
export function runPostJobSession(
  job: PostJobRef,
  spec: PostJobSessionSpec,
  deps: PostJobDeps,
  kind: SessionKind = POST_JOB_KIND.session,
): SpawnResult {
  // Unplaced: EX_TEMPFAIL (no verdict, never a session result); the dispatcher host never runs it instead.
  const refused = (reason: string): SpawnResult => {
    const stderr = `[kovo-dispatch] POST_JOB_UNPLACED job=${job.stream} reason=${reason}`
    return { status: INFRA_FAULT_EXIT, stdout: '', stderr }
  }
  // A session has no wall budget: its lease is heartbeat-held (unbounded step) for exactly the session's life.
  const run = (p: PostJobPlacement, step: BlockingStep): SpawnResult => {
    if (p.where === 'unplaced') return refused(p.reason)
    if (p.where === 'local') return step('unbounded', spec.runLocal)
    const port = sessionPort(ctxOf(deps), kind)
    const remote = step('unbounded', () => runRemoteSession(job, spec, p, port))
    if ('result' in remote) return remote.result
    const fb = logPostJobFallback(job, kind, p, remote.fellBack, deps)
    return fb.to === 'local' ? spec.runLocal() : refused(fb.reason)
  }
  return withPostJobPlacement(job, kind, deps, run)
}
