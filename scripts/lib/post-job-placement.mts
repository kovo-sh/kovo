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
 *     dispatcher check (check-kernel-review, resolveRange, the note) runs on the pulled head.
 *   - Gates (`postJobGateSpec`): `pool-scheduler.mjs remote-gate` (head + merge-base shipped, the merge-base bound
 *     to KOVO_GATE_BASE_REF remotely) as a spawn spec the caller may run beside other children.
 * Local is used only when no remote is eligible: `--pool local` / KOVO_POOL_OFF=1 / CI, a pick that places no
 * remote node, or a remote reported unreachable before anything ran (`fallbackLocal`). A transiently full pool
 * (pool-headroom CAPACITY_WAIT_REASONS: `pool_saturated`, `gate_priority`, `nodes_unavailable`, `insufficient_*`) never
 * dumps the post-job on a protected dispatcher host (headroom below HEADLESS_FIRST_MIN_RATIO, or already running a heavy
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
 */

import { spawnSync as nodeSpawnSync, type SpawnSyncOptions } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { KOVO_TMPDIR_SHELL_PRELUDE } from './kovo-tmpdir.mjs'
import { underTestRunner } from './pool-leases.mjs'
import { CANONICAL_LAYOUT } from './pool-registry.mts'

const { poolOffByEnv } = (await import(new URL('../run-batch.mjs', import.meta.url).href)) as {
  poolOffByEnv: (env: Env) => boolean
}
const { CAPACITY_WAIT_REASONS, HEADLESS_FIRST_MIN_RATIO, billedProfile } = (await import(
  new URL('./pool-headroom.mjs', import.meta.url).href
)) as {
  CAPACITY_WAIT_REASONS: readonly string[]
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
  }) => { decision: { action: string }; lease: { id: string } | null }
}

/** Pool job kinds (scripts/lib/pool-profiles.mjs): pinned-Opus sessions, the preflight gate, the pre-enqueue check. */
export const POST_JOB_KIND = Object.freeze({
  session: 'kernel-review',
  gate: 'preflight-review',
  preEnqueue: 'pre-enqueue-check',
} as const)
export type PostJobKind = (typeof POST_JOB_KIND)[keyof typeof POST_JOB_KIND]
/** The heavy post-job gates (tsc + tests): the dispatcher host runs at most ONE of them at a time (`holdLocalGateSlot`). */
const LOCAL_GATE_KINDS = Object.freeze([POST_JOB_KIND.gate, POST_JOB_KIND.preEnqueue] as const)
/** The ledger node name of the dispatcher host's local gate slot (pool-profiles DEFAULT_POOL `local`). */
const LOCAL_NODE = 'local'
/** pool-leases LEASE_LOCK busyCode: the ledger lock stayed contended past its retry window. */
const LEDGER_BUSY_CODE = 'ELEASELOCKBUSY'
/** Probe cadence of every placement wait (remote headroom, the local gate slot). */
const POST_JOB_WAIT_PROBE_MS = 20_000
/** Operator bound on waiting for a remote while the dispatcher host is protected; env override in ms. */
const REMOTE_WAIT_BUDGET_MS = 600_000
const REMOTE_WAIT_MAX_ENV = 'KOVO_POST_JOB_REMOTE_WAIT_MAX_MS'
const LOCAL_PROTECTED_WAIT = 'local_protected_wait'
/**
 * Sourced by remote Claude sessions on a pool node (kovo-dispatch buildJobCommand shares it). A shell word expanded on
 * the executing node, so it is the canonical state layout with `~` as `$HOME` (never this host's resolved state dir).
 */
export const ANTHROPIC_ENV_FILE = `${CANONICAL_LAYOUT.state.replace(/^~(?=\/)/, '$HOME')}/anthropic-env.sh`
/** The dispatcher checkout's scheduler (like the merge train), never the branch's possibly-edited copy. */
const POOL_SCHEDULER = fileURLToPath(new URL('../pool-scheduler.mjs', import.meta.url))
const SHA_RE = /^[0-9a-f]{40}$/
/**
 * The pool-served repo's identity: its root commit, present in every pool node's clone (layout.repo) and every
 * checkout the dispatcher runs from. A constant, not the dispatcher checkout's own root, so a fixture that copied
 * scripts/ into a fresh repo still never matches.
 */
export const POOL_REPO_GENESIS = 'b727e28ec17c509acbe87a6fa3d2717366137d44'
/** Shell words bound on the executing node (never re-quoted): its worktree and the materialized prompt. */
const REMOTE_WORKTREE = '"$PWD"'
const REMOTE_PROMPT = '"$KOVO_POST_JOB_PROMPT"'
/**
 * `remote-exec --json` sends the node's whole output to the scheduler's stderr (its stdout is the JSON result), so
 * the session's stdout crosses it as ONE base64 line on the node's stderr (line-buffered by the scheduler, hence never
 * split) after the session exits; `runRemoteSession` decodes it back into `stdout` (local-run parity).
 */
const REMOTE_STDOUT_FRAME = 'KOVO_POST_JOB_STDOUT_B64 '
const MAX_BUFFER = 64 << 20

type Env = Record<string, string | undefined>
export interface SpawnResult {
  readonly status: number | null
  readonly stdout?: unknown
  readonly stderr?: unknown
}
export type SpawnFn = (cmd: string, args: readonly string[], opts: SpawnSyncOptions) => SpawnResult
export interface PostJobDeps {
  readonly repoRoot: string
  readonly env?: Env
  readonly say?: (line: string) => void
  readonly spawnSync?: SpawnFn
  /** The saturated-pool wait's clock (default: wall clock + a blocking sleep; the placement path is synchronous). */
  readonly clock?: WaitClock
}
export interface WaitClock {
  readonly now: () => number
  readonly sleep: (ms: number) => void
}
const SLEEP_CELL = new Int32Array(new SharedArrayBuffer(4))
const wallClock: WaitClock = {
  now: () => Date.now(),
  sleep: ms => void Atomics.wait(SLEEP_CELL, 0, 0, Math.max(0, ms)),
}
/** The job-done ctx fields placement reads (`postJobPool` is the dispatch `--pool`; absent = auto). */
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

interface Ctx {
  readonly repoRoot: string
  readonly env: Env
  readonly say: (line: string) => void
  readonly spawn: SpawnFn
  readonly clock: WaitClock
  /** The caller supplied its own scheduler transport (scripted spawn or ssh shim + registry). */
  readonly injectedTransport: boolean
}
const defaultSpawn: SpawnFn = (cmd, args, opts) => nodeSpawnSync(cmd, args, opts)
const ctxOf = (deps: PostJobDeps): Ctx => {
  const env = deps.env ?? process.env
  const scripted = deps.spawnSync !== undefined && deps.spawnSync !== nodeSpawnSync
  return {
    repoRoot: deps.repoRoot,
    env,
    say: deps.say ?? (() => {}),
    spawn: deps.spawnSync ?? defaultSpawn,
    clock: deps.clock ?? wallClock,
    injectedTransport: scripted || (!!env.KOVO_SSH_BIN && !!env.KOVO_COMPUTE_POOL),
  }
}
/**
 * `repoRoot`'s object store holds POOL_REPO_GENESIS. Read with the real git (never the injected transport) and
 * without inherited GIT_* repo overrides, so it is always the identity of `repoRoot` itself.
 */
function poolServesRepo(repoRoot: string, env: Env): boolean {
  const gitEnv = Object.fromEntries(Object.entries(env).filter(([k]) => !k.startsWith('GIT_')))
  const args = ['-C', repoRoot, 'cat-file', '-e', `${POOL_REPO_GENESIS}^{commit}`]
  return nodeSpawnSync('git', args, { env: gitEnv, stdio: 'ignore' }).status === 0
}
/** `node --test` in this process or in the env handed to the placed children. */
const inTestContext = (env: Env): boolean => underTestRunner() || underTestRunner(env, [])
const text = (v: unknown): string => (v == null ? '' : String(v))
const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`

/** Last stdout line as a JSON object (the pool-scheduler `--json` result), else null. */
function lastJsonLine(stdout: unknown): Record<string, unknown> | null {
  const last = text(stdout).trim().split('\n').pop() ?? ''
  try {
    const v: unknown = JSON.parse(last)
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
  } catch {
    return null // no / partial JSON: the caller reads it as "no decision" (local) or a failed run
  }
}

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
const remote = (p: PostJobPlacement, reason: string, waitedMs: number | null = null): Placed => ({
  p,
  reason,
  waitedMs,
  pool: 'consulted',
})

/** KOVO_POST_JOB_REMOTE_WAIT_MAX_MS (a non-negative integer ms), else REMOTE_WAIT_BUDGET_MS; malformed fails fast. */
function remoteWaitMaxMs(env: Env): number {
  const raw = env[REMOTE_WAIT_MAX_ENV]
  if (raw === undefined || raw.trim() === '') return REMOTE_WAIT_BUDGET_MS
  const ms = Number(raw)
  if (Number.isSafeInteger(ms) && ms >= 0) return ms
  throw new Error(
    `${REMOTE_WAIT_MAX_ENV} must be a non-negative integer of ms (got ${JSON.stringify(raw)})`,
  )
}

/** A `pick --json` place decision on a non-local node, else null. */
function remoteOf(d: Record<string, unknown> | null): PostJobPlacement | null {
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

/** A scheduler pick run and its `--json` decision. */
interface PickResult {
  readonly r: SpawnResult
  readonly d: Record<string, unknown> | null
}
/** The lease-recording remote-only pick (`pick --exclude-node local`): its result and `--json` decision. */
function remoteOnlyPick(kind: PostJobKind, c: Ctx): PickResult {
  const leasePid = String(process.pid)
  const args = ['pick', '--job', kind, '--exclude-node', 'local', '--lease-pid', leasePid, '--json']
  const r = scheduler(c, args)
  return { r, d: lastJsonLine(r.stdout) }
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
  kind: PostJobKind,
  c: Ctx,
  node: string,
  localRatio: number,
): PostJobPlacement | null {
  const leasePid = String(process.pid)
  const pinned = ['pick', '--job', kind, '--node-name', node, '--lease-pid', leasePid]
  pinned.push('--min-headroom', pinnedFloorArg(localRatio), '--json')
  return remoteOf(lastJsonLine(scheduler(c, pinned).stdout))
}

/** A lease the ledger holds for one of the dispatcher host's heavy post-job gates. */
const holdsLocalGate = (l: LeaseRow): boolean =>
  l.node === LOCAL_NODE && (LOCAL_GATE_KINDS as readonly string[]).includes(String(l.jobKind))
/** A busy ledger lock (pool-leases busyCode) is a transient contention, read as "the slot may be taken". */
const ledgerBusy = (err: unknown): boolean => (err as { code?: unknown })?.code === LEDGER_BUSY_CODE

/** The dispatcher host already runs a heavy post-job gate (a live `local` gate lease in the pool ledger). */
function localGateBusy(c: Ctx): boolean {
  try {
    return readLeaseSnapshot({ env: c.env }).leases.some(holdsLocalGate)
  } catch (err) {
    if (ledgerBusy(err)) return true
    throw err
  }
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

/**
 * A remote-only pick that did not place. A non-capacity reason (`no_eligible_node`, ...) places local. On a
 * transiently full pool (pool-headroom CAPACITY_WAIT_REASONS) a `pool_saturated` least-loaded remote with at least the
 * dispatcher host's headroom is taken through a pinned pick (a saturated remote beats a more saturated local). Otherwise,
 * while the dispatcher host is protected (`localProtected`), the remote-only pick is re-run every
 * POST_JOB_WAIT_PROBE_MS until it places, the host stops being protected, the pool stops reporting a capacity wait
 * (the pre-wait local rules), or KOVO_POST_JOB_REMOTE_WAIT_MAX_MS runs out (`local_protected_wait_deadline`: local,
 * still behind the one-gate local slot).
 */
function placeOrWait(job: PostJobRef, kind: PostJobKind, c: Ctx, first: PickResult): Placed {
  const start = c.clock.now()
  const deadline = start + remoteWaitMaxMs(c.env)
  let { r, d } = first
  let waitedMs: number | null = null
  for (;;) {
    if (!CAPACITY_WAIT_REASONS.includes(String(d?.reason)))
      return local(`pick: ${pickReason(r, d)}`, waitedMs)
    const localRatio = localHeadroom(c)
    const best = saturatedBest(d)
    const ratios = `local=${ratio2(localRatio)} best=${ratio2(best?.ratio ?? null)}`
    if (waitedMs === null && best !== null && localRatio !== null && best.ratio >= localRatio) {
      const p = pinnedPick(kind, c, best.node, localRatio)
      if (p !== null) return remote(p, `saturated_least_loaded (${ratios})`)
    }
    const why = `pick: ${pickReason(r, d)}; ${ratios}`
    if (!localProtected(localRatio, c)) return local(why, waitedMs)
    if (c.clock.now() >= deadline) {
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
    c.say(waitLine(job, kind, c.clock.now() - start, `${LOCAL_PROTECTED_WAIT} (${why})`))
    c.clock.sleep(Math.min(POST_JOB_WAIT_PROBE_MS, deadline - c.clock.now()))
    ;({ r, d } = remoteOnlyPick(kind, c))
    waitedMs = c.clock.now() - start
    const p = remoteOf(d)
    if (p !== null) return remote(p, `${LOCAL_PROTECTED_WAIT} (${why})`, waitedMs)
  }
}

/** One lease-recording pick that never selects the dispatcher host; `pin` (a reason) skips the pool entirely. */
function placePostJob(job: PostJobRef, kind: PostJobKind, c: Ctx, pin: string | null): Placed {
  if (pin) return pinnedLocal(pin)
  if (job.postJobPool === 'local') return pinnedLocal('dispatch --pool local')
  if (poolOffByEnv(c.env)) return pinnedLocal('KOVO_POOL_OFF=1 / CI')
  if (!poolServesRepo(c.repoRoot, c.env)) return pinnedLocal('repo-not-pool-served', 'isolated')
  if (!c.injectedTransport && inTestContext(c.env)) return pinnedLocal('test-context', 'isolated')
  const first = remoteOnlyPick(kind, c)
  const p = remoteOf(first.d)
  if (p !== null) return remote(p, 'placed')
  return placeOrWait(job, kind, c, first)
}

/** Take the dispatcher host's single heavy-gate slot: a `local` lease recorded only while no other one is live. */
function tryLocalGateSlot(kind: PostJobKind, c: Ctx): { got: boolean; leaseId: string | null } {
  const prof = billedProfile(JOB_PROFILES[kind], kind)
  try {
    const { decision, lease } = transactPlacement({
      env: c.env,
      jobKind: kind,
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
    })
    return { got: decision.action === 'place', leaseId: lease?.id ?? null }
  } catch (err) {
    if (ledgerBusy(err)) return { got: false, leaseId: null }
    throw err
  }
}

/**
 * A heavy post-job gate (preflight-review, pre-enqueue-check) placed local runs only while it holds the dispatcher
 * host's ONE local gate slot (`tryLocalGateSlot`); otherwise it waits, probing every POST_JOB_WAIT_PROBE_MS, and a
 * pool-consulted placement also re-runs the remote-only pick and takes a remote that frees up first. Each wait is
 * bounded by the holder's lease TTL (the slot is pruned when its owner dies or its TTL ends).
 */
function holdLocalGateSlot(job: PostJobRef, kind: PostJobKind, c: Ctx, placed: Placed): Held {
  if (placed.p.where !== 'local' || placed.pool === 'isolated') return { placed, slot: null }
  if (!(LOCAL_GATE_KINDS as readonly string[]).includes(kind)) return { placed, slot: null }
  const start = c.clock.now()
  for (let probes = 0; ; probes++) {
    const slot = tryLocalGateSlot(kind, c)
    const waited = c.clock.now() - start
    if (slot.got) {
      if (probes === 0) return { placed, slot: slot.leaseId }
      return {
        placed: { ...placed, waitedMs: (placed.waitedMs ?? 0) + waited },
        slot: slot.leaseId,
      }
    }
    c.say(waitLine(job, kind, waited, `local_gate_busy (${placed.p.why})`))
    c.clock.sleep(POST_JOB_WAIT_PROBE_MS)
    if (placed.pool !== 'consulted') continue
    const p = remoteOf(remoteOnlyPick(kind, c).d)
    if (p !== null) {
      const waitedMs = (placed.waitedMs ?? 0) + c.clock.now() - start
      return { placed: remote(p, 'local_gate_busy_wait', waitedMs), slot: null }
    }
  }
}

function logPlacement(job: PostJobRef, kind: PostJobKind, placed: Placed, say: Ctx['say']): void {
  const { p } = placed
  const host = p.where === 'remote' ? p.host : 'local'
  const waited = placed.waitedMs === null ? '' : ` waited_ms=${placed.waitedMs}`
  say(
    `[kovo-dispatch] POST_JOB_PLACEMENT job=${job.stream} kind=${kind} host=${host} reason=${placed.reason}${waited}`,
  )
}

/** A remote that was unreachable before it ran: logged as the local fallback the caller then takes. */
export function logPostJobFallback(
  job: PostJobRef,
  kind: PostJobKind,
  p: PostJobPlacement,
  why: string,
  deps: PostJobDeps,
): void {
  const from = p.where === 'remote' ? p.host : 'local'
  logPlacement(job, kind, local(`remote ${from} ${why}`), ctxOf(deps).say)
}

function release(p: PostJobPlacement, c: Ctx): void {
  if (p.where !== 'remote' || !p.leaseId) return
  const r = scheduler(c, ['release', '--lease-id', p.leaseId, '--json'])
  if (r.status !== 0) {
    c.say(
      `[kovo-dispatch] POST_JOB_LEASE_RELEASE_FAILED lease=${p.leaseId} exit=${r.status ?? 'signal'} (expires by TTL)`,
    )
  }
}

/** Place one post-job step (`pin` = why it must stay local), run it, and always release the placement lease. */
export function withPostJobPlacement<T>(
  job: PostJobRef,
  kind: PostJobKind,
  deps: PostJobDeps,
  run: (p: PostJobPlacement) => T,
  pin: string | null = null,
): T {
  const c = ctxOf(deps)
  const { placed, slot } = holdLocalGateSlot(job, kind, c, placePostJob(job, kind, c, pin))
  logPlacement(job, kind, placed, c.say)
  const { p } = placed
  try {
    return run(p)
  } finally {
    release(p, c)
    if (slot !== null) releasePlacementLease(slot, { env: c.env })
  }
}

/** `fallbackLocal` reason of a pool-scheduler remote-exec / remote-gate `--json` result, else null. */
export function remoteFallbackReason(r: SpawnResult): string | null {
  const res = lastJsonLine(r.stdout)
  return res?.fallbackLocal === true ? text(res.reason) || 'unreachable' : null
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
  const args = [
    POOL_SCHEDULER,
    'remote-gate',
    '--host',
    p.host,
    '--node-name',
    p.node,
    '--repo',
    c.repoRoot,
  ]
  args.push('--sha', range.head, '--base-sha', range.base, '--base-ref', range.baseRef)
  args.push('--gate-cmd', range.gateCmd, '--json')
  const opts = {
    cwd: c.repoRoot,
    env: c.env,
    encoding: 'utf8' as const,
    maxBuffer: MAX_BUFFER,
    timeout: range.timeoutMs,
  }
  return { cmd: process.execPath, args, opts }
}

export interface PostJobSessionSpec {
  readonly prompt: string
  /** dispatch-worker argv (script path first) for a worktree + prompt file: identical locally and remotely. */
  readonly argv: (at: { worktree: string; promptFile: string }) => string[]
  /** The same session on the dispatcher host (only when no remote is eligible). */
  readonly runLocal: () => SpawnResult
}

/** The `bash -c` command a pool node runs: prompt materialized under its KOVO_TMPDIR, worker in its worktree. */
function remoteSessionCommand(spec: Pick<PostJobSessionSpec, 'prompt' | 'argv'>): string {
  const argv = spec.argv({ worktree: REMOTE_WORKTREE, promptFile: REMOTE_PROMPT })
  const words = argv.map(a => (a === REMOTE_WORKTREE || a === REMOTE_PROMPT ? a : shellQuote(a)))
  const b64 = Buffer.from(spec.prompt, 'utf8').toString('base64')
  return [
    KOVO_TMPDIR_SHELL_PRELUDE,
    `if [ -f "${ANTHROPIC_ENV_FILE}" ]; then . "${ANTHROPIC_ENV_FILE}"; fi`,
    'KOVO_POST_JOB_PROMPT="$(mktemp "$KOVO_TMPDIR/kovo-post-job-XXXXXX")"',
    'KOVO_POST_JOB_OUT="$(mktemp "$KOVO_TMPDIR/kovo-post-job-out-XXXXXX")"',
    `trap 'rm -f "$KOVO_POST_JOB_PROMPT" "$KOVO_POST_JOB_OUT"' EXIT`,
    `printf '%s' ${shellQuote(b64)} | base64 -d > "$KOVO_POST_JOB_PROMPT"`,
    `node ${words.join(' ')} > "$KOVO_POST_JOB_OUT"`,
    'kovo_post_job_rc=$?',
    `printf '${REMOTE_STDOUT_FRAME}%s\\n' "$(base64 < "$KOVO_POST_JOB_OUT" | tr -d '\\n')" >&2`,
    'exit "$kovo_post_job_rc"',
  ].join('\n')
}

function git(
  c: Ctx,
  cwd: string,
  args: readonly string[],
): { ok: boolean; out: string; err: string } {
  const r = c.spawn('git', ['-C', cwd, ...args], { env: c.env, encoding: 'utf8' })
  return { ok: r.status === 0, out: text(r.stdout).trim(), err: text(r.stderr).trim() }
}

/** Fast-forward agents/<stream> (checked out in the local worktree) onto the pulled-back sha; null = done. */
function fastForwardPulled(job: PostJobRef, sha: string, scratch: string, c: Ctx): string | null {
  const on = git(c, job.localWorktree, ['symbolic-ref', '-q', 'HEAD'])
  if (on.out !== `refs/heads/${job.branch}`)
    return `worktree ${job.localWorktree} is not on ${job.branch}`
  const ff = git(c, job.localWorktree, ['merge', '--ff-only', '--quiet', sha])
  if (!ff.ok)
    return `git merge --ff-only ${sha.slice(0, 12)}: ${ff.err.split('\n').pop()} (kept on ${scratch})`
  git(c, c.repoRoot, ['branch', '-D', scratch])
  return null
}

type RemoteSession = { readonly fellBack: string } | { readonly result: SpawnResult }

/**
 * The scheduler result re-shaped as the session's own: `stdout` = the decoded REMOTE_STDOUT_FRAME (the last one: it
 * is written after the session exits), `stderr` = the node's output without it. A clean exit with no frame fails
 * closed: callers read verdicts from `stdout` and must never see an empty one in place of the session's.
 */
function remoteSessionResult(r: SpawnResult): SpawnResult {
  const err = text(r.stderr)
  const at = err.lastIndexOf(REMOTE_STDOUT_FRAME)
  if (at < 0) {
    if (r.status !== 0) return { status: r.status, stdout: '', stderr: err }
    return { status: 1, stdout: '', stderr: `${err}\nremote session stdout frame missing` }
  }
  const end = err.indexOf('\n', at)
  const b64 = err.slice(at + REMOTE_STDOUT_FRAME.length, end < 0 ? err.length : end)
  const stdout = Buffer.from(b64, 'base64').toString('utf8')
  return {
    status: r.status,
    stdout,
    stderr: err.slice(0, at) + (end < 0 ? '' : err.slice(end + 1)),
  }
}

function runRemoteSession(
  job: PostJobRef,
  spec: PostJobSessionSpec,
  p: Extract<PostJobPlacement, { where: 'remote' }>,
  c: Ctx,
): RemoteSession {
  const head = git(c, c.repoRoot, [
    'rev-parse',
    '--verify',
    '--quiet',
    `refs/heads/${job.branch}^{commit}`,
  ]).out
  if (!SHA_RE.test(head))
    return { result: { status: 1, stdout: '', stderr: `cannot resolve ${job.branch}` } }
  const scratch = `kovo-post-job/${job.stream}`
  const args = [
    'remote-exec',
    '--host',
    p.host,
    '--node-name',
    p.node,
    '--repo',
    c.repoRoot,
    '--base-ref',
    head,
  ]
  args.push(
    '--job-name',
    `post-job-${job.stream}`,
    '--job-kind',
    POST_JOB_KIND.session,
    '--branch',
    scratch,
  )
  args.push('--cmd', remoteSessionCommand(spec), '--json')
  const r = scheduler(c, args)
  const fellBack = remoteFallbackReason(r)
  if (fellBack !== null) return { fellBack }
  const res = lastJsonLine(r.stdout)
  const pulled =
    typeof res?.resultSha === 'string' && SHA_RE.test(res.resultSha) ? res.resultSha : null
  // A failed run's pulled-back commits land too (as a failed local session's would); its exit still fails closed.
  const ffError = pulled ? fastForwardPulled(job, pulled, scratch, c) : null
  const session = remoteSessionResult(r)
  if (ffError === null) return { result: session }
  const stderr = `${text(session.stderr)}\npull-back: ${ffError}`
  return { result: { status: 1, stdout: session.stdout, stderr } }
}

/**
 * Run one pinned dispatch-worker session for `job` on a placed pool node (remote-exec + pull-back), else
 * locally via `spec.runLocal`. Returns the spawnSync-shaped result of whichever host ran it.
 */
export function runPostJobSession(
  job: PostJobRef,
  spec: PostJobSessionSpec,
  deps: PostJobDeps,
): SpawnResult {
  return withPostJobPlacement(job, POST_JOB_KIND.session, deps, p => {
    if (p.where === 'local') return spec.runLocal()
    const remote = runRemoteSession(job, spec, p, ctxOf(deps))
    if ('result' in remote) return remote.result
    logPostJobFallback(job, POST_JOB_KIND.session, p, remote.fellBack, deps)
    return spec.runLocal()
  })
}
