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
 * remote node, or a remote reported unreachable before anything ran (`fallbackLocal`). A `pool_saturated` pick first
 * compares the least-loaded remote with the dispatcher host's own headroom (`status --json` local row) and takes the
 * remote (pinned lease pick) when it has at least as much: a saturated remote beats a more saturated local. When that
 * pinned pick declines, the dispatcher host (busier than every remote, and running the consumer, reviews and gates) waits
 * for remote headroom instead: the remote-only pick is re-run every INFLIGHT_RAMP_MS until it places, local headroom
 * recovers to the best remote's, or the kind's lease TTL (the post-job's own bound) runs out (`saturated_wait_deadline`).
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
const { INFLIGHT_RAMP_MS } = (await import(
  new URL('./pool-headroom.mjs', import.meta.url).href
)) as {
  INFLIGHT_RAMP_MS: number
}
const { leaseTtlMs } = (await import(new URL('./pool-profiles.mjs', import.meta.url).href)) as {
  leaseTtlMs: (jobKind: string) => number
}

/** Pool job kinds (scripts/lib/pool-profiles.mjs): pinned-Opus sessions, the preflight gate, the pre-enqueue check. */
export const POST_JOB_KIND = Object.freeze({
  session: 'kernel-review',
  gate: 'preflight-review',
  preEnqueue: 'pre-enqueue-check',
} as const)
export type PostJobKind = (typeof POST_JOB_KIND)[keyof typeof POST_JOB_KIND]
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

/** A placement, the reason its log line prints, and how long a saturated pool was waited on (null = no wait). */
interface Placed {
  readonly p: PostJobPlacement
  readonly reason: string
  readonly waitedMs: number | null
}
const local = (why: string, waitedMs: number | null = null): Placed => ({
  p: { where: 'local', why },
  reason: `no_remote_eligible (${why})`,
  waitedMs,
})
const remote = (p: PostJobPlacement, reason: string, waitedMs: number | null = null): Placed => ({
  p,
  reason,
  waitedMs,
})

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

/** The lease-recording remote-only pick (`pick --exclude-node local`): its result and `--json` decision. */
function remoteOnlyPick(
  kind: PostJobKind,
  c: Ctx,
): { r: SpawnResult; d: Record<string, unknown> | null } {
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

/**
 * A `pool_saturated` remote-only pick: the least-loaded remote still beats a dispatcher host with less headroom.
 * Place on `bestNode` when its headroom >= local's: a lease-recording pinned pick whose admission floor is the
 * dispatcher host's headroom (`--min-headroom`), since `bestNode` already failed the job's own tier floor and would
 * be declined again by it. The transaction re-checks the node's headroom (and cores/RAM fit) against that bar.
 * Local when local's headroom is unknown or higher. A declined pinned pick waits for remote headroom
 * (`waitForRemote`) rather than loading local.
 */
function placeSaturated(
  job: PostJobRef,
  kind: PostJobKind,
  c: Ctx,
  best: { node: string; ratio: number },
): Placed {
  const localRatio = localHeadroom(c)
  const ratios = `local=${ratio2(localRatio)} best=${ratio2(best.ratio)}`
  if (localRatio === null || best.ratio < localRatio)
    return local(`pick: pool_saturated; ${ratios}`)
  const leasePid = String(process.pid)
  const pinned = ['pick', '--job', kind, '--node-name', best.node, '--lease-pid', leasePid]
  pinned.push('--min-headroom', pinnedFloorArg(localRatio), '--json')
  const p = remoteOf(lastJsonLine(scheduler(c, pinned).stdout))
  if (p !== null) return remote(p, `saturated_least_loaded (${ratios})`)
  return waitForRemote(job, kind, c, localRatio, best.ratio)
}

/**
 * Local is busier than every remote and the pinned pick declined: re-run the remote-only pick every
 * INFLIGHT_RAMP_MS (the window a lease's billed cost takes to reach load1, so a sooner pick sees the same pool)
 * until it places, local headroom reaches the best remote's (or turns unreadable / the pool stops reporting
 * saturation: the pre-wait local rules), or the kind's lease TTL — the post-job's own bound — runs out.
 */
function waitForRemote(
  job: PostJobRef,
  kind: PostJobKind,
  c: Ctx,
  firstLocal: number,
  firstBest: number,
): Placed {
  const start = c.clock.now()
  const deadline = start + leaseTtlMs(kind)
  let ratios = `local=${ratio2(firstLocal)} best=${ratio2(firstBest)}`
  for (;;) {
    const waited = c.clock.now() - start
    if (c.clock.now() >= deadline) {
      const p: PostJobPlacement = { where: 'local', why: `saturated_wait_deadline; ${ratios}` }
      return { p, reason: `saturated_wait_deadline (${ratios})`, waitedMs: waited }
    }
    c.say(
      `[kovo-dispatch] POST_JOB_PLACEMENT_WAIT job=${job.stream} kind=${kind} waited_ms=${waited} ${ratios}`,
    )
    c.clock.sleep(Math.min(INFLIGHT_RAMP_MS, deadline - c.clock.now()))
    const { r, d } = remoteOnlyPick(kind, c)
    const p = remoteOf(d)
    const waitedNow = c.clock.now() - start
    if (p !== null) return remote(p, `saturated_wait (${ratios})`, waitedNow)
    const best = saturatedBest(d)
    if (best === null) return local(`pick: ${pickReason(r, d)}`, waitedNow)
    const localRatio = localHeadroom(c)
    ratios = `local=${ratio2(localRatio)} best=${ratio2(best.ratio)}`
    if (localRatio === null || localRatio >= best.ratio)
      return local(`pick: pool_saturated; ${ratios}`, waitedNow)
  }
}

/** One lease-recording pick that never selects the dispatcher host; `pin` (a reason) skips the pool entirely. */
function placePostJob(job: PostJobRef, kind: PostJobKind, c: Ctx, pin: string | null): Placed {
  if (pin) return local(pin)
  if (job.postJobPool === 'local') return local('dispatch --pool local')
  if (poolOffByEnv(c.env)) return local('KOVO_POOL_OFF=1 / CI')
  if (!poolServesRepo(c.repoRoot, c.env)) return local('repo-not-pool-served')
  if (!c.injectedTransport && inTestContext(c.env)) return local('test-context')
  const { r, d } = remoteOnlyPick(kind, c)
  const p = remoteOf(d)
  if (p !== null) return remote(p, 'placed')
  const best = saturatedBest(d)
  if (best !== null) return placeSaturated(job, kind, c, best)
  return local(`pick: ${pickReason(r, d)}`)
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
  const placed = placePostJob(job, kind, c, pin)
  logPlacement(job, kind, placed, c.say)
  const { p } = placed
  try {
    return run(p)
  } finally {
    release(p, c)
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
