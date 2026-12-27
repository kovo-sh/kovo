/**
 * Post-job remote offload (`ho-b4f80b66ddec` Wave 0): heavy post-job checks a dispatcher host runs after a remote job
 * finishes (`gen-kernel-manifest.ts --check/--write`, ...) leave that host when the operator disabled `local` for
 * heavy compute, so a DAG burst of simultaneous job completions never stampedes a small dispatcher box.
 *
 *  - `isLocalNodeDisabled`: the compute-pool registry (`KOVO_COMPUTE_POOL`, else
 *    `${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json`, read through pool-registry `loadPoolConfig`) parks
 *    `local` (`disabled: true` or no `local` entry at all; the registry alone decides). `KOVO_POOL_OFF=1`: never
 *    disabled (the pool is off, so this host is the only executor).
 *  - `runOffloadedPostJobCommand`: ONE routing decision, logged as
 *    `POST_JOB_OFFLOAD host=<node> cmd=<cmd> reason=<why>` on stderr. Local runs (`pool_off`, `local_enabled`, or
 *    `test_context`: under `node --test` with the real scheduler) hold `withLocalPostJobLock(label)`. Otherwise the
 *    worktree's exact working tree (an in-progress merge included) is snapshotted into an unreferenced commit, a
 *    remote is picked (`pool-scheduler.mjs pick --exclude-node local`), the command runs there through
 *    `pool-scheduler.mjs remote-exec`, and each `writes` path is copied back from the pulled-back result commit.
 *    With `local` disabled there is NO local fallback: an unplaced pick or an unreachable remote is `unplaced`, and
 *    the caller fails closed. `unplaced.cause` tells a transient capacity wait (`capacity`) from a routing miss.
 *    The pick's placement lease covers the whole blocking `remote-exec` (pool-lease-hold `holdLeaseForWork`, budget
 *    `timeoutMs`, which must be > 0), never just its kind's TTL.
 *  - `runOnPoolNodeAtRef`: that remote half alone at an existing commit (`--base-ref`), for pool-only callers such
 *    as the merge train's base re-run (merge-batch-main-red.mts) on a host whose `local` is disabled.
 *  - `withLocalPostJobLock`: a cross-process lock (`${KOVO_STATE_DIR:-~/.config/kovo}/locks/post-job-<name>.lock`,
 *    file-lock.mts `withFileLockSync`) serializing local post-job checks to concurrency 1. It waits while a live
 *    holder runs and reclaims a dead holder's lock; no wait or staleness cap is invented.
 */
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { withFileLock, withFileLockSync } from './file-lock.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { holdLeaseForWork, type PoolLeaseHold } from './pool-lease-hold.mts'
import { underTestRunner } from './pool-leases.mjs'
import type { NodeCapability } from './pool-capabilities.mts'
import { envLayoutPath, loadPoolConfig } from './pool-registry.mts'
import { PRIORITY_YIELD_REASON } from './pool-scheduler-priority.mts'

type Env = Record<string, string | undefined>
const { poolOffByEnv } = (await import(new URL('../run-batch.mjs', import.meta.url).href)) as {
  poolOffByEnv: (env: Env) => boolean
}
const { CAPACITY_WAIT_REASONS } = (await import(
  new URL('./pool-headroom.mjs', import.meta.url).href
)) as { CAPACITY_WAIT_REASONS: readonly string[] }

/** The dispatcher checkout's scheduler, never the (possibly edited) worktree's copy. */
const POOL_SCHEDULER = fileURLToPath(new URL('../pool-scheduler.mjs', import.meta.url))
const LOCK_RETRY_MS = 50
const MAX_BUFFER_BYTES = 64 << 20
const LOCK_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const OFFLOAD_IDENTITY = Object.freeze({
  GIT_AUTHOR_NAME: 'kovo-post-job-offload',
  GIT_AUTHOR_EMAIL: 'post-job-offload@kovo.invalid',
  GIT_COMMITTER_NAME: 'kovo-post-job-offload',
  GIT_COMMITTER_EMAIL: 'post-job-offload@kovo.invalid',
})

/** One finished command: exit status (null = signal / spawn error, named in `stderr`) and its output. */
export interface RunResult {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
}
/** Runs `argv` in `cwd` on this host. */
export type LocalRunner = (argv: readonly string[], cwd: string) => RunResult
/** Runs `node scripts/pool-scheduler.mjs <args>`. */
export type SchedulerSpawn = (
  args: readonly string[],
  opts: { readonly cwd: string; readonly env: Env; readonly timeoutMs: number },
) => RunResult

export type LocalRoute = 'pool_off' | 'local_enabled' | 'test_context'
/**
 * Why nothing ran: `capacity` = the pick's transient capacity wait (pool-headroom CAPACITY_WAIT_REASONS, e.g.
 * `pool_saturated`, or `priority_yield`: every node is held for a waiting critical job): a later pick may place it.
 * `routing` = anything else (no eligible node, an unreachable remote, the test runner, a routing error): re-picking at
 * once would not change the answer.
 */
export type UnplacedCause = 'capacity' | 'routing'
export type OffloadOutcome =
  | { readonly where: 'local'; readonly route: LocalRoute; readonly result: RunResult }
  | {
      readonly where: 'remote'
      readonly node: string
      readonly host: string
      readonly result: RunResult
    }
  | { readonly where: 'unplaced'; readonly cause: UnplacedCause; readonly reason: string }

export interface OffloadedPostJobCommand {
  /** Lock name + telemetry label (`[A-Za-z0-9._-]`). */
  readonly label: string
  /** The git worktree whose working tree is the command's input. */
  readonly cwd: string
  /** `argv[0] === process.execPath` runs as `node` remotely. */
  readonly argv: readonly string[]
  /** Repo-relative files the command writes: a remote run copies each back into `cwd`. */
  readonly writes: readonly string[]
  /** pool-profiles job kind the remote pick is billed as. */
  readonly jobKind: string
  /** What the picked node must have beyond that job kind's own needs (`pick --require-cap`); null: nothing. */
  readonly requiredCap: NodeCapability | null
  readonly timeoutMs: number
  readonly env: Env
  readonly runLocal: LocalRunner
  readonly scheduler: SchedulerSpawn
  readonly say: (line: string) => void
}

/** A command placed on one pool node (never `local`) at `baseRef`, an existing commit of the `cwd` repo. */
export interface PoolCommandAtRef extends Omit<OffloadedPostJobCommand, 'runLocal'> {
  readonly baseRef: string
}
/** Where a pool-only command ended: ran on a remote node, or never placed (the caller fails closed). */
export type PoolOutcome = Exclude<OffloadOutcome, { readonly where: 'local' }>

const fold = (r: ReturnType<typeof spawnSync>, what: string): RunResult =>
  r.error
    ? { status: null, stdout: String(r.stdout ?? ''), stderr: `${what}: ${r.error.message}` }
    : {
        status: r.status,
        stdout: String(r.stdout ?? ''),
        stderr: `${String(r.stderr ?? '')}${r.signal ? `\n${what}: killed by ${r.signal}` : ''}`,
      }

/** The real `pool-scheduler.mjs` transport. */
export const spawnPoolScheduler: SchedulerSpawn = (args, opts) =>
  fold(
    spawnSync(process.execPath, [POOL_SCHEDULER, ...args], {
      cwd: opts.cwd,
      env: ensureKovoTmpEnv(opts.env),
      encoding: 'utf8',
      timeout: opts.timeoutMs,
      maxBuffer: MAX_BUFFER_BYTES,
    }),
    `pool-scheduler ${args[0] ?? ''}`,
  )

/**
 * Whether the registry parks `local` for heavy compute: pool-registry `loadPoolConfig` is the ONLY owner of that
 * answer (`disabled: true` entries are filtered there; unknown keys such as `enabled` are warned and ignored), so this
 * agrees with every other placement reader (`poolConfig().some(n => n.local)`). `poolConfigFile` reads that file
 * instead of the registry in effect. Malformed registries throw (pool-registry `PoolConfigError`): callers fail closed.
 */
export function isLocalNodeDisabled(poolConfigFile?: string, env: Env = process.env): boolean {
  if (poolOffByEnv(env)) return false
  const io =
    poolConfigFile === undefined
      ? { env }
      : { env: { ...env, KOVO_COMPUTE_POOL: readFileSync(poolConfigFile, 'utf8') } }
  return !loadPoolConfig(io).some(n => n.local)
}

const postJobLock = (lockName: string, env: Env) => {
  if (!LOCK_NAME_RE.test(lockName))
    throw new Error(`invalid post-job lock name ${JSON.stringify(lockName)}`)
  return {
    path: join(envLayoutPath('state', env), 'locks', `post-job-${lockName}`),
    opts: {
      staleMs: Number.POSITIVE_INFINITY, // a live holder is never reclaimed; a dead one is (boot id + PID start time)
      timeoutMs: Number.POSITIVE_INFINITY,
      retryMs: LOCK_RETRY_MS,
      label: 'post-job-lock',
      busyCode: 'POST_JOB_LOCK_BUSY',
    },
  }
}

/** Run `fn` while holding the host-wide local post-job lock `lockName` (concurrency 1 across processes). */
export function withLocalPostJobLock<T>(lockName: string, fn: () => T, env: Env = process.env): T {
  const { path, opts } = postJobLock(lockName, env)
  return withFileLockSync(path, fn, opts)
}

/** `withLocalPostJobLock` for an async local run: the lock is held until `fn()`'s promise settles. */
function withLocalPostJobLockAsync<T>(
  lockName: string,
  fn: () => Promise<T>,
  env: Env = process.env,
): Promise<T> {
  const { path, opts } = postJobLock(lockName, env)
  return withFileLock(path, fn, opts)
}

const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`

/** The remote shell command: `argv` (local node -> `node`), then a commit carrying `writes` for the pull-back. */
function remoteCommand(argv: readonly string[], writes: readonly string[], label: string): string {
  const run = argv
    .map((a, i) => (i === 0 && a === process.execPath ? 'node' : shellQuote(a)))
    .join(' ')
  if (writes.length === 0) return run
  const files = writes.map(shellQuote).join(' ')
  const id = Object.entries(OFFLOAD_IDENTITY)
    .map(([k, v]) => `${k}=${shellQuote(v)}`)
    .join(' ')
  const msg = shellQuote(`post-job offload readback: ${label}`)
  return `${run} && git add -- ${files} && ${id} git commit -q --allow-empty --no-verify -m ${msg}`
}

function git(cwd: string, args: readonly string[], env: Env): string {
  const r = spawnSync('git', args, { cwd, env, encoding: 'utf8', maxBuffer: MAX_BUFFER_BYTES })
  if (r.status !== 0) {
    throw new Error(
      `git ${args.join(' ')} failed: ${String(r.stderr ?? r.error?.message ?? '').trim()}`,
    )
  }
  return String(r.stdout)
}

/** An unreferenced commit (parent HEAD) holding `cwd`'s working tree as-is: what the command would read locally. */
function snapshotWorktree(cwd: string, env: Env): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-offload-index-'))
  try {
    const idx = { ...env, GIT_INDEX_FILE: join(dir, 'index') }
    git(cwd, ['read-tree', 'HEAD'], idx)
    git(cwd, ['add', '-A', '--', '.'], idx)
    const tree = git(cwd, ['write-tree'], idx).trim()
    const head = git(cwd, ['rev-parse', 'HEAD'], env).trim()
    const msg = 'post-job offload snapshot'
    return git(cwd, ['commit-tree', tree, '-p', head, '-m', msg], {
      ...env,
      ...OFFLOAD_IDENTITY,
    }).trim()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function lastJson(stdout: string): Record<string, unknown> | null {
  const last = stdout.trim().split('\n').pop() ?? ''
  if (!last.startsWith('{')) return null
  const v: unknown = JSON.parse(last)
  return v !== null && typeof v === 'object' && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : null
}

type Placed = { readonly node: string; readonly host: string; readonly leaseId: string | null }
type Unpicked = { readonly unplaced: string; readonly cause: UnplacedCause }
/** One placement of a pool command: a leased node (its lease is held for the run, then released), or why none. */
export type PoolPlacement = Placed | Unpicked
function pickRemote(o: PoolCommandAtRef): PoolPlacement {
  const args = [
    'pick',
    '--job',
    o.jobKind,
    '--exclude-node',
    'local',
    ...(o.requiredCap === null ? [] : ['--require-cap', o.requiredCap]),
    '--lease-pid',
    String(process.pid),
    '--json',
  ]
  const r = o.scheduler(args, { cwd: o.cwd, env: o.env, timeoutMs: o.timeoutMs })
  const d = lastJson(r.stdout)
  if (d?.action !== 'place' || typeof d.node !== 'string' || d.node === 'local') {
    const why =
      typeof d?.reason === 'string' ? d.reason : `no decision exit=${r.status ?? 'signal'}`
    const capacity =
      d?.action === 'wait' && (CAPACITY_WAIT_REASONS.includes(why) || why === PRIORITY_YIELD_REASON)
    return { unplaced: `pick: ${why}`, cause: capacity ? 'capacity' : 'routing' }
  }
  return {
    node: d.node,
    host: typeof d.host === 'string' ? d.host : d.node,
    leaseId: typeof d.leaseId === 'string' ? d.leaseId : null,
  }
}

function runRemote(o: PoolCommandAtRef, p: Placed): PoolOutcome {
  const outBranch = `kovo-remote/post-job-offload-${process.pid}-${randomBytes(4).toString('hex')}`
  const args = [
    'remote-exec',
    '--host',
    p.host,
    '--node-name',
    p.node,
    '--repo',
    o.cwd,
    '--base-ref',
    o.baseRef,
  ]
  args.push('--branch', outBranch, '--job-name', `post-job-${o.label}`, '--job-kind', o.jobKind)
  args.push('--cmd', remoteCommand(o.argv, o.writes, o.label), '--json')
  const hold: PoolLeaseHold = {
    leaseId: p.leaseId,
    jobKind: o.jobKind,
    env: o.env,
    now: Date.now,
    tag: 'POST_JOB_OFFLOAD',
    say: o.say,
    release: id =>
      o.scheduler(['release', '--lease-id', id, '--json'], {
        cwd: o.cwd,
        env: o.env,
        timeoutMs: o.timeoutMs,
      }).status === 0,
  }
  const run = (): PoolOutcome => remoteExec(o, p, args, outBranch)
  return holdLeaseForWork(hold, { kind: 'blocking', budgetMs: o.timeoutMs, run })
}

/** The blocking `remote-exec` of `args` on `p` (its lease held by the caller), the writes copied back. */
function remoteExec(
  o: PoolCommandAtRef,
  p: Placed,
  args: readonly string[],
  outBranch: string,
): PoolOutcome {
  try {
    const r = o.scheduler(args, { cwd: o.cwd, env: o.env, timeoutMs: o.timeoutMs })
    const res = lastJson(r.stdout)
    if (res?.fallbackLocal === true) {
      return {
        where: 'unplaced',
        cause: 'routing',
        reason: `remote ${p.host} unreachable: ${String(res.reason ?? 'unknown')}`,
      }
    }
    const remote = (result: RunResult): PoolOutcome => ({
      where: 'remote',
      node: p.node,
      host: p.host,
      result,
    })
    if (r.status !== 0 || o.writes.length === 0) return remote(r)
    const sha = res?.resultSha
    if (typeof sha !== 'string') {
      // A passing run with no result commit is no verdict on the command: transport fault, never its exit 1.
      return remote({
        status: INFRA_FAULT_EXIT,
        stdout: r.stdout,
        stderr: `${r.stderr}\nremote-exec returned no resultSha`,
      })
    }
    for (const path of o.writes)
      writeFileSync(join(o.cwd, path), git(o.cwd, ['show', `${sha}:${path}`], o.env))
    return remote(r)
  } finally {
    const del = spawnSync('git', ['branch', '-D', '-q', outBranch], {
      cwd: o.cwd,
      env: o.env,
      encoding: 'utf8',
    })
    if (del.status !== 0 && !String(del.stderr).includes('not found')) {
      o.say(
        `POST_JOB_OFFLOAD_BRANCH_CLEANUP_FAILED branch=${outBranch}: ${String(del.stderr).trim()}`,
      )
    }
  }
}

/** The real scheduler (ssh to pool nodes) under the `node --test` runner: never spawned. */
const realSchedulerUnderTest = (o: Pick<OffloadedPostJobCommand, 'scheduler' | 'env'>): boolean =>
  o.scheduler === spawnPoolScheduler && (underTestRunner() || underTestRunner(o.env, []))

function localRoute(o: Omit<OffloadedPostJobCommand, 'runLocal'>): LocalRoute | null {
  if (poolOffByEnv(o.env)) return 'pool_off'
  if (!isLocalNodeDisabled(undefined, o.env)) return 'local_enabled'
  if (realSchedulerUnderTest(o)) {
    return 'test_context'
  }
  return null
}

/** The one `POST_JOB_OFFLOAD host=<node> cmd=<cmd> reason=<why>` routing line of `o`. */
function offloadLog(o: Pick<OffloadedPostJobCommand, 'argv' | 'say'>) {
  const cmd = o.argv.map((a, i) => (i === 0 && a === process.execPath ? 'node' : a)).join(' ')
  return (host: string, reason: string) =>
    o.say(`POST_JOB_OFFLOAD host=${host} cmd=${JSON.stringify(cmd)} reason=${reason}`)
}

/** Route one heavy post-job command (see the module doc); every decision prints one POST_JOB_OFFLOAD line. */
export function runOffloadedPostJobCommand(o: OffloadedPostJobCommand): OffloadOutcome {
  const log = offloadLog(o)
  const route = localRoute(o)
  if (route !== null) {
    log('local', route)
    return {
      where: 'local',
      route,
      result: withLocalPostJobLock(o.label, () => o.runLocal(o.argv, o.cwd), o.env),
    }
  }
  return runOnPoolNodeAtRef({ ...o, baseRef: snapshotWorktree(o.cwd, o.env) })
}

/** A post-job command whose local route runs through the caller's own async runner (`runHere`). */
export interface AsyncOffloadedPostJobCommand<T> extends Omit<OffloadedPostJobCommand, 'runLocal'> {
  /** Runs `argv` here; called only on a local route, while the host-wide `label` lock is held until it settles. */
  readonly runHere: () => Promise<T>
}
export type AsyncOffloadOutcome<T> =
  | { readonly where: 'local'; readonly route: LocalRoute; readonly result: T }
  | PoolOutcome

/**
 * `runOffloadedPostJobCommand` for an async local runner: the same ONE routing decision and POST_JOB_OFFLOAD line,
 * but a local route holds `withLocalPostJobLock(label)` until `runHere()` settles, so concurrent local runs of the
 * same label serialize. The remote half is the same blocking `runOnPoolNodeAtRef`.
 */
export async function runOffloadedPostJobCommandAsync<T>(
  o: AsyncOffloadedPostJobCommand<T>,
): Promise<AsyncOffloadOutcome<T>> {
  const route = localRoute(o)
  if (route !== null) {
    offloadLog(o)('local', route)
    return {
      where: 'local',
      route,
      result: await withLocalPostJobLockAsync(o.label, o.runHere, o.env),
    }
  }
  const { runHere: _runHere, ...rest } = o
  return runOnPoolNodeAtRef({ ...rest, baseRef: snapshotWorktree(o.cwd, o.env) })
}

/**
 * Run `o.argv` on one picked pool node (never `local`, no local fallback) at the existing commit `o.baseRef`: the
 * remote half of `runOffloadedPostJobCommand` (a working-tree snapshot is just one such ref). Logs one
 * POST_JOB_OFFLOAD line. The real scheduler is never spawned under `node --test` (`unplaced`, no ssh).
 */
export function runOnPoolNodeAtRef(o: PoolCommandAtRef): PoolOutcome {
  const log = offloadLog(o)
  return underTest(o, log) ?? runPlaced(o, pickRemote(o), log)
}

/** The test-runner refusal of a real-scheduler pool run (before any pick or lease), else null. */
function underTest(o: PoolCommandAtRef, log: ReturnType<typeof offloadLog>): PoolOutcome | null {
  if (!realSchedulerUnderTest(o)) return null
  log('none', 'local_disabled_unplaced (test_context)')
  return {
    where: 'unplaced',
    cause: 'routing',
    reason: 'test_context: the real pool scheduler never runs under node --test',
  }
}

function runPlaced(
  o: PoolCommandAtRef,
  p: PoolPlacement,
  log: ReturnType<typeof offloadLog>,
): PoolOutcome {
  if ('unplaced' in p) {
    log('none', `local_disabled_unplaced (${p.unplaced})`)
    return { where: 'unplaced', cause: p.cause, reason: p.unplaced }
  }
  log(p.node, 'local_disabled')
  return runRemote(o, p)
}

/**
 * `runOnPoolNodeAtRef` placed by the caller's own lease-taking `place()` (a merge-gate-class placement,
 * merge-batch-base-rerun-place.mts) instead of the `pick` subcommand; the same remote-exec, lease hold and log line.
 * The real scheduler is never spawned under `node --test` (`unplaced` before `place()` leases anything).
 */
export async function runOnPlacedPoolNodeAtRef(
  o: PoolCommandAtRef,
  place: () => Promise<PoolPlacement>,
): Promise<PoolOutcome> {
  const log = offloadLog(o)
  return underTest(o, log) ?? runPlaced(o, await place(), log)
}
