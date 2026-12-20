// Worker registry (`${KOVO_STATE_DIR:-~/.config/kovo}/worker-registry.json`) + live priorities sync.
// Feeds the AUTO:LIVE block rendered by scripts/sync-priorities.mjs. Best-effort only: a registry or
// sync failure never blocks or fails a dispatch. Extracted from scripts/dispatch-worker.mjs (re-exported there).
import { spawn as nodeSpawn, spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { writeFileAtomic } from './atomic-write.mts'
import { bootIdentity, ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import { withFileLockSync } from './file-lock.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

export const HANDOFF_EXIT_CODE = 42

/** A `running` entry whose PID is dead is shown as stale, then pruned after 15 minutes. */
export const STALE_PRUNE_MS = 15 * 60 * 1000
/** Finished (`done`/`handoff`/`failed`) entries are pruned after 2 hours. */
export const FINISHED_PRUNE_MS = 2 * 60 * 60 * 1000

export function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return null
  }
}

/**
 * A worker row's PID is live only while it runs on the boot it was registered on with the same start time
 * (`owner`, boot-safe-lock.mts): after a reboot a recycled PID never keeps a ghost `running` row. A row without an
 * `owner` (pre-boot-id) is judged by the PID probe alone.
 */
export function pidAlive(pid, owner) {
  return ownerAlive(pid, parseBootIdentity(owner))
}

/**
 * Normalize a registry object: dead `running` PIDs (`isAlive(pid, owner)`) become `exited (stale pid)` (pruned after
 * STALE_PRUNE_MS); finished entries are pruned after FINISHED_PRUNE_MS. Pure given `isAlive`.
 */
export function reconcileRegistry(raw, { now = Date.now(), isAlive = pidAlive } = {}) {
  const src =
    raw && typeof raw === 'object' && raw.workers && typeof raw.workers === 'object'
      ? raw.workers
      : {}
  const workers = {}
  for (const [key, entry] of Object.entries(src)) {
    if (!entry || typeof entry !== 'object') continue
    const e = { ...entry }
    const touched = Date.parse(e.finishedAt ?? e.updatedAt ?? e.startedAt ?? '') || 0
    if (e.status === 'running' && !e.finishedAt && !isAlive(e.pid, e.owner)) {
      if (now - touched > STALE_PRUNE_MS) continue
      e.status = 'exited (stale pid)'
    } else if (
      e.status !== 'running' &&
      e.status !== 'exited (stale pid)' &&
      now - touched > FINISHED_PRUNE_MS
    ) {
      continue
    }
    workers[key] = e
  }
  return { version: 1, workers }
}

/** Env var naming the repo a test-context registry sync may inspect (passed through as `--repo`). */
export const SYNC_PRIORITIES_REPO_ENV = 'KOVO_SYNC_PRIORITIES_REPO'

/**
 * True under the `node --test` runner: NODE_TEST_CONTEXT (per-file child processes) or, for this process's
 * own env, a `--test` execArgv (`--test-isolation=none` batches set no NODE_TEST_CONTEXT).
 */
export function underTestRunner(
  env = process.env,
  execArgv = env === process.env ? process.execArgv : [],
) {
  return !!env.NODE_TEST_CONTEXT || execArgv.some(a => a === '--test' || a.startsWith('--test='))
}
/** Basename every `pool-scheduler.mjs remote-exec` / `pool-exec.mjs` worktree shares (`$REMOTE_TMP/wt`). */
export const REMOTE_WORKTREE_BASENAME = 'wt'
/**
 * Env var carrying the logical dispatch stream (kovo-dispatch `worker-exec --stream`) into dispatch-worker.
 * Read-only modes run in the SHARED current checkout (every local ops / research / review job sees the same
 * worktree + branch), so their registry rows and log names are keyed by this stream instead.
 */
export const WORKER_STREAM_ENV = 'KOVO_JOB_STREAM'
/**
 * Env var carrying the same logical stream INTO the worker child (outside the stripped `KOVO_JOB_*` prefix, like
 * `KOVO_WORKER_BRIEF`): scripts/worker-self-check.sh passes it as `check-cutover-manifest.mts --stream`, so a
 * cutover-shaped stream fails closed without a `## Deliverable Check` block. kovo-dispatch worker-exec sets it for
 * every backend; a nested worker-exec overwrites it with its own stream.
 */
export const WORKER_SELF_CHECK_STREAM_ENV = 'KOVO_WORKER_STREAM'
/** Modes that run against a shared checkout (no per-stream worktree / branch). */
export const SHARED_CHECKOUT_MODES = Object.freeze(['research', 'review', 'ops'])
const STREAM_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/

/** The validated logical stream name from `$KOVO_JOB_STREAM`, else null. */
export function workerStreamName(env = process.env) {
  const s = String(env?.[WORKER_STREAM_ENV] ?? '').trim()
  return STREAM_NAME_RE.test(s) ? s : null
}

/**
 * Worker log label: shared-checkout modes with a known stream are named after the stream (never the shared
 * checkout's branch, e.g. `main`); everything else keeps its branch label (null = caller falls back).
 */
export function workerLogLabel({ mode, branch, stream }) {
  if (stream && SHARED_CHECKOUT_MODES.includes(mode)) return stream
  return branch
}

export const SYNC_PRIORITIES_SCRIPT = fileURLToPath(
  new URL('../sync-priorities.mjs', import.meta.url),
)

function writeLine(stream, text) {
  stream?.write?.(text.endsWith('\n') ? text : `${text}\n`)
}

export function workerRegistryPath(env = process.env) {
  return join(resolveKovoStateDir(env), 'worker-registry.json')
}

/** Registry writes are off with `KOVO_WORKER_REGISTRY=0`, and hermetic under the test runner without KOVO_STATE_DIR. */
export function workerRegistryEnabled(env = process.env) {
  if (env.KOVO_WORKER_REGISTRY === '0') return false
  return !(env.NODE_TEST_CONTEXT && !env.KOVO_STATE_DIR) // tests never touch the real registry
}

/** Map a dispatch exit code to a registry status. */
export function registryExitStatus(exitCode, action) {
  if (action === 'oom') return 'oom'
  if (exitCode === 0) return 'done'
  if (exitCode === HANDOFF_EXIT_CODE) return 'handoff'
  return 'failed'
}

/**
 * Writer-row key for a worktree. Local worktrees (`<worktrees>/<stream>`) keep their unique basename.
 * Remote-exec worktrees all share the basename `wt`, so key them by the target stream
 * (`KOVO_REMOTE_BRANCH` minus `agents/`), else the checked-out job branch, else `<parent>/wt`.
 */
export function workerRegistryKey(worktree, branch, env = process.env) {
  const base = basename(worktree)
  if (base !== REMOTE_WORKTREE_BASENAME) return base
  const remote = String(env.KOVO_REMOTE_BRANCH ?? '').trim()
  const named = remote || (branch && branch !== 'HEAD' ? branch : '')
  if (named) return named.replace(/^agents\//, '')
  return `${basename(dirname(worktree))}/${base}`
}

/**
 * `<registry>.lock` policy: the critical section is one small JSON read + rename, so a lock untouched for
 * 10s (or held by a dead PID) is stale; a writer gives up after 5s (callers log and skip, never block).
 */
const REGISTRY_LOCK = Object.freeze({
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'worker-registry',
  busyCode: 'EREGISTRYLOCKBUSY',
})

/**
 * Atomically upsert `workers[key]` (after reconciling stale PIDs and pruning old entries). The whole
 * read-modify-write runs under the registry's exclusive lock, so concurrent dispatches never lose rows.
 * With `ownerPid`, a row now owned by a different live PID is left untouched and `null` is returned,
 * so a finishing process can never clobber another worker's row. `replace` writes `patch` as the whole row (a
 * new run under a reused key never inherits an earlier run's fields).
 */
export function upsertWorkerRegistry(
  path,
  key,
  patch,
  { now = Date.now(), isAlive, ownerPid, replace = false } = {},
) {
  return withFileLockSync(
    path,
    () => {
      const reg = reconcileRegistry(readJson(path), { now, ...(isAlive ? { isAlive } : {}) })
      const existing = reg.workers[key]
      if (ownerPid != null && existing?.pid != null && existing.pid !== ownerPid) return null
      reg.workers[key] = {
        ...(replace ? {} : existing),
        ...patch,
        updatedAt: new Date(now).toISOString(),
      }
      writeFileAtomic(path, `${JSON.stringify(reg, null, 2)}\n`)
      return reg.workers[key]
    },
    REGISTRY_LOCK,
  )
}

function gitOut(cwd, args) {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', timeout: 5000 })
  return r.status === 0 ? r.stdout.trim() : null
}

/**
 * argv for the live `sync-priorities` refresh, or null when it must not run. Under the test runner the sync
 * only runs against a repo the test names via `$KOVO_SYNC_PRIORITIES_REPO` (passed through as `--repo`):
 * the script's default repo is its own checkout, and from a gate/worker worktree that fans `git status`
 * out over every real worktree.
 */
function syncPrioritiesArgs(registryPath, env = process.env) {
  const repo = String(env[SYNC_PRIORITIES_REPO_ENV] ?? '').trim()
  // Both the caller-supplied env and this process: a test may hand in a hand-built env without NODE_TEST_CONTEXT.
  if (!repo && (underTestRunner(env) || underTestRunner())) return null
  return [
    SYNC_PRIORITIES_SCRIPT,
    '--quiet',
    '--registry',
    registryPath,
    ...(repo ? ['--repo', repo] : []),
  ]
}

/** Record a worker start; returns a handle for `registerWorkerExit`, or null when disabled. */
export function registerWorkerStart(
  info,
  { env = process.env, stderr = process.stderr, spawnImpl = nodeSpawn, pid = process.pid } = {},
) {
  const { worktree, opts } = info
  if (!workerRegistryEnabled(env)) return null
  try {
    const branch = gitOut(worktree, ['rev-parse', '--abbrev-ref', 'HEAD'])
    if (!branch) return null // not a git worktree: nothing a stream table could track
    const path = workerRegistryPath(env)
    // Read-only (research / review / ops) runs share the current checkout: key them `<mode>:<stream>:<pid>`
    // (stream = logical dispatch stream, else the checkout basename) and omit `branch`, so overlapping jobs
    // never overwrite each other or shadow the writer stream row for the same worktree/branch.
    const shared = SHARED_CHECKOUT_MODES.includes(opts.mode)
    const label = info.stream ?? workerStreamName(env) ?? basename(worktree)
    const stream = shared
      ? `${opts.mode}:${label}:${pid}`
      : workerRegistryKey(worktree, branch, env)
    const startedAt = new Date().toISOString()
    // A fresh start under a reused key never inherits a prior run's fields (e.g. a finished failover row's `node`).
    upsertWorkerRegistry(
      path,
      stream,
      {
        stream,
        worktree,
        ...(shared ? { checkoutBranch: branch } : { branch }),
        tier: opts.tier,
        mode: opts.mode,
        model: info.model,
        pid,
        owner: bootIdentity(pid),
        status: 'running',
        startedAt,
        exitCode: null,
        finishedAt: null,
        headSha: null,
      },
      { replace: true },
    )
    const syncArgs = syncPrioritiesArgs(path, env)
    if (syncArgs) {
      const child = spawnImpl(process.execPath, syncArgs, {
        detached: true,
        stdio: ['ignore', 'ignore', 'inherit'],
        env,
      })
      child.on?.('error', () => {})
      child.unref?.()
    }
    return { path, stream, worktree, env, pid }
  } catch (err) {
    writeLine(stderr, `[dispatch-worker] worker registry start skipped: ${err?.message ?? err}`)
    return null
  }
}

/** Record the model a running worker switched to (e.g. the opencode fallback). */
export function registerWorkerModel(handle, model, { stderr = process.stderr } = {}) {
  if (!handle) return
  try {
    upsertWorkerRegistry(handle.path, handle.stream, { model }, { ownerPid: handle.pid })
  } catch (err) {
    writeLine(stderr, `[dispatch-worker] worker registry model skipped: ${err?.message ?? err}`)
  }
}

/** Record a worker exit (done / handoff / failed) and synchronously refresh priorities.md. */
export function registerWorkerExit(
  handle,
  exitCode,
  { stderr = process.stderr, oom = false, subagents, spawnSyncImpl = spawnSync } = {},
) {
  if (!handle) return
  try {
    const patch = {
      status: registryExitStatus(exitCode, oom ? 'oom' : undefined),
      exitCode,
      finishedAt: new Date().toISOString(),
      headSha: gitOut(handle.worktree, ['rev-parse', '--short', 'HEAD']),
      ...(Number.isInteger(subagents) ? { subagents } : {}),
    }
    const row = upsertWorkerRegistry(handle.path, handle.stream, patch, { ownerPid: handle.pid })
    if (!row) {
      writeLine(
        stderr,
        `[dispatch-worker] worker registry exit skipped: row ${handle.stream} now owned by another pid`,
      )
      return
    }
    const syncArgs = syncPrioritiesArgs(handle.path, handle.env)
    if (!syncArgs) return
    spawnSyncImpl(process.execPath, syncArgs, {
      stdio: ['ignore', 'ignore', 'inherit'],
      env: handle.env,
      timeout: 5000,
    })
  } catch (err) {
    writeLine(stderr, `[dispatch-worker] worker registry exit skipped: ${err?.message ?? err}`)
  }
}
