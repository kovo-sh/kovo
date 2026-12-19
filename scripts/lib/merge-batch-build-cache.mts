/**
 * merge-batch build/ cache + repo-wide merge-lock coordination (scripts/merge-batch.mjs).
 *
 * build/: a green LOCAL gate's fresh `wt/build` is stamped with the gated tip (`build/.kovo-build-sha`) and staged
 * under `<repo>/.kovo/merge-batch-build/<pid>/`; ONLY when that tip lands is it swapped into `<repo>/build` (rename
 * aside + rename in, restored on failure). buildReusable() mirrors merge-stream.sh build_stamp_matches: the stamp is
 * the base or its ancestor and stamp..tip touches no build input (build-inputs.mts). A cache I/O error only warns.
 *
 * Lock: `<git-common-dir>/kovo-dispatch-merge.lock` (merge-stream.sh / kovo-dispatch) is held across gate + landing
 * so merge-batch and merge-stream never land underneath each other (BASE_MOVED re-gate loops). Bounded by
 * KOVO_MERGE_LOCK_WAIT_SEC (default 3600, merge-stream parity); KOVO_MERGE_LOCK_DIR overrides the path. The lock
 * is inherited ONLY when the spawner handed us its exact lease token (KOVO_MERGE_LOCK_TOKEN = `{ lockDir, pid,
 * nonce }` from withMergeLock + mergeLockTokenEnv) and that token still names the live owner; ancestry never counts,
 * since sibling job chains of one kovo-dispatch process share every ancestor but not the lock.
 */
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import { join, resolve } from 'node:path'
import { isBuildInputPath } from './build-inputs.mts'

type LockDeps = { timeoutMs: number; pollMs: number; onWait: () => void }
interface LockLib {
  MERGE_LOCK_NAME: string
  MERGE_LOCK_TOKEN_ENV: string
  withMergeLock<T>(lockDir: string, fn: () => Promise<T>, deps: LockDeps): Promise<T>
  holdsMergeLockToken(lockDir: string, encoded: string | undefined): boolean
}
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { MERGE_LOCK_NAME, MERGE_LOCK_TOKEN_ENV, withMergeLock, holdsMergeLockToken } = (await import(
  sibling('./kovo-dispatch-merge-lock.mjs')
)) as LockLib
const { BUILD_SHA_STAMP } = (await import(sibling('../sync-remote-main.mjs'))) as {
  BUILD_SHA_STAMP: string
}
const LOCK_WAIT_SEC = 3600
const LOCK_POLL_MS = 200
type Log = (m: string) => void

const git = (repo: string, args: string[]) =>
  spawnSync('git', args, { cwd: repo, encoding: 'utf8', maxBuffer: 64 << 20 })
const short = (sha: string) => sha.slice(0, 8)
const firstLine = (err: unknown) => String((err as Error)?.message ?? err).split('\n')[0]

/** May `<repo>/build` be shared with a gate worktree for base..tip? (stamp is base or its ancestor, no build-input diff). */
export function buildReusable(repo: string, baseSha: string, tipSha: string) {
  if (!fs.existsSync(join(repo, 'build'))) return { ok: false, reason: 'no build/' }
  const file = join(repo, BUILD_SHA_STAMP)
  const stamp = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n')[0].trim() : ''
  if (!/^[0-9a-f]{40}$/.test(stamp)) return { ok: false, reason: `${BUILD_SHA_STAMP} missing` }
  if (stamp !== baseSha && git(repo, ['merge-base', '--is-ancestor', stamp, baseSha]).status !== 0)
    return {
      ok: false,
      reason: `${BUILD_SHA_STAMP} ${short(stamp)} is not ${short(baseSha)} or its ancestor`,
    }
  const diff = git(repo, ['diff', '--name-only', '--no-renames', stamp, tipSha])
  if (diff.status !== 0) return { ok: false, reason: `${short(stamp)}..tip diff failed` }
  const hit = diff.stdout.split('\n').find(f => f && isBuildInputPath(f))
  return { ok: !hit, reason: hit ? `client/SSR build input changed (${hit})` : '' }
}

export interface BuildCache {
  /** Stamp + stage a green gate worktree's fresh (non-symlinked, complete) build/ for `tipSha`. */
  stage(worktree: string, tipSha: string): void
  /** `tipSha` landed: swap its staged build into `<repo>/build`. */
  promote(tipSha: string): void
  /** Remove every unpromoted stage of this run. */
  dispose(): void
  log: Log
}

export function createBuildCache(repo: string, log: Log): BuildCache {
  const root = join(repo, '.kovo', 'merge-batch-build', String(process.pid))
  const staged = new Map<string, string>()
  const guarded = (what: string, fn: () => void) => {
    try {
      fn()
    } catch (err) {
      log(
        `merge-batch: warning: build/ cache ${what} failed (${firstLine(err)}); the next gate prebuilds fresh`,
      )
    }
  }
  const stage = (worktree: string, tipSha: string) => {
    const src = join(worktree, 'build')
    if (!fs.existsSync(join(src, 'server', 'server.js')) || !fs.existsSync(join(src, 'client')))
      return
    if (fs.lstatSync(src).isSymbolicLink()) return // the shared <repo>/build: already cached
    fs.writeFileSync(join(src, '.kovo-build-sha'), `${tipSha}\n`)
    const dst = join(root, tipSha)
    fs.mkdirSync(root, { recursive: true })
    fs.rmSync(dst, { recursive: true, force: true })
    try {
      fs.renameSync(src, dst)
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EXDEV') throw err
      fs.cpSync(src, dst, { recursive: true, verbatimSymlinks: true })
    }
    staged.set(tipSha, dst)
  }
  const promote = (tipSha: string, dst: string) => {
    const live = join(repo, 'build')
    const old = join(root, `old-${tipSha}`)
    const hadLive = fs.existsSync(live)
    if (hadLive) fs.renameSync(live, old)
    try {
      fs.renameSync(dst, live)
    } catch (err) {
      if (hadLive) fs.renameSync(old, live)
      throw err
    }
    fs.rmSync(old, { recursive: true, force: true })
    log(`merge-batch: promoted the green gate build/ of ${short(tipSha)} to ${live} (stamped)`)
  }
  return {
    stage: (worktree, tipSha) => guarded('staging', () => stage(worktree, tipSha)),
    promote(tipSha) {
      const dst = staged.get(tipSha)
      staged.delete(tipSha)
      if (dst) guarded('promotion', () => promote(tipSha, dst))
    },
    dispose() {
      staged.clear()
      guarded('cleanup', () => fs.rmSync(root, { recursive: true, force: true }))
    },
    log,
  }
}

/** The repo-wide merge-lock wait budget (KOVO_MERGE_LOCK_WAIT_SEC, default LOCK_WAIT_SEC): merge-stream parity. */
export function mergeLockWaitSec(env: Record<string, string | undefined>): number {
  const raw = Number(env.KOVO_MERGE_LOCK_WAIT_SEC ?? LOCK_WAIT_SEC)
  return Number.isSafeInteger(raw) && raw >= 0 ? raw : LOCK_WAIT_SEC
}

export type LockedResult<T> = { acquired: true; value: T } | { acquired: false; reason: string }

/**
 * Run `fn` holding the repo-wide merge lock, or inheriting it when KOVO_MERGE_LOCK_TOKEN names its live owner exactly
 * (consumed: never passed on to gate subprocesses). A bounded wait that expires is `{ acquired: false }`.
 */
export async function withBatchMergeLock<T>(
  repo: string,
  fn: () => Promise<T>,
  log: Log,
): Promise<LockedResult<T>> {
  const env = process.env
  const common = git(repo, ['rev-parse', '--git-common-dir'])
  if (!env.KOVO_MERGE_LOCK_DIR && common.status !== 0)
    throw new Error(`git-common-dir: ${common.stderr.trim()}`)
  const lockDir = resolve(
    env.KOVO_MERGE_LOCK_DIR || join(resolve(repo, common.stdout.trim()), MERGE_LOCK_NAME),
  )
  const leaseToken = env[MERGE_LOCK_TOKEN_ENV]
  delete env[MERGE_LOCK_TOKEN_ENV]
  let inherited = false
  try {
    inherited = holdsMergeLockToken(lockDir, leaseToken)
  } catch (err) {
    log(
      `merge-batch: unreadable merge lock lease token for ${lockDir} (${firstLine(err)}); acquiring normally`,
    )
  }
  if (leaseToken && !inherited)
    log(`merge-batch: lease token does not name the live owner of ${lockDir}; acquiring normally`)
  if (inherited) return { acquired: true, value: await fn() }
  const waitSec = mergeLockWaitSec(env)
  const onWait = () =>
    log(
      `merge-batch: waiting for merge lock ${lockDir} (merge-stream / dispatcher; <= ${waitSec}s)`,
    )
  let entered = false
  const run = () => ((entered = true), fn())
  try {
    return {
      acquired: true,
      value: await withMergeLock(lockDir, run, {
        timeoutMs: waitSec * 1000,
        pollMs: LOCK_POLL_MS,
        onWait,
      }),
    }
  } catch (err) {
    if (entered) throw err
    return { acquired: false, reason: firstLine(err) }
  }
}

/** merge-batch summary when the merge lock was never acquired: every branch GATE_UNAVAILABLE (retried), base untouched. */
export function lockUnavailableSummary(
  repo: string,
  o: { base?: string; branches?: string[] },
  reason: string,
) {
  const base = o.base || 'main'
  const note = `merge lock not acquired (${reason}); nothing gated, ${base} not moved — re-run`
  process.stderr.write(`merge-batch: ${note}\n`)
  const row = (branch: string) => ({
    branch,
    status: 'GATE_UNAVAILABLE',
    sha: '',
    elapsedMs: 0,
    note,
  })
  const baseSha = git(repo, ['rev-parse', '--verify', '--quiet', `${base}^{commit}`]).stdout.trim()
  const results = [...new Set(o.branches || [])].map(row)
  const counts = { dryRun: false, gateCalls: 0, landings: 0, elapsedMs: 0 }
  return { base, baseSha, ...counts, results, merged: [], failed: [] }
}
