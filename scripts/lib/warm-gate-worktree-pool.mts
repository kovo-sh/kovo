/**
 * warm-gate-worktree-pool: a bounded, persistent per-host pool of reusable merge-gate worktrees (THROUGHPUT-10X-LAYER2 b).
 *
 * A cold gate extracts a fresh tree and re-links dependencies on every run; a warm slot keeps one registered worktree at
 * a stable path under `~/.cache/kovo/gate-worktrees/` (NEVER the RAM-backed `/tmp`) so its `node_modules` links, the
 * `.kovo/` incremental tsc state and Node's path-keyed compile cache all survive between gates. Acquire:
 *
 *   1. Lock the first free slot `slot-<n>.lock` (create-only owner file `<host>\t<pid>\t<nonce>\t<boot identity
 *      JSON>`); a same-host lock whose holder is dead (boot-safe-lock.mts `ownerAlive`: gone PID, another boot, a
 *      reused PID; a legacy 3-field lock keeps the PID probe) is reclaimed through file-lock.mts `removeLockIf`
 *      (re-judged under the reclaim guard, so one reclaimer wins and no third gate can share the slot). A foreign-host or live holder is busy.
 *   2. Warm slot: `git checkout --force --detach <sha>` + `git clean -fdx -e /.kovo -e /build` in the existing
 *      checkout (only the changed files are rewritten; the slot never holds a branch, so reuse cannot move a branch
 *      ref; every tracked edit, untracked or ignored file is wiped, while the root `.kovo/` incremental tsc state and
 *      a real `build/` survive; worker-gate reuses that build/ only on a matching build-input stamp, gate-build-reuse.sh),
 *      then verify it is healthy: the worktree's common git dir is the pool repo's, `HEAD` is
 *      exactly `<sha>`, and `git status --porcelain` is empty. The `-x` clean drops the dependency symlinks (never
 *      their targets); they are re-linked below. A missing checkout is created with `git worktree add --force
 *      --detach` (cold fill of the slot).
 *   3. Fail closed: a dirty / corrupt slot is evicted (worktree removed, directory deleted, lock released) and the
 *      gate gets a FRESH ephemeral worktree; every slot busy also falls back to ephemeral. Each outcome is emitted as
 *      a structured telemetry event (never swallowed); a failing ephemeral `worktree add` throws.
 *
 * Dependency links go through the one shared primitive (`linkWorktreeDeps`). `release()` keeps a warm checkout in
 * place and frees its lock; an ephemeral checkout is removed. Releasing twice is a no-op.
 *
 * Caller: the sharded gate's local tip-plan checkout (remote-sharded-gate.mts `selectInLocalWorktree`) leases from
 * `warmGatePoolFor(repo)`, one pool per repository, instead of a full `git worktree add` + `remove` per gate.
 */
import { spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { existsSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { homedir, hostname } from 'node:os'
import { join, resolve, sep } from 'node:path'
import { bootIdentity, ownerAlive, parseBootIdentityText } from './boot-safe-lock.mts'
import { createLockFile, removeLockIf } from './file-lock.mts'
import { linkWorktreeDeps } from './link-worktree-deps.mts'

/** Concurrent warm gate worktrees kept per host (each slot is one full checkout on disk). */
export const WARM_GATE_SLOT_CONCURRENCY = 2

/** Default pool root: on the home filesystem, never the RAM-backed `/tmp` tmpfs. */
export function defaultWarmGatePoolDir(home: string = homedir()): string {
  return join(home, '.cache', 'kovo', 'gate-worktrees')
}

/**
 * The warm pool of `repo`'s gate worktrees on this host (`home`'s cache): one pool dir per repository (keyed by the
 * repository's real path), so a slot never gets evicted for being registered against another repository.
 */
export function warmGatePoolFor(
  repo: string,
  emit: (event: WarmPoolEvent) => void,
  home: string = homedir(),
): WarmGatePoolConfig {
  const id = createHash('sha256').update(realpathSync(repo)).digest('hex').slice(0, 12)
  return {
    repoRoot: repo,
    poolDir: join(defaultWarmGatePoolDir(home), id),
    slots: WARM_GATE_SLOT_CONCURRENCY,
    depSource: repo,
    git: runGit,
    emit,
  }
}

export interface GitResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}
export type GitRunner = (cwd: string, args: readonly string[]) => GitResult

/** Real `git` subprocess runner (no shell). */
export const runGit: GitRunner = (cwd, args) => {
  const r = spawnSync('git', [...args], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  if (r.error) return { code: -1, stdout: '', stderr: r.error.message }
  return { code: r.status ?? -1, stdout: r.stdout, stderr: r.stderr }
}

export type WarmPoolFallbackReason = 'all_slots_busy' | 'slot_corrupt'

export type WarmPoolEvent =
  | {
      readonly kind: 'warm_reuse'
      readonly slot: number
      readonly sha: string
      readonly ms: number
    }
  | { readonly kind: 'warm_fill'; readonly slot: number; readonly sha: string; readonly ms: number }
  | { readonly kind: 'stale_lock_reclaimed'; readonly slot: number; readonly owner: string }
  | {
      readonly kind: 'slot_evicted'
      readonly slot: number
      readonly sha: string
      readonly detail: string
    }
  | {
      readonly kind: 'ephemeral_fallback'
      readonly reason: WarmPoolFallbackReason
      readonly sha: string
      readonly worktree: string
    }
  | { readonly kind: 'released'; readonly lease: 'warm' | 'ephemeral'; readonly worktree: string }

export interface WarmGatePoolConfig {
  /** The git repository gate worktrees are registered against (must already contain the target SHAs). */
  readonly repoRoot: string
  /** Pool root holding `slot-<n>/` + `slot-<n>.lock` + `ephemeral-*` dirs. Must not live under `/tmp`. */
  readonly poolDir: string
  /** Number of persistent warm slots on this host. */
  readonly slots: number
  /** Checkout whose dependency trees (`node_modules`, `worker/node_modules`) are linked into every gate worktree. */
  readonly depSource: string
  readonly git: GitRunner
  /** Telemetry sink; every acquire / evict / fallback / release outcome is reported here. */
  readonly emit: (event: WarmPoolEvent) => void
}

export type WarmGateLease =
  | {
      readonly kind: 'warm'
      readonly slot: number
      readonly worktree: string
      readonly sha: string
      readonly release: () => void
    }
  | {
      readonly kind: 'ephemeral'
      readonly reason: WarmPoolFallbackReason
      readonly worktree: string
      readonly sha: string
      readonly release: () => void
    }

/**
 * Root-anchored `git clean -e` patterns of the only state a slot keeps across reuse: `.kovo/` (incremental tsc / run
 * state) and a real `build/` directory, which worker-gate reuses only when its build-input stamp matches the checkout
 * (scripts/lib/gate-build-reuse.sh). A `build` symlink is removed first (never followed: its target is shared).
 */
const SLOT_KEPT_STATE = ['/.kovo', '/build'] as const

const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/

function lockHolderAlive(owner: string): boolean {
  const [host, pidText, , identity] = owner.trim().split('\t')
  const pid = Number(pidText)
  // Another host (shared home) or an unreadable owner: never take over, the slot is busy.
  if (host !== hostname() || !Number.isInteger(pid) || pid <= 0) return true
  return ownerAlive(pid, parseBootIdentityText(identity))
}

/** Reclaim a same-host lock whose holder PID is gone; returns the dead owner text when this process removed it. */
function reclaimDeadLock(lock: string): string | null {
  // An empty lock (pre-link writer between create and token write) is busy, never stolen.
  return removeLockIf(lock, cur => cur.text !== '' && !lockHolderAlive(cur.text))?.text ?? null
}

function gitOk(git: GitRunner, cwd: string, args: readonly string[]): GitResult {
  const r = git(cwd, args)
  if (r.code !== 0)
    throw new Error(`git ${args.join(' ')} (cwd ${cwd}) exited ${r.code}: ${r.stderr.trim()}`)
  return r
}

function commonDirOf(git: GitRunner, cwd: string): string {
  const out = gitOk(git, cwd, ['rev-parse', '--path-format=absolute', '--git-common-dir'])
  return realpathSync(out.stdout.trim())
}

function isUnder(path: string, root: string): boolean {
  return path === root || path.startsWith(`${root}${sep}`)
}

/** Reset an existing slot checkout to `sha`; returns a corruption detail, or null when the slot is clean at `sha`. */
function resetSlot(cfg: WarmGatePoolConfig, worktree: string, sha: string): string | null {
  // Identity first: a slot that lost its `.git` link would let reset/clean walk up into an enclosing repository.
  const foreign = checkSlotIdentity(cfg, worktree)
  if (foreign !== null) return foreign
  const build = join(worktree, 'build')
  if (lstatSync(build, { throwIfNoEntry: false })?.isSymbolicLink()) rmSync(build, { force: true })
  const steps: ReadonlyArray<readonly string[]> = [
    ['checkout', '--force', '--quiet', '--detach', sha],
    ['clean', '-fdx', '--quiet', ...SLOT_KEPT_STATE.flatMap(p => ['-e', p])],
  ]
  for (const args of steps) {
    const r = cfg.git(worktree, args)
    if (r.code !== 0) return `git ${args.join(' ')} exited ${r.code}: ${r.stderr.trim()}`
  }
  return verifySlot(cfg, worktree, sha)
}

/** The slot must be its own worktree top level, registered against the pool repo's common git dir. */
function checkSlotIdentity(cfg: WarmGatePoolConfig, worktree: string): string | null {
  const id = cfg.git(worktree, [
    'rev-parse',
    '--path-format=absolute',
    '--show-toplevel',
    '--git-common-dir',
  ])
  if (id.code !== 0) return `not a git worktree: ${id.stderr.trim()}`
  const [top = '', common = ''] = id.stdout.trim().split('\n')
  if (realpathSync(top) !== realpathSync(worktree))
    return `slot is not a worktree root (git resolved enclosing checkout ${top})`
  const expectedCommon = commonDirOf(cfg.git, cfg.repoRoot)
  if (realpathSync(common) !== expectedCommon)
    return `worktree belongs to ${common}, not ${expectedCommon}`
  return null
}

function verifySlot(cfg: WarmGatePoolConfig, worktree: string, sha: string): string | null {
  const foreign = checkSlotIdentity(cfg, worktree)
  if (foreign !== null) return foreign
  const head = cfg.git(worktree, ['rev-parse', 'HEAD'])
  if (head.code !== 0 || head.stdout.trim() !== sha)
    return `HEAD is ${head.stdout.trim() || head.stderr.trim()}, expected ${sha}`
  const status = cfg.git(worktree, ['status', '--porcelain', '--untracked-files=all'])
  if (status.code !== 0) return `git status exited ${status.code}: ${status.stderr.trim()}`
  if (status.stdout.trim() !== '') return `dirty after reset: ${status.stdout.trim()}`
  return null
}

function removeWorktree(cfg: WarmGatePoolConfig, worktree: string): void {
  // A checkout whose .git link is gone is unknown to `worktree remove`; prune drops its stale registration instead.
  const removed = cfg.git(cfg.repoRoot, ['worktree', 'remove', '--force', worktree])
  rmSync(worktree, { recursive: true, force: true })
  if (removed.code !== 0) gitOk(cfg.git, cfg.repoRoot, ['worktree', 'prune'])
}

function addWorktree(cfg: WarmGatePoolConfig, worktree: string, sha: string): void {
  gitOk(cfg.git, cfg.repoRoot, ['worktree', 'add', '--force', '--quiet', '--detach', worktree, sha])
}

function validateConfig(cfg: WarmGatePoolConfig): void {
  if (!Number.isInteger(cfg.slots) || cfg.slots < 0)
    throw new RangeError(`warm-gate-pool: slots must be a non-negative integer, got ${cfg.slots}`)
  const pool = resolve(cfg.poolDir)
  if (isUnder(pool, '/tmp') || isUnder(pool, '/dev/shm'))
    throw new Error(
      `warm-gate-pool: pool dir ${pool} is on RAM-backed tmpfs; use ~/.cache/kovo/gate-worktrees`,
    )
}

function ephemeralLease(
  cfg: WarmGatePoolConfig,
  sha: string,
  reason: WarmPoolFallbackReason,
): WarmGateLease {
  const scratch = mkdtempSync(join(cfg.poolDir, 'ephemeral-'))
  const worktree = join(scratch, 'wt')
  try {
    addWorktree(cfg, worktree, sha)
    linkWorktreeDeps(cfg.depSource, worktree)
  } catch (err) {
    removeWorktree(cfg, worktree)
    rmSync(scratch, { recursive: true, force: true })
    throw err
  }
  cfg.emit({ kind: 'ephemeral_fallback', reason, sha, worktree })
  let released = false
  return {
    kind: 'ephemeral',
    reason,
    worktree,
    sha,
    release: () => {
      if (released) return
      released = true
      removeWorktree(cfg, worktree)
      rmSync(scratch, { recursive: true, force: true })
      cfg.emit({ kind: 'released', lease: 'ephemeral', worktree })
    },
  }
}

interface LockedSlot {
  readonly slot: number
  readonly lock: string
  readonly token: string
}

function lockFreeSlot(cfg: WarmGatePoolConfig): LockedSlot | null {
  const nonce = randomBytes(6).toString('hex')
  const token = `${hostname()}\t${process.pid}\t${nonce}\t${JSON.stringify(bootIdentity(process.pid))}\n`
  for (let slot = 0; slot < cfg.slots; slot += 1) {
    const lock = join(cfg.poolDir, `slot-${slot}.lock`)
    if (createLockFile(lock, token)) return { slot, lock, token }
    const dead = reclaimDeadLock(lock)
    if (dead === null) continue
    cfg.emit({ kind: 'stale_lock_reclaimed', slot, owner: dead.trim() })
    if (createLockFile(lock, token)) return { slot, lock, token }
  }
  return null
}

function unlockSlot(held: LockedSlot): void {
  removeLockIf(held.lock, cur => cur.text === held.token)
}

/**
 * Lease a gate worktree checked out (detached) at `sha`: a warm slot when one is free and healthy, otherwise a fresh
 * ephemeral worktree. The caller MUST `release()` the lease when the gate ends (try/finally).
 */
export function acquireWarmGateWorktree(cfg: WarmGatePoolConfig, sha: string): WarmGateLease {
  if (!SHA_RE.test(sha))
    throw new TypeError(`warm-gate-pool: target must be a full commit SHA, got ${sha}`)
  validateConfig(cfg)
  mkdirSync(cfg.poolDir, { recursive: true, mode: 0o700 })
  const held = lockFreeSlot(cfg)
  if (!held) return ephemeralLease(cfg, sha, 'all_slots_busy')
  const worktree = join(cfg.poolDir, `slot-${held.slot}`, 'wt')
  const started = Date.now()
  let corrupt: string | null
  let fill = false
  try {
    if (existsSync(worktree)) corrupt = resetSlot(cfg, worktree, sha)
    else {
      fill = true
      addWorktree(cfg, worktree, sha)
      corrupt = verifySlot(cfg, worktree, sha)
    }
    if (corrupt === null) linkWorktreeDeps(cfg.depSource, worktree)
  } catch (err) {
    corrupt = err instanceof Error ? err.message : String(err)
  }
  if (corrupt !== null) {
    try {
      removeWorktree(cfg, worktree)
    } finally {
      unlockSlot(held)
    }
    cfg.emit({ kind: 'slot_evicted', slot: held.slot, sha, detail: corrupt })
    return ephemeralLease(cfg, sha, 'slot_corrupt')
  }
  cfg.emit({
    kind: fill ? 'warm_fill' : 'warm_reuse',
    slot: held.slot,
    sha,
    ms: Date.now() - started,
  })
  let released = false
  return {
    kind: 'warm',
    slot: held.slot,
    worktree,
    sha,
    release: () => {
      if (released) return
      released = true
      unlockSlot(held)
      cfg.emit({ kind: 'released', lease: 'warm', worktree })
    },
  }
}
