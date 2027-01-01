/**
 * Reusable detached worktrees for post-merge reviews (post-merge-review.mts `defaultReview`).
 *
 * A fresh `git worktree add` per review re-checks out the whole repo; a burst of concurrent reviews (landings plus
 * auto-replays) turned that into tens of GB of disk I/O. The pool keeps every review worktree it ever made under
 * `<kovo tmp>/kovo-post-merge-review-pool/` and moves an idle one to the next review head with
 * `git update-index --refresh` + `git checkout --detach --force <head>` + `git clean -ffdx`, which writes only the
 * paths that differ. No count cap: the pool grows to the peak number of concurrent reviews, and a new worktree is
 * made only when none is idle.
 *
 * Claim: `<pool>/<name>.claim` created with O_EXCL (`wx`) holds `ownerRecord(OWNER_TAG)` (`OWNER_TAG<pid> host=… boot=…
 * start=…`); no claim file = idle. Release
 * unlinks it and keeps the worktree. Fresh-checkout semantics hold on every acquire: the worktree must be its own
 * git top level, the switch and clean must succeed, `HEAD` must equal the resolved head commit, and
 * `git status --porcelain --ignored --untracked-files=all` must be empty. Any fault discards that worktree
 * (`worktree remove -f -f`, rm, prune) and the next candidate or a fresh one is tried; a dirty tree is never
 * returned. Dead-owner claims are released like merge-infra-temp-worktree.mts's sweep: a claim whose owner is dead
 * (boot-safe-lock.mts `ownerAlive`: gone PID, another boot, a reused PID; a legacy `OWNER_TAG<pid>` claim keeps the
 * PID probe), on a worktree no live process has as its cwd, is discarded (worktree + claim). Ownership is by owner
 * identity only: no age or TTL threshold, and nothing is ever killed.
 */
import { spawnSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  unlinkSync,
  writeSync,
} from 'node:fs'
import { join, sep } from 'node:path'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { ownerAlive } from './boot-safe-lock.mts'
import { liveCwds, ownerRecord, parseOwnerRecord } from './merge-infra-temp-worktree.mts'

type Env = Record<string, string | undefined>
declare const claimBrand: unique symbol
/** A claimed pool worktree at an exact head tree; only `acquireReviewWorktree` makes one. */
export type ReviewWorktree = {
  readonly wt: string
  /** An idle pool worktree switched to the head (false: a fresh `worktree add`). */
  readonly reused: boolean
  readonly [claimBrand]: true
}
export type Acquired =
  | { readonly ok: true; readonly worktree: ReviewWorktree }
  | { readonly ok: false; readonly err: string }
type Switched = { readonly ok: true } | { readonly ok: false; readonly err: string }

const POOL_DIR = 'kovo-post-merge-review-pool'
const NAME_PREFIX = 'wt-'
const CLAIM_EXT = '.claim'
const OWNER_TAG = 'kovo-review-pool owner pid='

function git(cwd: string, args: readonly string[], env: Env) {
  const r = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(env),
    maxBuffer: 64 << 20,
  })
  return {
    ok: r.status === 0,
    out: (r.stdout || '').trim(),
    err: (r.stderr || r.error?.message || `exit ${r.status}`).trim(),
  }
}

const real = (p: string): string => (existsSync(p) ? realpathSync(p) : p)
const claimPath = (wt: string): string => `${wt}${CLAIM_EXT}`

const reviewPoolDir = (env: Env): string => join(resolveKovoTmpDir(env), POOL_DIR)

/** Registered worktrees of `repo` that live directly in the pool dir. */
function poolWorktrees(repo: string, pool: string, env: Env): string[] | string {
  const r = git(repo, ['worktree', 'list', '--porcelain'], env)
  if (!r.ok) return `git worktree list failed: ${r.err}`
  const dirs = new Set([pool, real(pool)])
  const out: string[] = []
  for (const line of r.out.split('\n')) {
    if (!line.startsWith('worktree ')) continue
    const path = line.slice('worktree '.length)
    const name = path.slice(path.lastIndexOf(sep) + 1)
    if (dirs.has(path.slice(0, path.lastIndexOf(sep))) && name.startsWith(NAME_PREFIX))
      out.push(join(pool, name))
  }
  return out
}

/** Exclusive claim of `wt` for this pid; false when another owner holds it. */
function claim(wt: string): boolean {
  let fd: number
  try {
    fd = openSync(claimPath(wt), 'wx')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') return false
    throw err
  }
  try {
    writeSync(fd, `${ownerRecord(OWNER_TAG)}\n`)
  } finally {
    closeSync(fd)
  }
  return true
}

/** The claim's owner; null for an unreadable / foreign claim file (kept: no proof the owner is gone). */
function claimOwner(wt: string): ReturnType<typeof parseOwnerRecord> {
  let text: string
  try {
    text = readFileSync(claimPath(wt), 'utf8').trim()
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
  return parseOwnerRecord(text, OWNER_TAG)
}

/**
 * Remove a pool worktree: `remove -f -f`, rm, prune. Its claim is dropped only once the worktree is gone (still
 * held, a leftover is never handed out as idle; a dead holder makes the next sweep retry). Leftovers go to stderr.
 */
function discard(repo: string, wt: string, env: Env): void {
  const rm = git(repo, ['worktree', 'remove', '-f', '-f', wt], env)
  let rmErr = ''
  try {
    rmSync(wt, { recursive: true, force: true })
  } catch (err) {
    rmErr = (err as Error).message
  }
  const prune = git(repo, ['worktree', 'prune'], env)
  const listed = poolWorktrees(repo, join(wt, '..'), env)
  const left = typeof listed === 'string' || listed.includes(wt) || existsSync(wt)
  if (!left) rmSync(claimPath(wt), { force: true })
  else
    process.stderr.write(
      `post-merge-review-worktree-pool: failed to discard ${wt}: remove: ${rm.ok ? 'ok' : rm.err}; ` +
        `rm: ${rmErr || 'ok'}; prune: ${prune.ok ? 'ok' : prune.err}` +
        `${typeof listed === 'string' ? `; ${listed}` : ''}\n`,
    )
}

/** Discard pool worktrees (and stray claim files) whose claim owner is dead and that are no live process's cwd. */
function sweep(repo: string, pool: string, listed: readonly string[], env: Env): void {
  let cwds: readonly string[] | null | undefined
  const busy = (wt: string): boolean => {
    cwds ??= liveCwds()
    if (cwds === null) return true // folders in use unknown: no proof of absence, keep
    const p = real(wt)
    return cwds.some(c => c === p || c.startsWith(p + sep))
  }
  const claims = readdirSync(pool).filter(n => n.startsWith(NAME_PREFIX) && n.endsWith(CLAIM_EXT))
  for (const c of claims) {
    const wt = join(pool, c.slice(0, -CLAIM_EXT.length))
    const owner = claimOwner(wt)
    if (owner === null || ownerAlive(owner.pid, owner.id) || busy(wt)) continue
    if (listed.includes(wt) || existsSync(wt)) discard(repo, wt, env)
    else rmSync(claimPath(wt), { force: true })
  }
}

/** Move a claimed worktree to exactly `head`: own top level, checkout, clean, HEAD check, empty status. */
function switchTo(wt: string, head: string, env: Env, checkout: boolean): Switched {
  const top = git(wt, ['rev-parse', '--show-toplevel'], env)
  if (!top.ok) return { ok: false, err: `not a worktree: ${top.err}` }
  if (real(top.out) !== real(wt))
    return { ok: false, err: `git top level is ${top.out}, not ${wt}` }
  if (checkout) {
    // Re-stat the index first: `checkout --force` rewrites every stat-dirty entry, refresh only reads (hashes).
    git(wt, ['update-index', '-q', '--refresh'], env) // exits 1 on real local changes, which checkout overwrites
    const co = git(wt, ['checkout', '--quiet', '--detach', '--force', head], env)
    if (!co.ok) return { ok: false, err: `checkout ${head} failed: ${co.err}` }
  }
  const clean = git(wt, ['clean', '-ffdxq'], env)
  if (!clean.ok) return { ok: false, err: `clean failed: ${clean.err}` }
  const at = git(wt, ['rev-parse', '--verify', 'HEAD'], env)
  if (!at.ok || at.out !== head)
    return { ok: false, err: `HEAD is ${at.out || at.err}, not ${head}` }
  const st = git(wt, ['status', '--porcelain', '--ignored', '--untracked-files=all'], env)
  if (!st.ok) return { ok: false, err: `status failed: ${st.err}` }
  if (st.out) return { ok: false, err: `dirty after switch: ${st.out.split('\n')[0]}` }
  return { ok: true }
}

const handle = (wt: string, reused: boolean): ReviewWorktree => ({ wt, reused }) as ReviewWorktree

/**
 * Claim a pool worktree at exactly `rev`: sweep dead claims, reuse the first idle worktree that switches cleanly
 * (discarding each that faults), else add a fresh one. Never throws on a git fault: a failed listing, head
 * resolution or fresh add is the `ok: false` setup fault.
 */
export function acquireReviewWorktree(repo: string, rev: string, env: Env): Acquired {
  const resolved = git(repo, ['rev-parse', '--verify', `${rev}^{commit}`], env)
  if (!resolved.ok) return { ok: false, err: `cannot resolve ${rev}: ${resolved.err}` }
  const head = resolved.out
  const pool = reviewPoolDir(env)
  mkdirSync(pool, { recursive: true })
  const listed = poolWorktrees(repo, pool, env)
  if (typeof listed === 'string') return { ok: false, err: listed }
  sweep(repo, pool, listed, env)
  for (const wt of listed) {
    if (!existsSync(wt) || !claim(wt)) continue
    const sw = switchTo(wt, head, env, true)
    if (sw.ok) return { ok: true, worktree: handle(wt, true) }
    process.stderr.write(`post-merge-review-worktree-pool: discarding ${wt}: ${sw.err}\n`)
    discard(repo, wt, env)
  }
  const wt = mkdtempSync(join(pool, NAME_PREFIX))
  rmSync(wt, { recursive: true, force: true })
  if (!claim(wt)) return { ok: false, err: `fresh worktree ${wt} already claimed` }
  const add = git(repo, ['worktree', 'add', '--quiet', '--detach', wt, head], env)
  const sw: Switched = add.ok ? switchTo(wt, head, env, false) : { ok: false, err: add.err }
  if (sw.ok) return { ok: true, worktree: handle(wt, false) }
  discard(repo, wt, env)
  return { ok: false, err: `worktree add ${head} failed: ${sw.err}` }
}

/** Return a claimed worktree to the pool (the next acquire re-verifies it); the worktree itself is kept. */
export function releaseReviewWorktree(w: ReviewWorktree): void {
  unlinkSync(claimPath(w.wt))
}
