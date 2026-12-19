/**
 * Merge-infra temporary detached worktrees (merge-train manifest resolver, post-merge reviewer) that never outlive
 * their owner process.
 *
 * Ownership rides on git's own worktree lock: `worktree add --lock --reason <OWNER_TAG><pid>` writes the reason before
 * checkout starts, so even an add killed mid-checkout leaves a registered worktree naming its owner pid. On every open
 * the creator first sweeps same-prefix worktrees under the kovo tmp dir whose owner pid is dead, or that carry no
 * owner tag (legacy creators, git's own "initializing" lock) and are no live process's cwd. Ownership is by pid only:
 * no age or TTL threshold, and nothing is ever killed.
 *
 * Removal is `worktree remove -f -f` (a locked worktree refuses a single `--force`), then rm, then `worktree prune`;
 * a worktree still registered or on disk afterwards is reported on stderr, never swallowed.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readlinkSync, realpathSync, rmSync } from 'node:fs'
import { basename, dirname, join, sep } from 'node:path'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'

type Env = Record<string, string | undefined>
type Opened =
  | { readonly ok: true; readonly wt: string }
  | { readonly ok: false; readonly err: string }
type Registered = { readonly path: string; readonly lock: string | null }
/** `git worktree list` either exited 0 (the listing) or failed: a setup fault, never a throw. */
type Listing =
  | { readonly ok: true; readonly list: readonly Registered[] }
  | { readonly ok: false; readonly err: string }

const OWNER_TAG = 'kovo-temp-worktree owner pid='

function git(cwd: string, args: readonly string[], env: Env) {
  const r = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(env),
    maxBuffer: 64 << 20,
  })
  return {
    ok: r.status === 0,
    out: r.stdout || '',
    err: (r.stderr || r.error?.message || '').trim(),
  }
}

function registered(repo: string, env: Env): Listing {
  const r = git(repo, ['worktree', 'list', '--porcelain'], env)
  if (!r.ok) return { ok: false, err: `git worktree list failed: ${r.err}` }
  const out: Registered[] = []
  for (const block of r.out.split('\n\n')) {
    const lines = block.split('\n')
    const path = lines.find(l => l.startsWith('worktree '))?.slice('worktree '.length)
    if (!path) continue
    const lock = lines.find(l => l === 'locked' || l.startsWith('locked '))
    out.push({ path, lock: lock === undefined ? null : lock.slice('locked '.length) })
  }
  return { ok: true, list: out }
}

const real = (p: string): string => (existsSync(p) ? realpathSync(p) : p)

export function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ESRCH') return false
    if (code === 'EPERM') return true // alive, owned by another user
    throw err
  }
}

/** Real cwds of every live process; null when /proc is unavailable (no proof of absence: keep). */
export function liveCwds(): readonly string[] | null {
  if (!existsSync('/proc')) return null
  const cwds: string[] = []
  for (const pid of readdirSync('/proc')) {
    if (!/^\d+$/.test(pid)) continue
    try {
      cwds.push(readlinkSync(`/proc/${pid}/cwd`))
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      // exited since readdir, or another user's process (cannot hold a cwd in our private tmp dir)
      if (code !== 'ENOENT' && code !== 'ESRCH' && code !== 'EACCES' && code !== 'EPERM') throw err
    }
  }
  return cwds
}

function ownerGone(w: Registered, cwds: () => readonly string[] | null): boolean {
  if (w.lock?.startsWith(OWNER_TAG)) {
    const pid = Number(w.lock.slice(OWNER_TAG.length))
    return Number.isSafeInteger(pid) && pid > 0 && !pidAlive(pid)
  }
  const live = cwds()
  if (!live) return false
  const p = real(w.path)
  return !live.some(c => c === p || c.startsWith(p + sep))
}

/** Remove one temp worktree: `remove -f -f`, rm, prune; report (stderr) anything left behind. */
export function closeTempWorktree(repo: string, wt: string, env: Env): void {
  const rm = git(repo, ['worktree', 'remove', '-f', '-f', wt], env)
  rmSync(wt, { recursive: true, force: true })
  const prune = git(repo, ['worktree', 'prune'], env)
  const listing = registered(repo, env)
  // An unreadable listing is no proof of removal: reported as left behind.
  const left =
    !listing.ok || listing.list.some(w => w.path === wt || real(w.path) === wt) || existsSync(wt)
  if (left || !prune.ok)
    process.stderr.write(
      `merge-infra-temp-worktree: failed to remove ${wt}: remove: ${rm.err || 'ok'}; prune: ${prune.err || 'ok'}` +
        `${listing.ok ? '' : `; ${listing.err}`}\n`,
    )
}

/** Close dead same-prefix worktrees; a failed listing skips the sweep and is returned as the setup fault. */
function sweep(repo: string, tmp: string, prefix: string, env: Env): string | null {
  const listing = registered(repo, env)
  if (!listing.ok) return listing.err
  const dirs = new Set([tmp, real(tmp)])
  let cwds: readonly string[] | null | undefined
  const lazyCwds = () => (cwds === undefined ? (cwds = liveCwds()) : cwds)
  for (const w of listing.list) {
    if (!dirs.has(dirname(w.path)) || !basename(w.path).startsWith(prefix)) continue
    if (ownerGone(w, lazyCwds)) closeTempWorktree(repo, w.path, env)
  }
  return null
}

/**
 * Sweep dead same-prefix worktrees, then add a detached worktree of `rev` locked to this pid. Never throws on a git
 * fault: a failed `worktree list` (sweep skipped) or `worktree add` is the `ok: false` setup fault.
 */
export function openTempWorktree(repo: string, rev: string, prefix: string, env: Env): Opened {
  const tmp = resolveKovoTmpDir(env)
  const listFault = sweep(repo, tmp, prefix, env)
  if (listFault !== null) return { ok: false, err: listFault }
  const wt = mkdtempSync(join(tmp, prefix))
  rmSync(wt, { recursive: true, force: true })
  const lock = `${OWNER_TAG}${process.pid}`
  const add = git(
    repo,
    ['worktree', 'add', '--quiet', '--detach', '--lock', '--reason', lock, wt, rev],
    env,
  )
  if (add.ok) return { ok: true, wt }
  closeTempWorktree(repo, wt, env)
  return { ok: false, err: `worktree add failed: ${add.err}` }
}

/** Run `run` in a temp detached worktree of `rev` (`openTempWorktree`), removed afterwards. */
export function withTempWorktree<T>(
  repo: string,
  rev: string,
  { prefix, env }: { readonly prefix: string; readonly env: Env },
  run: (wt: string) => T,
  addFailed: (err: string) => T,
): T {
  const o = openTempWorktree(repo, rev, prefix, env)
  if (!o.ok) return addFailed(o.err)
  try {
    return run(o.wt)
  } finally {
    closeTempWorktree(repo, o.wt, env)
  }
}
