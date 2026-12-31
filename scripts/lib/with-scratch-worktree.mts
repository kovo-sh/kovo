import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { randomBytes } from 'node:crypto'
import { availableParallelism, hostname } from 'node:os'
import { dirname, join } from 'node:path'
import { bootIdentity, ownerAlive, parseBootIdentityText } from './boot-safe-lock.mts'
import { WORKTREE_DEP_LINKS } from './link-worktree-deps.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'

type Env = Record<string, string | undefined>
/** `stderr` is read when the caller's runner captures it (an absent one is reported as such, never as success). */
type Git = (cwd: string, args: string[], timeout?: number) => { code: number; stderr?: string }

/** A scratch checkout git refused: git's own exit code and stderr tail, so the caller's log line names the cause. */
export interface WorktreeAddFailure {
  ok: false
  failed: 'worktree-add'
  exitCode: number
  stderr: string
}

const STDERR_TAIL_CHARS = 400

/** One-line `worktree-add exit=<n> stderr="<tail>"` text for skip reasons and dispatch log lines. */
export function formatWorktreeAddFailure(f: WorktreeAddFailure): string {
  return `worktree-add exit=${f.exitCode} stderr="${f.stderr.replaceAll('"', "'")}"`
}

function stderrTail(stderr: string | undefined): string {
  const flat = String(stderr ?? '')
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
    .join(' | ')
  if (!flat) return '(no stderr captured)'
  return flat.length > STDERR_TAIL_CHARS ? `…${flat.slice(-STDERR_TAIL_CHARS)}` : flat
}

/** A held gate slot: `worktree` is the stable `<tmp>/gate-slot-<n>/wt` path; `release` frees the slot. */
interface GateSlot {
  worktree: string
  release: () => void
}

/** Is the lock's holder alive? Same-host owners are judged by boot-safe-lock.mts `ownerAlive` (PID reuse safe). */
function lockHolderAlive(owner: string): boolean {
  const [host, pidText, , identity] = owner.trim().split('\t')
  const pid = Number(pidText)
  // Another host (shared home) or an unreadable owner: never take over, the slot is busy.
  if (host !== hostname() || !Number.isInteger(pid) || pid <= 0) return true
  return ownerAlive(pid, parseBootIdentityText(identity))
}

const nonce = () => randomBytes(9).toString('hex')

/** `<lock>/owner` text, or null when no lock is at the path. */
function readOwner(lock: string): string | null {
  try {
    return readFileSync(join(lock, 'owner'), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** This process as an owner record: `<host>\t<pid>\t<holder token>\t<boot identity JSON>`. */
const ownerRecord = () =>
  `${hostname()}\t${process.pid}\t${nonce()}\t${JSON.stringify(bootIdentity(process.pid))}\n`

/**
 * Atomic acquire: rename a fully written owner dir onto the lock path (fails while the lock is held). The owner
 * record is this acquisition's identity; returns it, or null while held.
 */
function tryLock(lock: string): string | null {
  const staged = `${lock}.${process.pid}.${nonce()}`
  const owner = ownerRecord()
  mkdirSync(staged)
  writeFileSync(join(staged, 'owner'), owner)
  try {
    renameSync(staged, lock)
    return owner
  } catch (err) {
    rmSync(staged, { recursive: true, force: true })
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ENOTEMPTY' || code === 'EEXIST') return null
    throw err
  }
}

/**
 * Reclaim a lock whose same-host owner process is gone (SIGKILLed gate), compare-and-swap on the exact owner record
 * read: under the slot's reclaim mutex (`<lock>.reclaim`, atomic mkdir) the owner is re-read and only that same dead
 * lock is renamed away. Nothing else frees a held lock path (tryLock cannot land on it, a live holder releases only
 * its own token, other reclaimers wait on the mutex), so a lock re-created after our first read is never stolen. A
 * busy mutex (another reclaim in progress, or a reclaimer killed inside its critical section) reads as a busy
 * slot: the caller moves on (mkdtemp fallback), never takes over.
 */
function reclaimIfStale(lock: string): boolean {
  const stale = readOwner(lock)
  if (stale === null || lockHolderAlive(stale)) return false
  const mutex = `${lock}.reclaim`
  try {
    mkdirSync(mutex)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') return false
    throw err
  }
  const tomb = `${lock}.stale.${process.pid}.${nonce()}`
  try {
    if (readOwner(lock) !== stale) return false
    renameSync(lock, tomb)
  } finally {
    rmSync(mutex, { recursive: true, force: true })
  }
  rmSync(tomb, { recursive: true, force: true })
  return true
}

/** Free the slot only while it is still this acquisition's lock (holder token match); a successor's is kept. */
function releaseLock(lock: string, owner: string): void {
  if (readOwner(lock) === owner) rmSync(lock, { recursive: true, force: true })
}

/**
 * Lock the first free recycled slot (one per CPU). Node's NODE_COMPILE_CACHE is keyed by absolute path, so a
 * stable worktree path keeps V8 bytecode warm across gate runs; a fresh mkdtemp path is always cold.
 * Returns null when every slot is held (the caller falls back to mkdtemp).
 */
function acquireGateSlot(tmp: string): GateSlot | null {
  for (let n = 0; n < availableParallelism(); n += 1) {
    const lock = join(tmp, `gate-slot-${n}.lock`)
    const owner = tryLock(lock) ?? (reclaimIfStale(lock) ? tryLock(lock) : null)
    if (owner === null) continue
    const slot = join(tmp, `gate-slot-${n}`)
    mkdirSync(slot, { recursive: true })
    return { worktree: join(slot, 'wt'), release: () => releaseLock(lock, owner) }
  }
  return null
}

/**
 * Drop the held slot's registration and checkout. `remove --force --force` overrides a lock, including a
 * locked registration whose path is gone (where `worktree unlock` itself fails); only ever the slot path.
 */
function clearSlot(git: Git, repoRoot: string, worktree: string): void {
  git(repoRoot, ['worktree', 'remove', '--force', '--force', worktree])
  rmSync(worktree, { recursive: true, force: true })
}

const SLOT_LOCK_RE = /^(gate-slot-\d+)\.lock$/

/**
 * Remove the scratch checkouts that the ended processes `pids` of this host still own: a killed process never reaches
 * the cleanup of `withScratchWorktree`. A live owner's, another process's and an already taken slot stay untouched.
 */
export function dropScratchWorktreesOf(
  pids: readonly number[],
  { repoRoot, env, git }: { repoRoot: string; env: Env; git: Git },
): void {
  const tmp = resolveKovoTmpDir(ensureKovoTmpEnv(env))
  for (const entry of readdirSync(tmp, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue
    const dir = join(tmp, entry.name)
    const owner = readOwner(dir)
    if (owner === null || lockHolderAlive(owner)) continue
    if (!pids.includes(Number(owner.split('\t')[1]))) continue
    const slot = SLOT_LOCK_RE.exec(entry.name)?.[1]
    if (!slot) {
      clearSlot(git, repoRoot, join(dir, 'wt'))
      rmSync(dir, { recursive: true, force: true })
      continue
    }
    const held = reclaimIfStale(dir) ? tryLock(dir) : null
    if (held === null) continue // its next holder drops the checkout
    clearSlot(git, repoRoot, join(tmp, slot, 'wt'))
    releaseLock(dir, held)
  }
}

/** Run a synchronous check at a detached commit with the source checkout's installed dependencies. */
export function withScratchWorktree<T>(
  {
    repoRoot,
    sha,
    env,
    git,
    prefix,
    setupTimeout,
  }: {
    repoRoot: string
    sha: string
    env: Env
    git: Git
    prefix: string
    setupTimeout?: number
  },
  run: (worktree: string, env: Env) => T,
): T | WorktreeAddFailure {
  const runEnv = ensureKovoTmpEnv(env)
  const tmp = resolveKovoTmpDir(runEnv)
  const slot = acquireGateSlot(tmp)
  const scratch = slot ? null : mkdtempSync(join(tmp, prefix))
  const worktree = slot ? slot.worktree : join(scratch!, 'wt')
  try {
    if (scratch) writeFileSync(join(scratch, 'owner'), ownerRecord()) // for `dropScratchWorktreesOf`
    // A slot left behind by a killed holder (we hold its lock, so the path is ours): drop its checkout.
    if (slot && existsSync(worktree)) clearSlot(git, repoRoot, worktree)
    const add = () =>
      git(
        repoRoot,
        ['worktree', 'add', ...(slot ? ['--force'] : []), '--quiet', '--detach', worktree, sha],
        setupTimeout,
      )
    let added = add()
    // A killed `worktree add` leaves the slot's registration `locked: initializing` with the path missing, which
    // `add --force` refuses ("missing but locked worktree"): clear that one registration and take the slot again.
    if (slot && added.code !== 0) {
      clearSlot(git, repoRoot, worktree)
      added = add()
    }
    if (added.code !== 0)
      return {
        ok: false,
        failed: 'worktree-add',
        exitCode: added.code,
        stderr: stderrTail(added.stderr),
      }
    for (const rel of WORKTREE_DEP_LINKS) {
      const source = join(repoRoot, rel)
      const dest = join(worktree, rel)
      if (existsSync(source) && existsSync(dirname(dest)) && !existsSync(dest))
        symlinkSync(source, dest)
    }
    return run(worktree, runEnv)
  } finally {
    // Cleanup never replaces the work's own return value / error (QA 1fcb55c19): each step is attempted and a
    // failure is logged; a slot lock left behind by a failed release is reclaimed once this process exits.
    cleanupStep('worktree-remove', worktree, () =>
      git(repoRoot, ['worktree', 'remove', '--force', worktree]),
    )
    if (slot) {
      cleanupStep('slot-rm', worktree, () => rmSync(worktree, { recursive: true, force: true }))
      cleanupStep('slot-release', worktree, slot.release)
    } else
      cleanupStep('scratch-rm', worktree, () => rmSync(scratch!, { recursive: true, force: true }))
  }
}

/** One cleanup step of `withScratchWorktree`: a throw is logged (`SCRATCH_WORKTREE_CLEANUP_FAILED`), never rethrown. */
function cleanupStep(step: string, worktree: string, fn: () => unknown): void {
  try {
    fn()
  } catch (err) {
    const why = `${(err as Error)?.name ?? 'Error'}: ${String((err as Error)?.message ?? err).split('\n')[0]}`
    process.stderr.write(
      `[with-scratch-worktree] SCRATCH_WORKTREE_CLEANUP_FAILED step=${step} worktree=${worktree} (${why})\n`,
    )
  }
}
