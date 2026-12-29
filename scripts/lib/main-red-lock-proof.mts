/**
 * Clear a waived `main-red.lock` only once main is proven green of what the lock names.
 *
 * A PASS landing under a lock waiver proves nothing about the lock: its gate selects tests from the landed diff (the
 * bounded import closure, or worker-gate's graph lane), so an emergency ticket that never touches the red test passes
 * while main stays red. `clearProvenRedLock` is the one post-landing clear of the merge train (merge-batch.mjs, and the
 * red-revert / red fix-forward lanes when their gate child landed but left no verdict): it re-runs the lock's own
 * `failed_tests` and `failed_jobs` (gate checks) on the landed commit through the main-red classifier's base re-runs.
 *   - A test is green on its first passing run, within the BASE_CONFIRM_RUNS runs that confirm a red (the lock is only
 *     stamped at N/N). The classifier calls a kernel / critical suite red on any failure of those runs, so one is green
 *     only when it passes them all. A test or check the landed commit no longer has cannot fail there.
 *   - Still red, or no verdict (fail closed): the lock stays, one `RED_LOCK_KEPT` line; the landing itself stands.
 *   - No verdict (an infra fault, a stopping daemon, a killed process) leaves the proof owed in
 *     `main-red-proof.json` beside the lock: the train's red-lock wake runs it again after a backoff
 *     (merge-train-red-fix-forward.mts `reproveLanding`), so a passing fault never idles a green main.
 *   - A landing outside the train owes its proof too: a CI heal that landed over a waived lock never clears it, it
 *     records the proof (`deferRedLockProof`, ci-heal-job.mts) and the same wake settles it.
 *   - The clear is bound to the exact text that was proven: a lock re-stamped during the re-run stays.
 *   - A lock that names no test and no check (an operator hold under the operator's own `--clear-red-lock`) has nothing
 *     to re-run: the waiver alone clears it.
 */
import { rmSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { isKernelOrCriticalTestFileWithTags } from '../test-tiers.ts'
import { writeFileAtomic } from './atomic-write.mts'
import { readFileTextOrNull } from './file-lock.mts'
import { type RedLock, clearOwnedRedLock, readRedLock } from './main-red-lock-ownership.mts'
import { BASE_CONFIRM_RUNS, type RerunOnBase } from './merge-batch-main-red.mts'
import type { RerunChecksOnBase } from './merge-batch-main-red-checks.mts'
import { parseKvLines, parseRedLock } from './merge-train-red-lock.mts'
import { infraBackoffMs } from './merge-train-red-revert-record.mts'

const PENDING_RED_LOCK_PROOF_FILE = 'main-red-proof.json'
const PENDING_SCHEMA = 'kovo.merge-train.red-lock-proof/v1'
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

export interface RedLockProofIo {
  readonly repo: string
  readonly lockFile: string
  readonly rerunOnBase: RerunOnBase
  readonly rerunChecksOnBase: RerunChecksOnBase
  readonly say: (line: string) => void
  /** ISO clock of the owed proof's backoff. */
  readonly now: () => string
}

type Proof =
  | { readonly kind: 'green' }
  | { readonly kind: 'still_red'; readonly detail: string }
  | { readonly kind: 'unproven'; readonly detail: string }

async function proveTests(
  io: RedLockProofIo,
  sha: string,
  files: readonly string[],
): Promise<Proof> {
  const strict = files.filter(f => isKernelOrCriticalTestFileWithTags(f, io.repo))
  let pending = files.filter(f => !strict.includes(f))
  let fault = ''
  for (let i = 0; i < BASE_CONFIRM_RUNS && pending.length + strict.length > 0; i += 1) {
    const r = await io.rerunOnBase({
      repo: io.repo,
      baseSha: sha,
      files: [...pending, ...strict],
      scope: { kind: 'any' },
      ranOn: () => {},
    })
    if (r.kind === 'inconclusive') {
      fault = `${r.fault}: ${r.detail}`
      continue
    }
    pending = pending.filter(f => Object.hasOwn(r.value, f))
    const red = strict.filter(f => Object.hasOwn(r.value, f))
    if (red.length) return { kind: 'still_red', detail: `tests=${[...red, ...pending].join(',')}` }
  }
  // A strict suite owes every run: one lost to a fault leaves it open.
  if (fault && strict.length)
    return { kind: 'unproven', detail: `tests=${[...strict, ...pending].join(',')} ${fault}` }
  if (!pending.length) return { kind: 'green' }
  // Red is every confirm run failing: a run lost to a fault leaves the verdict open, never a settled red.
  return fault
    ? { kind: 'unproven', detail: `tests=${pending.join(',')} ${fault}` }
    : { kind: 'still_red', detail: `tests=${pending.join(',')}` }
}

/** Every check label `failed_jobs` may hold: it is comma-joined and a label may itself contain commas. Pure. */
function checkLabels(lockText: string): string[] {
  const parts = (parseKvLines(lockText).failed_jobs ?? '').split(',')
  const spans = parts.flatMap((_, i) =>
    parts.slice(i).map((_p, n) =>
      parts
        .slice(i, i + n + 1)
        .join(',')
        .trim(),
    ),
  )
  return [...new Set(spans.filter(Boolean))]
}

async function proveChecks(io: RedLockProofIo, sha: string, lockText: string): Promise<Proof> {
  const r = await io.rerunChecksOnBase({
    repo: io.repo,
    baseSha: sha,
    phases: checkLabels(lockText),
  })
  if (r.kind === 'inconclusive')
    return { kind: 'unproven', detail: `checks ${r.fault}: ${r.detail}` }
  const red = [...r.value.failing].filter(([, failing]) => failing).map(([label]) => label)
  return red.length ? { kind: 'still_red', detail: `checks=${red.join(' | ')}` } : { kind: 'green' }
}

async function prove(io: RedLockProofIo, sha: string, lock: RedLock): Promise<Proof> {
  const named = parseRedLock(lock.text)
  const tests = await proveTests(io, sha, [...new Set(named.failedTests)])
  return tests.kind === 'green' && named.failedJobs.length ? proveChecks(io, sha, lock.text) : tests
}

/**
 * A landing's proof still owed: its waived lock (exact inode + text, so a re-stamped lock is never cleared by it), the
 * landed sha, and when the next attempt is due. Written before the proof runs, so a killed process owes it too.
 */
export interface PendingRedLockProof {
  readonly schema: typeof PENDING_SCHEMA
  readonly ino: string
  readonly text: string
  readonly sha: string
  /** Consecutive proofs of this landing that ended without a verdict. */
  readonly attempt: number
  readonly retryAt: string
}

const pendingFile = (lockFile: string) => join(dirname(lockFile), PENDING_RED_LOCK_PROOF_FILE)

/** The proof owed for `lock` as it is on disk (null: none, or it was owed for another lock / an older stamp). */
export function pendingRedLockProof(lockFile: string, lock: RedLock): PendingRedLockProof | null {
  const text = readFileTextOrNull(pendingFile(lockFile))
  if (text === null) return null
  const p = JSON.parse(text) as PendingRedLockProof | null
  return p?.schema === PENDING_SCHEMA && p.ino === lock.ino && p.text === lock.text ? p : null
}

type PendingIo = Pick<RedLockProofIo, 'lockFile' | 'say' | 'now'>

/** Record that `lock` still owes its proof on `sha`. A write fault is reported, never thrown: main already moved. */
function owe(io: PendingIo, lock: RedLock, sha: string, attempt: number, delayMs: number): void {
  const retryAt = new Date(Date.parse(io.now()) + delayMs).toISOString()
  const { ino, text } = lock
  const p: PendingRedLockProof = { schema: PENDING_SCHEMA, ino, text, sha, attempt, retryAt }
  try {
    writeFileAtomic(pendingFile(io.lockFile), `${JSON.stringify(p, null, 2)}\n`, 0o644)
  } catch (err) {
    io.say(`RED_LOCK_PROOF_UNRECORDED lock=${lock.token} ${errText(err)}`)
  }
}

/** The proof of this exact lock owed on `sha` (null: none, another landing's, or an unreadable record). */
function owedOn(io: PendingIo, lock: RedLock, sha: string): PendingRedLockProof | null {
  try {
    const p = pendingRedLockProof(io.lockFile, lock)
    return p?.sha === sha ? p : null
  } catch (err) {
    io.say(`RED_LOCK_PROOF_UNREADABLE lock=${lock.token} ${errText(err)}`)
    return null
  }
}

/** How many proofs of this exact lock on `sha` already ended without a verdict. */
const priorAttempts = (io: PendingIo, lock: RedLock, sha: string): number =>
  owedOn(io, lock, sha)?.attempt ?? 0

/**
 * A landing whose proof cannot run now (the daemon is stopping, or a CI heal landed it outside the train): keep the
 * lock `owns` accepts, owe the proof. Another lock on disk: nothing is recorded.
 */
export function deferRedLockProof(
  io: PendingIo,
  sha: string,
  owns: (cur: RedLock) => boolean,
  why: string,
): void {
  const lock = readRedLock(io.lockFile)
  if (!lock || !owns(lock)) return
  owe(io, lock, sha, priorAttempts(io, lock, sha), 0)
  io.say(`RED_LOCK_KEPT lock=${lock.token} sha=${sha.slice(0, 12)} reason=${why}`)
}

/**
 * Clear the lock `owns` accepts (the waived one) once everything it names passes on the landed `sha`; whether it was
 * cleared. Never throws: main already moved, so a fault here is reported and keeps the lock, its proof owed.
 */
export async function clearProvenRedLock(
  io: RedLockProofIo,
  sha: string,
  owns: (cur: RedLock) => boolean,
): Promise<boolean> {
  const at = `sha=${sha.slice(0, 12)}`
  let lock: RedLock | null
  try {
    lock = readRedLock(io.lockFile)
  } catch (err) {
    io.say(`RED_LOCK_KEPT ${at} reason=fault ${errText(err)}`)
    return false
  }
  if (!lock || !owns(lock)) return false
  const { token, text, ino } = lock
  const prior = priorAttempts(io, lock, sha)
  owe(io, lock, sha, prior, 0)
  const kept = (reason: string, detail: string, next: string) => {
    io.say(
      `RED_LOCK_KEPT lock=${token} ${at} reason=${reason} ${detail} (the landing stands; ${next})`,
    )
    return false
  }
  try {
    const proof = await prove(io, sha, lock)
    if (proof.kind === 'unproven') throw new Error(proof.detail)
    const cleared =
      proof.kind === 'green' &&
      clearOwnedRedLock(io.lockFile, cur => owns(cur) && cur.ino === ino && cur.text === text)
    // A verdict on `sha`: its proof is settled. One recorded meanwhile for a later landing (a CI heal) stays owed.
    if (owedOn(io, lock, sha)) rmSync(pendingFile(io.lockFile), { force: true })
    const next = 'land the fix, or an operator clears the lock'
    if (proof.kind === 'still_red') return kept(proof.kind, proof.detail, next)
    if (!cleared)
      return kept('lock_changed', 'it was re-stamped or removed during the re-run', next)
    io.say(`RED_LOCK_CLEARED lock=${token} ${at}`)
    return true
  } catch (err) {
    const delayMs = infraBackoffMs(prior + 1)
    owe(io, lock, sha, prior + 1, delayMs)
    return kept('unproven', errText(err), `the merge train proves it again in ${delayMs / 1000}s`)
  }
}
