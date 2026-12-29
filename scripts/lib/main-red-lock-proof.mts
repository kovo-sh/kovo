/**
 * Clear `main-red.lock` only once main is proven green of what the lock names, and never leave a live lock unproven.
 *
 * What a lock still owes is derived, never recorded by the step that left it (`redLockProofDue`): its last verdict is the
 * last proof of that exact lock (`main-red-proof.json` beside it), or, with none, its own stamp (red on its `sha=`). A
 * verdict stands for its head only, so the lock owes a proof whenever main's current head is another one, whoever moved it
 * (a train landing, a CI heal, a direct push). Once the red-revert lane has judged a lock and left it, the stamp alone
 * settles nothing any more. The red-lock wake runs what is owed (merge-train-red-revert-landing.mts `proveOwedRedLock`);
 * a landing that waived the lock proves it at once (merge-batch-finish.mts), and both clear through `clearProvenRedLock`:
 * it re-runs the lock's `failed_tests` and `failed_jobs` (gate checks) on that head through the main-red classifier's
 * base re-runs. A PASS landing alone proves nothing: its gate selects tests from the landed diff.
 *   - A test is green on its first passing run, within the BASE_CONFIRM_RUNS runs that confirm a red (the lock is only
 *     stamped at N/N). The classifier calls a kernel / critical suite red on any failure of those runs, so one is green
 *     only when it passes them all. A test or check that head no longer has cannot fail there.
 *   - A test failing N/N on one host re-runs on a second one, as before it locks (`confirmOnSecondHost`): it is green when
 *     every run there passes.
 *   - Still red: the lock stays, one `RED_LOCK_KEPT` line, and that head is not proven again. When a test the lock was
 *     stamped with passes there and another it names is confirmed red, the lock is re-stamped on that head: the confirmed
 *     ones red, the rest held (`narrowToHead`). So the red-revert lane, which searches once per red set, turns to a held
 *     red once the newest one is gone.
 *   - No verdict on every test (an infra fault), or a red no second host could judge: the lock stays and the same head is proven again
 *     after the red-revert's infra backoff (`infraBackoffMs`). The attempt is recorded before it runs, so a killed one backs
 *     off too; an attempt that cannot be recorded is not made.
 *   - The clear is bound to the exact text that was proven: a lock re-stamped during the re-run stays.
 *   - A lock that names no test and no check (an operator hold under the operator's own `--clear-red-lock`) has nothing
 *     to re-run: the waiver alone clears it.
 */
import { rmSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { isKernelOrCriticalTestFileWithTags } from '../test-tiers.ts'
import { writeFileAtomic } from './atomic-write.mts'
import { readFileTextOrNull } from './file-lock.mts'
import {
  type RedLock,
  clearOwnedRedLock,
  readRedLock,
  rewriteRedLock,
} from './main-red-lock-ownership.mts'
import {
  BASE_CONFIRM_RUNS,
  MAIN_RED_LOCK_SOURCE,
  type RerunOnBase,
  confirmOnSecondHost,
  mainRedLockBody,
} from './merge-batch-main-red.mts'
import type { RerunChecksOnBase } from './merge-batch-main-red-checks.mts'
import { namedReds, parseRedLock, redCheckLabels } from './merge-train-red-lock.mts'
import { infraBackoffMs } from './merge-train-red-revert-record.mts'

const PROOF_FILE = 'main-red-proof.json'
const PROOF_SCHEMA = 'kovo.merge-train.red-lock-proof/v1'
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

export interface RedLockProofIo {
  readonly repo: string
  readonly lockFile: string
  readonly rerunOnBase: RerunOnBase
  readonly rerunChecksOnBase: RerunChecksOnBase
  readonly say: (line: string) => void
  /** ISO clock of the proof's backoff. */
  readonly now: () => string
}

interface StillRed {
  readonly kind: 'still_red'
  /** The verdict stands for this head; else a fault left a test undecided, or no second host could judge the red. */
  readonly settled: boolean
  /** Tests confirmed red on this head. */
  readonly confirmed: readonly string[]
  /** Every test that did not pass there: `confirmed`, and those left undecided. */
  readonly open: readonly string[]
  readonly detail: string
}

type Proof =
  | { readonly kind: 'green' }
  | StillRed
  | { readonly kind: 'unproven'; readonly detail: string }

async function proveTests(
  io: RedLockProofIo,
  sha: string,
  files: readonly string[],
): Promise<Proof> {
  let strict = files.filter(f => isKernelOrCriticalTestFileWithTags(f, io.repo))
  let pending = files.filter(f => !strict.includes(f))
  const strictRed: string[] = []
  let fault = ''
  const hosts = new Set<string>()
  // A red strict suite is settled; the others still get every run they are owed, so each ends red or green on its own.
  for (let i = 0; i < BASE_CONFIRM_RUNS && pending.length + strict.length > 0; i += 1) {
    const r = await io.rerunOnBase({
      repo: io.repo,
      baseSha: sha,
      files: [...pending, ...strict],
      scope: { kind: 'any' },
      ranOn: h => hosts.add(h),
    })
    if (r.kind === 'inconclusive') {
      fault = `${r.fault}: ${r.detail}`
      continue
    }
    pending = pending.filter(f => Object.hasOwn(r.value, f))
    strictRed.push(...strict.filter(f => Object.hasOwn(r.value, f)))
    strict = strict.filter(f => !Object.hasOwn(r.value, f))
  }
  // A run lost to a fault leaves what is not decided yet open: a strict suite owes every run, and red is every run failing.
  const undecided = fault ? [...strict, ...pending] : []
  if (undecided.length) {
    const detail = `tests=${[...strictRed, ...undecided].join(',')} ${fault}`
    if (!strictRed.length) return { kind: 'unproven', detail }
    const open = [...strictRed, ...undecided]
    return { kind: 'still_red', settled: false, confirmed: strictRed, open, detail }
  }
  const stillRed = (tests: readonly string[], confirmed: readonly string[]): Proof => {
    const open = [...strictRed, ...tests]
    const red = [...strictRed, ...confirmed]
    if (!open.length) return { kind: 'green' }
    const detail = `tests=${open.join(',')}${red.length ? '' : ' (no second host confirmed it)'}`
    return { kind: 'still_red', settled: red.length > 0, confirmed: red, open, detail }
  }
  // Nothing left to confirm, or every run failed and they ran on two hosts.
  if (!pending.length || hosts.size > 1) return stillRed(pending, pending)
  const second = await confirmOnSecondHost({
    repo: io.repo,
    baseSha: sha,
    rerunOnBase: io.rerunOnBase,
    first: [...hosts],
    firstCases: new Map(pending.map(f => [f, []])), // any failing case there is a failure: only a pass clears
    say: io.say,
  })
  return stillRed(
    pending.filter(f => second.get(f)?.kind !== 'host_specific_flaky'),
    pending.filter(f => second.get(f)?.kind === 'confirmed_two_hosts'),
  )
}

async function proveChecks(io: RedLockProofIo, sha: string, lockText: string): Promise<Proof> {
  const r = await io.rerunChecksOnBase({
    repo: io.repo,
    baseSha: sha,
    phases: redCheckLabels(lockText),
  })
  if (r.kind === 'inconclusive')
    return { kind: 'unproven', detail: `checks ${r.fault}: ${r.detail}` }
  const red = [...r.value.failing].filter(([, failing]) => failing).map(([label]) => label)
  const detail = `checks=${red.join(' | ')}`
  return red.length
    ? { kind: 'still_red', settled: true, confirmed: [], open: [], detail }
    : { kind: 'green' }
}

async function prove(io: RedLockProofIo, sha: string, lock: RedLock): Promise<Proof> {
  const named = namedReds(parseRedLock(lock.text)) // held or not: only a pass of all of them clears
  const tests = await proveTests(io, sha, named.tests)
  return tests.kind === 'green' && named.jobs.length ? proveChecks(io, sha, lock.text) : tests
}

/**
 * The lock after a `still_red` proof on `sha`. While every test it was stamped with is still red, it stays as it is: the
 * red-revert lane's one attempt (or its pending retry) on that red set stands. Once one of them passed there (or it was
 * stamped with checks only), it is re-stamped on `sha`: the tests confirmed red, and everything else it named as held.
 */
function narrowToHead(
  io: RedLockProofIo,
  sha: string,
  lock: RedLock,
  owns: (cur: RedLock) => boolean,
  proof: StillRed,
): RedLock {
  const was = parseRedLock(lock.text)
  if (lock.source !== MAIN_RED_LOCK_SOURCE || !proof.confirmed.length) return lock
  if (was.failedTests.length && was.failedTests.every(f => proof.open.includes(f))) return lock
  const at = was.locked_at ?? io.now() // main has been locked since then: a re-stamp never hides how long
  const stamp = { base: was.base ?? '', baseSha: sha, at, tests: proof.confirmed, checks: [] }
  if (!rewriteRedLock(io.lockFile, lock, owns, mainRedLockBody(stamp, lock.text))) return lock
  io.say(
    `RED_LOCK_NARROWED lock=${lock.token} sha=${sha.slice(0, 12)} red=${stamp.tests.join(',')}`,
  )
  return readRedLock(io.lockFile) ?? lock
}

/** The last proof of one exact lock (inode + text: a re-stamped lock has none yet). */
export interface RedLockProofRecord {
  readonly schema: typeof PROOF_SCHEMA
  readonly ino: string
  readonly text: string
  /** The head it ran on. */
  readonly sha: string
  /** Consecutive proofs on that head without a settled verdict. */
  readonly attempt: number
  /** When that head is proven again; null: the lock is still red there, settled until main moves. */
  readonly retryAt: string | null
}

const proofFile = (lockFile: string) => join(dirname(lockFile), PROOF_FILE)

/** The last proof of `lock` as it is on disk (null: none; a torn record is none, so the next proof replaces it). */
export function lastRedLockProof(lockFile: string, lock: RedLock): RedLockProofRecord | null {
  const text = readFileTextOrNull(proofFile(lockFile))
  if (text === null) return null
  let p: RedLockProofRecord | null
  try {
    p = JSON.parse(text) as RedLockProofRecord | null
  } catch {
    return null
  }
  return p?.schema === PROOF_SCHEMA && p.ino === lock.ino && p.text === lock.text ? p : null
}

/**
 * Whether `lock` owes a proof on main's current head `head` at `now` (see the module doc). `stamp`: with no proof yet,
 * `stands` takes the lock's own stamp as its verdict on its `sha=`; `judged` (the red-revert lane had its go and left the
 * lock) does not. Paced by the caller's wake, one verdict per head, and the infra backoff.
 */
export function redLockProofDue(
  lockFile: string,
  lock: RedLock,
  head: string,
  now: string,
  stamp: 'stands' | 'judged',
): boolean {
  const last = lastRedLockProof(lockFile, lock)
  if (!last) return stamp === 'judged' || lock.sha !== head
  if (last.sha !== head) return true
  return last.retryAt !== null && !(Date.parse(now) < Date.parse(last.retryAt))
}

/**
 * Clear the lock `owns` accepts (the waived one) once everything it names passes on `sha`; whether it was cleared.
 * Never throws: main already moved, so a fault here is reported and keeps the lock, which then owes the proof still.
 */
export async function clearProvenRedLock(
  io: RedLockProofIo,
  sha: string,
  owns: (cur: RedLock) => boolean,
): Promise<boolean> {
  const at = `sha=${sha.slice(0, 12)}`
  let token = '-'
  const kept = (reason: string, detail: string) => {
    io.say(`RED_LOCK_KEPT lock=${token} ${at} reason=${reason} ${detail}`)
    return false
  }
  try {
    const lock = readRedLock(io.lockFile)
    if (!lock || !owns(lock)) return false
    token = lock.token
    const last = lastRedLockProof(io.lockFile, lock)
    const attempt = (last?.sha === sha ? last.attempt : 0) + 1
    const delayMs = infraBackoffMs(attempt)
    const record = (settled: boolean, { ino, text } = lock) => {
      const retryAt = settled ? null : new Date(Date.parse(io.now()) + delayMs).toISOString()
      const p: RedLockProofRecord = { schema: PROOF_SCHEMA, ino, text, sha, attempt, retryAt }
      writeFileAtomic(proofFile(io.lockFile), `${JSON.stringify(p, null, 2)}\n`, 0o644)
    }
    const again = `(the merge train proves it again in ${delayMs / 1000}s)`
    record(false)
    const proof = await prove(io, sha, lock)
    if (proof.kind === 'unproven') {
      record(false)
      return kept(proof.kind, `${proof.detail} ${again}`)
    }
    if (proof.kind === 'still_red') {
      record(proof.settled, narrowToHead(io, sha, lock, owns, proof))
      const next = proof.settled ? '(until main moves, or an operator clears the lock)' : again
      return kept(proof.kind, `${proof.detail} ${next}`)
    }
    if (
      !clearOwnedRedLock(
        io.lockFile,
        cur => owns(cur) && cur.ino === lock.ino && cur.text === lock.text,
      )
    )
      return kept('lock_changed', 'the lock or main changed during the re-run')
    rmSync(proofFile(io.lockFile), { force: true })
    io.say(`RED_LOCK_CLEARED lock=${token} ${at}`)
    return true
  } catch (err) {
    return kept('fault', errText(err))
  }
}
