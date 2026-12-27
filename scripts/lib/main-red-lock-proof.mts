/**
 * Clear a waived `main-red.lock` only once main is proven green of what the lock names.
 *
 * A PASS landing under a lock waiver proves nothing about the lock: its gate selects tests from the landed diff (the
 * bounded import closure, or worker-gate's graph lane), so an emergency ticket that never touches the red test passes
 * while main stays red. `clearProvenRedLock` is the one post-landing clear of the merge train (merge-batch.mjs, and the
 * red-revert / red fix-forward lanes when their gate child landed but left no verdict): it re-runs the lock's own
 * `failed_tests` and `failed_jobs` (gate checks) on the landed commit through the main-red classifier's base re-runs.
 *   - A test is green on its first passing run, within the BASE_CONFIRM_RUNS runs that confirm a red (the lock is only
 *     stamped at N/N); a kernel / critical suite is red on any failure, as in the classifier. A test or check the
 *     landed commit no longer has cannot fail there.
 *   - Still red, or no verdict (fail closed): the lock stays, one `RED_LOCK_KEPT` line; the landing itself stands.
 *   - The clear is bound to the exact text that was proven: a lock re-stamped during the re-run stays.
 *   - A lock that names no test and no check (an operator hold under the operator's own `--clear-red-lock`) has nothing
 *     to re-run: the waiver alone clears it.
 */
import { isKernelOrCriticalTestFileWithTags } from '../test-tiers.ts'
import { type RedLock, clearOwnedRedLock, readRedLock } from './main-red-lock-ownership.mts'
import { BASE_CONFIRM_RUNS, type RerunOnBase } from './merge-batch-main-red.mts'
import type { RerunChecksOnBase } from './merge-batch-main-red-checks.mts'
import { parseKvLines, parseRedLock } from './merge-train-red-lock.mts'

export interface RedLockProofIo {
  readonly repo: string
  readonly lockFile: string
  readonly rerunOnBase: RerunOnBase
  readonly rerunChecksOnBase: RerunChecksOnBase
  readonly say: (line: string) => void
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
  let pending = files
  const failed = new Set<string>()
  let fault = ''
  for (let i = 0; i < BASE_CONFIRM_RUNS && pending.length; i += 1) {
    const r = await io.rerunOnBase({
      repo: io.repo,
      baseSha: sha,
      files: pending,
      scope: { kind: 'any' },
      ranOn: () => {},
    })
    if (r.kind === 'inconclusive') {
      fault = `${r.fault}: ${r.detail}`
      continue
    }
    pending = pending.filter(f => Object.hasOwn(r.value, f))
    for (const f of pending) failed.add(f)
    if (pending.some(f => isKernelOrCriticalTestFileWithTags(f, io.repo))) break
  }
  if (!pending.length) return { kind: 'green' }
  return pending.some(f => failed.has(f))
    ? { kind: 'still_red', detail: `tests=${pending.join(',')}` }
    : { kind: 'unproven', detail: `tests=${pending.join(',')} ${fault}` }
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
 * Clear the lock `owns` accepts (the waived one) once everything it names passes on the landed `sha`; whether it was
 * cleared. Never throws: main already moved, so a fault here is reported and keeps the lock.
 */
export async function clearProvenRedLock(
  io: RedLockProofIo,
  sha: string,
  owns: (cur: RedLock) => boolean,
): Promise<boolean> {
  const at = `sha=${sha.slice(0, 12)}`
  try {
    const lock = readRedLock(io.lockFile)
    if (!lock || !owns(lock)) return false
    const kept = (reason: string, detail: string) => {
      io.say(
        `RED_LOCK_KEPT lock=${lock.token} ${at} reason=${reason} ${detail} (the landing stands; ` +
          'land the fix, or an operator clears the lock)',
      )
      return false
    }
    const proof = await prove(io, sha, lock)
    if (proof.kind !== 'green') return kept(proof.kind, proof.detail)
    const cleared = clearOwnedRedLock(io.lockFile, cur => owns(cur) && cur.text === lock.text)
    if (!cleared) return kept('lock_changed', 'it was re-stamped or removed during the re-run')
    io.say(`RED_LOCK_CLEARED lock=${lock.token} ${at}`)
    return true
  } catch (err) {
    io.say(`RED_LOCK_KEPT ${at} reason=fault ${(err as Error)?.message ?? String(err)}`)
    return false
  }
}
