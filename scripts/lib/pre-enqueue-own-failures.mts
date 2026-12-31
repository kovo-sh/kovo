/** Which failing files of a pre-enqueue check are the branch's own, not a red main's (pre-enqueue-deferral.mts). */
import { join } from 'node:path'
import { readRedLock } from './main-red-lock-ownership.mts'
import { namedReds, parseRedLock } from './merge-train-red-lock.mts'

/**
 * The failing test files of a `fast-test` FAIL that are the branch's own: all of them while main is green, else those the
 * held main-red.lock does not name. A lock that names no test (or cannot be read) may own every one of them, the rule
 * the auto-repair hold applies too (kovo-dispatch-red-main.mts `attributeLockedBounce`).
 */
export function ownFailedTests(
  queueDir: string,
  verdict: { readonly reason: string; readonly failedFiles: readonly string[] },
): readonly string[] {
  if (verdict.reason !== 'fast-test') return []
  const file = join(queueDir, 'main-red.lock')
  let onMain: readonly string[]
  try {
    const lock = readRedLock(file)
    if (lock === null) return verdict.failedFiles
    onMain = namedReds(parseRedLock(lock.text)).tests
  } catch (err) {
    process.stderr.write(
      `merge-train-queue: RED_LOCK_UNREADABLE lock=${file} error=${(err as Error).message} (held, naming no test)\n`,
    )
    onMain = []
  }
  return onMain.length > 0 ? verdict.failedFiles.filter(f => !onMain.includes(f)) : []
}
