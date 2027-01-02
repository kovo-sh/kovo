/**
 * merge-batch's view of `main-red.lock` (scripts/merge-batch.mjs step 1): the lock snapshot a --clear-red-lock waiver is
 * bound to, the waiver in force at any moment, the BLOCKED_RED_MAIN rows, and the two refusals before anything gates.
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { readRedLock } from './main-red-lock-ownership.mts'
import type { RedLockSnapshot } from './merge-batch-landing.mts'
import type { BatchOpts, Member, RunState, RunSummary, SetRow } from './merge-batch-run-state.mts'
import { describeRedLock } from './merge-train-red-lock.mts'

/** Snapshot of an existing red lock (inode + exact content), or null when absent / unreadable. */
export function snapshotRedLock(lockFile: string): RedLockSnapshot | null {
  try {
    const st = statSync(lockFile, { bigint: true })
    return { ino: st.ino.toString(), content: readFileSync(lockFile, 'utf8') }
  } catch {
    return null
  }
}

/** BH20-02: a --clear-red-lock waiver covers ONLY the exact lock observed at preflight; a new/rewritten lock is not waived. */
export function isWaivedRedLock(lockFile: string, waived: RedLockSnapshot | null): boolean {
  if (!waived) return false
  const cur = snapshotRedLock(lockFile)
  return !!cur && cur.ino === waived.ino && cur.content === waived.content
}

export function createRedWaiver(d: {
  readonly state: RunState
  readonly opts: BatchOpts
  readonly lockFile: string
  readonly set: SetRow
  readonly summary: () => RunSummary
}) {
  const { state, opts, lockFile, set, summary } = d
  const redWhy = () => describeRedLock(lockFile) // reason + structured failed_jobs / failed_tests
  const blockRed = (group: readonly Member[], ctx: string) => {
    const note = `${ctx} (${redWhy()}); ${opts.base} not moved — fix base and re-run with --clear-red-lock`
    for (const b of group) set(b.name, 'BLOCKED_RED_MAIN', b.sha, note)
  }
  // BH20-02: --clear-red-lock waives only this exact snapshot (null when no lock existed: any later lock blocks).
  const waivedRedLock = opts.clearRedLock ? snapshotRedLock(lockFile) : null
  // --clear-red-lock-if: the caller (red-revert) validated one lock id (main-red-lock-ownership.mts): a same-writer
  // rewrite keeps the id and stays waived; any other / no lock is never waived.
  const seenId = opts.clearRedLockIf ? (readRedLock(lockFile)?.token ?? null) : null
  /** The waiver in force now: the preflight snapshot, or the on-disk lock while it still carries the validated id. */
  const waiverNow = () => {
    if (!opts.clearRedLockIf) return waivedRedLock
    const cur = readRedLock(lockFile)
    return cur && cur.token === opts.clearRedLockIf ? { ino: cur.ino, content: cur.text } : null
  }
  /** The run's summary when main's red lock refuses it before anything gates, else null. */
  const refuseEarly = () => {
    if (opts.clearRedLockIf && seenId !== opts.clearRedLockIf) {
      const lock = seenId
        ? `foreign main-red.lock id=${seenId.slice(0, 12)} (${redWhy()})`
        : 'no main-red.lock'
      const note =
        `--clear-red-lock-if ${opts.clearRedLockIf.slice(0, 12)}: ${lock} is not the validated lock; ` +
        `lock kept, ${opts.base} not moved`
      for (const n of state.order) set(n, 'BLOCKED_RED_MAIN', '', note)
      return summary()
    }
    if (existsSync(lockFile) && !opts.clearRedLock && !opts.clearRedLockIf) {
      const why = redWhy()
      for (const n of state.order)
        set(
          n,
          'BLOCKED_RED_MAIN',
          '',
          `main is locked red (${why}); fix base and re-run with --clear-red-lock`,
        )
      return summary()
    }
    return null
  }
  return { blockRed, waivedRedLock, waiverNow, refuseEarly }
}
