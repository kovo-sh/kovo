/**
 * Flaky fix-worker ownership: the shared single-owner pid claim (pid-claim.mts, the primitive behind the post-merge
 * P0 dispatcher and ci-auto-heal) at `<state>/flaky-dispatch/<stream>.pid`, plus recurrence ranking.
 *
 * An owner is live while its claim holder pid is alive. Ledger owners from before claim files existed have no claim
 * file, so their `flaky_dispatched` pid is checked instead. An owner is also live while `agents/<stream>` has
 * commits past the merge-batch base tip (the worker made progress; its branch is waiting for the train). A dead
 * owner with no branch commits is reclaimable: the next dispatch takes over its claim (pid-claim reclaims it
 * atomically, so two reclaimers can never both win).
 */
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { type FlakyRow, type FlakyTestRow, foldFlakyLedger } from './flaky-test-ledger.mts'
import { type IsAlive, type PidLockPaths, acquirePidLock, readPidLockHolder } from './pid-claim.mts'

export interface FlakyOwnerCtx {
  readonly repo: string
  readonly stateDir: string
  /** merge-batch base tip: commits on `agents/<stream>` not reachable from it are owner progress. */
  readonly baseSha: string
}

export const flakyClaimPaths = (stateDir: string, stream: string): PidLockPaths => ({
  stateDir: join(stateDir, 'flaky-dispatch'),
  pidFile: join(stateDir, 'flaky-dispatch', `${stream}.pid`),
})

function branchProgressed(ctx: FlakyOwnerCtx, stream: string): boolean {
  const r = spawnSync(
    'git',
    ['rev-list', '--count', `${ctx.baseSha}..refs/heads/agents/${stream}`],
    { cwd: ctx.repo, encoding: 'utf8' },
  )
  return r.status === 0 && Number(r.stdout.trim()) > 0
}

const validPid = (pid: number): boolean => Number.isInteger(pid) && pid > 0

/** Whether the recorded owner still owns its test (live claim / ledger pid, or branch progress). */
export function flakyOwnerLive(
  ctx: FlakyOwnerCtx,
  owner: { readonly stream: string; readonly pid: number },
  isAlive: IsAlive,
): boolean {
  const holder = readPidLockHolder(flakyClaimPaths(ctx.stateDir, owner.stream).pidFile)
  const pid = validPid(holder) ? holder : owner.pid
  return (validPid(pid) && isAlive(pid)) || branchProgressed(ctx, owner.stream)
}

export type FlakyClaim =
  | { readonly kind: 'claimed' }
  | { readonly kind: 'held'; readonly holder: number }

/** Claim `stream` for this process; a dead holder without branch progress is reclaimed. */
export function claimFlakyStream(ctx: FlakyOwnerCtx, stream: string, isAlive: IsAlive): FlakyClaim {
  const paths = flakyClaimPaths(ctx.stateDir, stream)
  const alive: IsAlive = pid => isAlive(pid) || branchProgressed(ctx, stream)
  return acquirePidLock(paths, { pid: process.pid, isAlive: alive })
    ? { kind: 'claimed' }
    : { kind: 'held', holder: readPidLockHolder(paths.pidFile) }
}

/**
 * Rank dispatch candidates by recurrence: distinct base SHAs among the test's flaky_test rows since its latest
 * landed fix (descending), then the newest flaky row first, then test path (stable output).
 */
export function rankFlakyCandidates<C extends { readonly row: FlakyTestRow }>(
  rows: readonly FlakyRow[],
  candidates: readonly C[],
): Array<C & { readonly distinctShas: number }> {
  const folded = foldFlakyLedger(rows)
  const stats = new Map<string, { shas: Set<string>; newest: string }>()
  for (const r of rows) {
    if (r.kind !== 'flaky_test' || r.ts <= (folded.get(r.test)?.fixLanded?.ts ?? '')) continue
    const s = stats.get(r.test) ?? { shas: new Set<string>(), newest: '' }
    s.shas.add(r.baseSha)
    if (r.ts > s.newest) s.newest = r.ts
    stats.set(r.test, s)
  }
  const keyed = candidates.map(c => {
    const s = stats.get(c.row.test)
    return { ...c, distinctShas: s?.shas.size ?? 0, newest: s?.newest ?? c.row.ts }
  })
  keyed.sort(
    (a, b) =>
      b.distinctShas - a.distinctShas ||
      b.newest.localeCompare(a.newest) ||
      a.row.test.localeCompare(b.row.test),
  )
  return keyed.map(({ newest: _newest, ...c }) => c as C & { readonly distinctShas: number })
}
