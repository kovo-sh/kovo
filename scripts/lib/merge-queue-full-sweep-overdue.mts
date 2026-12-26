/**
 * `merge-queue-daemon.mjs --status` FULL_SWEEP_OVERDUE line (pmr-ef5296c3a3e7): landings only ledger their owed
 * post-merge full sweep (`scheduled` rows in `<gate state>/post-merge-full-sweep.jsonl`); a completed GitHub Verify run
 * on main settles it (ci-heal-sweep-settle.mts, in the ci-auto-heal poll), as does the local hourly sweep while its
 * timer is installed. A stopped workflow, an unreadable GitHub or a dead poll would leave owed sweeps uncovered with no
 * signal, so status reports the oldest still-owed row once it is older than FULL_SWEEP_OVERDUE_MS. The obligation is read
 * through post-merge-full-sweep.mts `landedOwedFullSweeps` (owed rows reachable from their base; a --push tip origin
 * rejected never landed, so it owes nothing); a ledger / git fault is reported as FULL_SWEEP_STATUS_UNREADABLE,
 * never as "nothing owed".
 *
 * Consult latch: `syncConsultLatch` makes the gate unit cache consult latch follow the current sweep state. Overdue,
 * unreadable and a red newest covering run latch it off (fail closed, typed reason); only a green newest covering run
 * with nothing overdue closes a sweep-state latch again (a regression latch stays for the operator). On time without a
 * covering run changes nothing. It runs on `--status` and, via `withFullSweepLatchSync`, before every consume cycle
 * of the daemon, so the latch is current whenever a dispatched gate could consult.
 *
 * Per-cycle cost: the owed read (a `rev-list` walk over every covering head) is a pure function of the ledger bytes,
 * and the landed filter of the owed rows' base heads, so the daemon wrapper memoizes them (and the covering verdict) on the ledger file stamp
 * (inode, size, mtime, ctime) and the owed bases' head shas (one `for-each-ref`). A steady ledger and base cost one
 * `stat` and at most one `for-each-ref` per cycle; the age verdict is still recomputed against the clock every cycle.
 */
import { spawnSync } from 'node:child_process'
import { statSync } from 'node:fs'
import { latchConsult, releaseSweepStateLatch } from './gate-unit-cache-latch.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { assertNever } from './merge-infra-verdict.mts'
import {
  landedOf,
  landedOwedFullSweeps,
  owedFullSweeps,
  type ScheduledSweep,
} from './post-merge-full-sweep.mts'
import {
  readSweepLedger,
  type SweepBackstop,
  sweepBackstop,
  sweepLedgerPath,
} from './post-merge-full-sweep-ledger.mts'

/** An owed sweep older than this means no completed GitHub Verify run covered the landing in time. */
const FULL_SWEEP_OVERDUE_MS = 90 * 60_000

export type FullSweepOverdue =
  /** Nothing overdue; `backstop`: what the newest covering runs said. */
  | { readonly kind: 'on_time'; readonly backstop: SweepBackstop }
  | {
      readonly kind: 'overdue'
      readonly sha: string
      readonly scheduledAt: string
      readonly ageMinutes: number
    }
  | {
      readonly kind: 'unreadable'
      /** `ledger`: the ledger / git read threw; `row_undated`: a scheduled row has no valid `at`. */
      readonly fault: 'ledger' | 'row_undated'
      readonly detail: string
    }

export function readFullSweepOverdue(
  repo: string,
  stateDir: string,
  nowMs: number,
): FullSweepOverdue {
  return overdueOf(
    () => ({
      landed: landedOwedFullSweeps(repo, stateDir),
      backstop: sweepBackstop(repo, readSweepLedger(repo, stateDir)),
    }),
    nowMs,
  )
}

type SweepState = {
  readonly landed: readonly ScheduledSweep[]
  readonly backstop: SweepBackstop
}

function overdueOf(read: () => SweepState, nowMs: number): FullSweepOverdue {
  let state: SweepState
  try {
    state = read()
  } catch (err) {
    return { kind: 'unreadable', fault: 'ledger', detail: (err as Error)?.message ?? String(err) }
  }
  const dated = state.landed.map(r => ({ row: r, ms: Date.parse(r.at) }))
  const undated = dated.find(d => Number.isNaN(d.ms))
  if (undated)
    return {
      kind: 'unreadable',
      fault: 'row_undated',
      detail: `scheduled row ${undated.row.sha} has no valid \`at\``,
    }
  const oldest = dated.reduce<(typeof dated)[number] | null>(
    (a, d) => (a && a.ms <= d.ms ? a : d),
    null,
  )
  if (!oldest || nowMs - oldest.ms <= FULL_SWEEP_OVERDUE_MS)
    return { kind: 'on_time', backstop: state.backstop }
  return {
    kind: 'overdue',
    sha: oldest.row.sha,
    scheduledAt: oldest.row.at,
    ageMinutes: Math.floor((nowMs - oldest.ms) / 60_000),
  }
}

/**
 * Make the gate unit cache consult latch follow the sweep state: overdue (its falsifier stopped running) or unreadable
 * (cannot tell) latches it off, and so does a red newest covering run; only a green one closes a sweep-state latch.
 * Never throws.
 */
export function syncConsultLatch(
  s: FullSweepOverdue,
  env: NodeJS.ProcessEnv,
  log: (line: string) => void,
): void {
  switch (s.kind) {
    case 'on_time':
      return syncOnTime(s.backstop, env, log)
    case 'overdue':
      return latchConsult(env, { reason: 'full_sweep_overdue', sha: s.sha }, log)
    case 'unreadable':
      return latchConsult(env, { reason: 'full_sweep_unreadable', sha: 'unknown' }, log)
    default:
      return assertNever(s)
  }
}

function syncOnTime(
  b: SweepBackstop,
  env: NodeJS.ProcessEnv,
  log: (line: string) => void,
): void {
  switch (b.kind) {
    case 'green':
      return releaseSweepStateLatch(env, log)
    case 'red':
      return latchConsult(env, { reason: 'full_sweep_github_red', sha: b.sha }, log)
    case 'none':
      return
    default:
      return assertNever(b)
  }
}

/** Wrap a daemon consume cycle so the consult latch is synced to the current sweep state before each cycle runs. */
export function withFullSweepLatchSync<A extends unknown[], R>(
  runCycle: (...args: A) => Promise<R>,
  o: {
    readonly repo: string
    readonly stateDir: string
    readonly env: NodeJS.ProcessEnv
    readonly log: (line: string) => void
  },
): (...args: A) => Promise<R> {
  const read = memoSweepState(o.repo, o.stateDir)
  return (...args: A) => {
    const s = overdueOf(read, Date.now())
    const line = fullSweepOverdueLine(s)
    if (line) o.log(line.trim())
    syncConsultLatch(s, o.env, o.log)
    return runCycle(...args)
  }
}

/** The ledger file's identity + content stamp; `absent` when there is no ledger. Any other stat fault throws. */
function ledgerStamp(stateDir: string): string {
  try {
    const st = statSync(sweepLedgerPath(stateDir), { bigint: true })
    return `${st.ino}:${st.size}:${st.mtimeNs}:${st.ctimeNs}`
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return 'absent'
    throw err
  }
}

/** `<sha> <ref>` for the local and origin head of every base the owed rows name, in one `for-each-ref`. */
function baseHeadsStamp(repo: string, owed: readonly ScheduledSweep[]): string {
  const bases = [...new Set(owed.map(r => r.base))].sort()
  if (!bases.length) return ''
  const r = spawnSync(
    'git',
    [
      'for-each-ref',
      '--format=%(objectname) %(refname)',
      ...bases.flatMap(b => [`refs/heads/${b}`, `refs/remotes/origin/${b}`]),
    ],
    { cwd: repo, encoding: 'utf8', env: ensureKovoTmpEnv({ ...process.env }) },
  )
  if (r.error || r.status !== 0)
    throw new Error(
      `for-each-ref: ${r.error?.message ?? `exit ${r.status} ${r.signal ?? ''}`} ${(r.stderr || '').trim()}`,
    )
  return r.stdout
}

type SweepStateMemo = SweepState & {
  readonly ledger: string
  readonly owed: readonly ScheduledSweep[]
  readonly heads: string
}

/**
 * The sweep state, memoized for one daemon: the owed rows and the covering verdict are reused while the ledger stamp holds, the landed
 * filter while the owed bases' heads hold too. Stamps are taken before the reads they key, so a write racing a read
 * only ever forces a recompute next cycle. A fault throws and leaves the memo as it was.
 */
function memoSweepState(repo: string, stateDir: string): () => SweepState {
  let memo: SweepStateMemo | null = null
  return () => {
    const ledger = ledgerStamp(stateDir)
    const sameLedger = memo?.ledger === ledger
    const owed = memo && sameLedger ? memo.owed : owedFullSweeps(repo, stateDir)
    const heads = baseHeadsStamp(repo, owed)
    const landed = memo && sameLedger && memo.heads === heads ? memo.landed : landedOf(repo, owed)
    const backstop =
      memo && sameLedger ? memo.backstop : sweepBackstop(repo, readSweepLedger(repo, stateDir))
    memo = { ledger, owed, heads, landed, backstop }
    return memo
  }
}

export function fullSweepOverdueLine(s: FullSweepOverdue): string | null {
  switch (s.kind) {
    case 'on_time':
      return null
    case 'overdue':
      return (
        `  FULL_SWEEP_OVERDUE sha=${s.sha} scheduled_at=${s.scheduledAt} age_min=${s.ageMinutes} ` +
        '(no completed GitHub Verify run on main covers this landing; check `gh run list --workflow verify.yml ' +
        '--branch main` and the ci-auto-heal tick that records it)'
      )
    case 'unreadable':
      return (
        `  FULL_SWEEP_STATUS_UNREADABLE fault=${s.fault} detail=${JSON.stringify(s.detail)} ` +
        '(gate unit cache consult latched off until the ledger reads and a green run covers main)'
      )
    default:
      return assertNever(s)
  }
}
