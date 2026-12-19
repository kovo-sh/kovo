/**
 * `merge-queue-daemon.mjs --status` FULL_SWEEP_OVERDUE line (pmr-ef5296c3a3e7): landings only ledger their owed
 * post-merge full sweep (`scheduled` rows in `<gate state>/post-merge-full-sweep.jsonl`); the hourly
 * `kovo-merge-hourly-sweep.timer` (scripts/install-merge-hourly-sweep-timer.sh) runs it. A lost / never-installed
 * timer would leave owed sweeps unrun with no signal, so status reports the oldest still-owed row once it is older
 * than FULL_SWEEP_OVERDUE_MS (one missed hourly tick + its 60s jitter + a sweep's wall clock). The obligation is read
 * through post-merge-full-sweep.mts `landedOwedFullSweeps` (owed rows reachable from their base; a --push tip origin
 * rejected never landed, so it owes nothing); a ledger / git fault is reported as FULL_SWEEP_STATUS_UNREADABLE,
 * never as "nothing owed".
 *
 * Consult latch: `syncConsultLatch` makes the gate unit cache consult latch follow the current sweep state. Overdue
 * and unreadable latch it off (fail closed, typed reason); on time closes a sweep-state latch again (a regression
 * latch stays for the operator). It runs on `--status` and, via `withFullSweepLatchSync`, before every consume cycle
 * of the daemon, so the latch is current whenever a dispatched gate could consult. The sweep itself stays hourly.
 */
import { latchConsult, releaseSweepStateLatch } from './gate-unit-cache-latch.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { landedOwedFullSweeps } from './post-merge-full-sweep.mts'

/** An owed sweep older than this means the hourly timer missed a tick (60 min cadence + jitter + sweep runtime). */
const FULL_SWEEP_OVERDUE_MS = 90 * 60_000

export type FullSweepOverdue =
  | { readonly kind: 'on_time' }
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
  let owed: ReturnType<typeof landedOwedFullSweeps>
  try {
    owed = landedOwedFullSweeps(repo, stateDir)
  } catch (err) {
    return { kind: 'unreadable', fault: 'ledger', detail: (err as Error)?.message ?? String(err) }
  }
  const dated = owed.map(r => ({ row: r, ms: Date.parse(r.at) }))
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
  if (!oldest || nowMs - oldest.ms <= FULL_SWEEP_OVERDUE_MS) return { kind: 'on_time' }
  return {
    kind: 'overdue',
    sha: oldest.row.sha,
    scheduledAt: oldest.row.at,
    ageMinutes: Math.floor((nowMs - oldest.ms) / 60_000),
  }
}

/**
 * Make the gate unit cache consult latch follow the sweep state: overdue (its falsifier stopped running) or unreadable
 * (cannot tell) latches it off; on time closes a sweep-state latch. Never throws.
 */
export function syncConsultLatch(
  s: FullSweepOverdue,
  env: NodeJS.ProcessEnv,
  log: (line: string) => void,
): void {
  switch (s.kind) {
    case 'on_time':
      return releaseSweepStateLatch(env, log)
    case 'overdue':
      return latchConsult(env, { reason: 'full_sweep_overdue', sha: s.sha }, log)
    case 'unreadable':
      return latchConsult(env, { reason: 'full_sweep_unreadable', sha: 'unknown' }, log)
    default:
      return assertNever(s)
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
  return (...args: A) => {
    const s = readFullSweepOverdue(o.repo, o.stateDir, Date.now())
    const line = fullSweepOverdueLine(s)
    if (line) o.log(line.trim())
    syncConsultLatch(s, o.env, o.log)
    return runCycle(...args)
  }
}

export function fullSweepOverdueLine(s: FullSweepOverdue): string | null {
  switch (s.kind) {
    case 'on_time':
      return null
    case 'overdue':
      return (
        `  FULL_SWEEP_OVERDUE sha=${s.sha} scheduled_at=${s.scheduledAt} age_min=${s.ageMinutes} ` +
        '(hourly kovo-merge-hourly-sweep.timer missed; check `systemctl --user status ' +
        'kovo-merge-hourly-sweep.timer` or run scripts/install-merge-hourly-sweep-timer.sh)'
      )
    case 'unreadable':
      return (
        `  FULL_SWEEP_STATUS_UNREADABLE fault=${s.fault} detail=${JSON.stringify(s.detail)} ` +
        '(gate unit cache consult latched off until the ledger reads on time)'
      )
    default:
      return assertNever(s)
  }
}
