/**
 * The queued recheck's group pre-check ledger (merge-train-queued-recheck.mts, merge-train-claim-typecheck.mts): one
 * `GROUP_PRECHECK clean|ejected|kept|unplaced ...` line per recheck of the group typecheck, also appended to the
 * queue's `group-precheck.jsonl` ledger; merge-queue-daemon `--status` reports its UNPLACED ticket counts per hour.
 * The static registry is not run here: the batch gate runs it on the merged tree.
 */
import {
  appendFileSync,
  closeSync,
  existsSync,
  fstatSync,
  openSync,
  readSync,
  statSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { assertNever } from './merge-infra-verdict.mts'
import type { SettledTypecheck, TypecheckGroup } from './merge-train-claim-typecheck.mts'

// --- GROUP_PRECHECK telemetry + ledger ----------------------------------------------------------------------------

type PrecheckOutcome = 'clean' | 'ejected' | 'kept' | 'unplaced'
/** One recheck's group pre-check outcome (a `group-precheck.jsonl` row). */
export interface GroupPrecheckRow {
  readonly at: string
  readonly outcome: PrecheckOutcome
  readonly members: number
  readonly owners: readonly string[]
  readonly checks: 'tsc'
  readonly secs: number | null
  /** `QUEUED_RECHECK UNPLACED` tickets of this recheck. */
  readonly unplaced: number
}

/** The row of one recheck: an unplaced batch, else the settled check's outcome (`none` / `error` stay `kept`). Pure. */
export function groupPrecheckRow(o: {
  readonly at: string
  readonly unplacedBatch: boolean
  readonly unplaced: number
  readonly group: TypecheckGroup | null
  readonly tc: SettledTypecheck
  readonly checks: 'tsc'
}): GroupPrecheckRow {
  const outcome = (): PrecheckOutcome => {
    if (o.unplacedBatch) return 'unplaced'
    switch (o.tc.kind) {
      case 'pass':
        return 'clean'
      case 'eject':
        return 'ejected'
      case 'kept':
      case 'none':
      case 'error':
        return 'kept'
      default:
        return assertNever(o.tc)
    }
  }
  const ids = o.tc.kind === 'eject' ? o.tc.ejected : new Map<string, string>()
  const owners = (o.group?.members ?? []).filter(m => ids.has(m.id)).map(m => m.branch)
  const secs = 'secs' in o.tc ? o.tc.secs : null
  const members = o.group?.members.length ?? 0
  return {
    at: o.at,
    outcome: outcome(),
    members,
    owners,
    checks: o.checks,
    secs,
    unplaced: o.unplaced,
  }
}

/** `GROUP_PRECHECK <outcome> members=<n> owners=<branches|-> checks=tsc secs=<n|->`. Pure. */
export function formatGroupPrecheck(r: GroupPrecheckRow): string {
  const owners = r.owners.length ? r.owners.join(',') : '-'
  return `GROUP_PRECHECK ${r.outcome} members=${r.members} owners=${owners} checks=${r.checks} secs=${r.secs ?? '-'}`
}

/** The ledger beside the queue file it rechecks. */
const ledgerPath = (queueFile: string) => join(dirname(queueFile), 'group-precheck.jsonl')

/** Whether `file` exists and its last byte is not `\n` (a torn append left a partial row). */
function endsTorn(file: string): boolean {
  const size = existsSync(file) ? statSync(file).size : 0
  if (!size) return false
  const fd = openSync(file, 'r')
  try {
    const last = Buffer.alloc(1)
    readSync(fd, last, 0, 1, size - 1)
    return last[0] !== 0x0a
  } finally {
    closeSync(fd)
  }
}

/** Append one row to the queue's group pre-check ledger, on its own line even after a torn trailing row. */
export function recordGroupPrecheck(queueFile: string, row: GroupPrecheckRow): void {
  const file = ledgerPath(queueFile)
  appendFileSync(file, `${endsTorn(file) ? '\n' : ''}${JSON.stringify(row)}\n`)
}

/** `--status` view of the ledger over `[sinceMs, nowMs]`: UNPLACED tickets per UTC hour and outcome counts. */
export interface GroupPrecheckStatus {
  readonly unplacedPerHour: ReadonlyArray<{ readonly hour: string; readonly unplaced: number }>
  readonly outcomes: Readonly<Record<PrecheckOutcome, number>>
  readonly malformed: number
  /** Ledger bytes before the read tail when the tail does not reach back to `sinceMs` (0 = the window is whole). */
  readonly truncatedBytes: number
}

/** `--status` reads only the ledger's tail (the ledger is append-only and grows without bound): one day of rechecks. */
const GROUP_PRECHECK_TAIL_BYTES = 256 * 1024

/** The ledger's last GROUP_PRECHECK_TAIL_BYTES as text, minus a partial first line; `skipped` = the bytes before it. */
function readLedgerTail(file: string): { readonly text: string; readonly skipped: number } {
  if (!existsSync(file)) return { text: '', skipped: 0 }
  const fd = openSync(file, 'r')
  try {
    const size = fstatSync(fd).size
    const start = Math.max(0, size - GROUP_PRECHECK_TAIL_BYTES)
    const buf = Buffer.alloc(size - start)
    readSync(fd, buf, 0, buf.length, start)
    if (start === 0) return { text: buf.toString('utf8'), skipped: 0 }
    const nl = buf.indexOf(0x0a) // the tail starts mid-row: drop it (cut on a byte, never mid UTF-8 char)
    return nl < 0
      ? { text: '', skipped: size }
      : { text: buf.toString('utf8', nl + 1), skipped: start + nl + 1 }
  } finally {
    closeSync(fd)
  }
}

/**
 * Read the tail of the queue's ledger (absent = no recheck yet); an unreadable row is counted as `malformed`, never
 * dropped silently. A tail whose rows all fall at or after `sinceMs` may have cut the window: `truncatedBytes`.
 */
export function readGroupPrecheckStatus(
  queueFile: string,
  sinceMs: number,
  nowMs: number,
): GroupPrecheckStatus {
  const outcomes: Record<PrecheckOutcome, number> = { clean: 0, ejected: 0, kept: 0, unplaced: 0 }
  const perHour = new Map<string, number>()
  let malformed = 0
  let beforeWindow = false
  const { text, skipped } = readLedgerTail(ledgerPath(queueFile))
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    let row: Partial<GroupPrecheckRow>
    try {
      row = JSON.parse(line) as Partial<GroupPrecheckRow>
    } catch {
      malformed++ // counted and reported on the status line
      continue
    }
    const at = Date.parse(String(row.at))
    if (!Number.isFinite(at) || !row.outcome || !(row.outcome in outcomes)) {
      malformed++
      continue
    }
    beforeWindow ||= at < sinceMs
    if (at < sinceMs || at > nowMs) continue
    outcomes[row.outcome]++
    const hour = new Date(at).toISOString().slice(0, 13)
    perHour.set(hour, (perHour.get(hour) ?? 0) + (Number(row.unplaced) || 0))
  }
  const unplacedPerHour = [...perHour].sort().map(([hour, unplaced]) => ({ hour, unplaced }))
  return { unplacedPerHour, outcomes, malformed, truncatedBytes: beforeWindow ? 0 : skipped }
}

/** `  group_precheck_24h:  unplaced/h <hour>=<n>,... outcomes clean=<n> ejected=<n> kept=<n> unplaced=<n>`. Pure. */
export function groupPrecheckStatusLine(s: GroupPrecheckStatus): string {
  const hours = s.unplacedPerHour.map(h => `${h.hour}=${h.unplaced}`).join(',') || '-'
  const outcomes = Object.entries(s.outcomes)
    .map(([k, n]) => `${k}=${n}`)
    .join(' ')
  const bad = s.malformed ? ` malformed=${s.malformed}` : ''
  const cut = s.truncatedBytes ? ` window_truncated_bytes=${s.truncatedBytes}` : ''
  return `  group_precheck_24h:  unplaced/h ${hours} outcomes ${outcomes}${bad}${cut}`
}
