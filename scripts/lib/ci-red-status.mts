/**
 * GitHub red never locks main (12-18 policy): ci-auto-heal logs a red verify.yml run as ONE `ci_red_no_lock` row in
 * `ci-heal-log.jsonl` (the heal dispatch / escalation keep running) and a legacy CI-sourced lock it retires as
 * `ci_lock_retired_policy`. `merge-queue-daemon.mjs --status` reads the newest of each here, so a GitHub-only red is
 * an alert with an owner, never a silent freeze.
 */
import { closeSync, fstatSync, openSync, readSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoStatePath } from './kovo-state-dir.mts'

/** ci-auto-heal's structured event ledger, in the `ciHeal` state dir. */
export const CI_HEAL_LOG_FILE = 'ci-heal-log.jsonl'
/** One red verify.yml run attempt that wrote no main-red.lock (heal / escalation continue). */
export const CI_RED_NO_LOCK_EVENT = 'ci_red_no_lock'
/** A legacy `source=ci_check|ci_auto_heal` lock retired by the no-lock policy. */
export const CI_LOCK_RETIRED_POLICY_EVENT = 'ci_lock_retired_policy'
/** A red run attempt whose `--log-failed` read was incomplete: no flake verdict, the real-failure path runs. */
export const CI_LOG_UNREADABLE_EVENT = 'ci_log_unreadable'
/** The heal loop stopped on a red lock (lock gate before an attempt, or merge-stream BLOCKED_RED_MAIN). */
export const HEAL_STOPPED_RED_LOCK_EVENT = 'heal_stopped_red_lock'
/** Physical read ceiling for the append-only ledger's tail (`truncated` reports a cut). */
export const CI_HEAL_LOG_TAIL_BYTES = 1024 * 1024

export interface CiRedRow {
  readonly at: string
  readonly runId: string | null
  readonly headSha: string | null
  readonly reason: string | null
}
export interface CiLockRetiredRow {
  readonly at: string
  readonly lockToken: string
  readonly lockSource: string
}
export interface CiLogUnreadableRow {
  readonly at: string
  readonly runId: string | null
  readonly runAttempt: number | null
  readonly reason: string | null
}
export interface HealStoppedRedLockRow {
  readonly at: string
  readonly runId: string | null
  /** The attempt that was not dispatched (lock_gate) or whose landing was refused (merge_blocked_red_main). */
  readonly attempt: number | 'owned' | null
  readonly stage: string | null
  readonly lockToken: string | null
}
export interface CiRedStatus {
  readonly lastRedNoLock: CiRedRow | null
  readonly lastHealStoppedRedLock: HealStoppedRedLockRow | null
  readonly lastLogUnreadable: CiLogUnreadableRow | null
  readonly lastLockRetired: CiLockRetiredRow | null
  /** The ledger was larger than CI_HEAL_LOG_TAIL_BYTES: only its tail was read. */
  readonly truncated: boolean
  readonly unparsable: number
}

const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null)

function readTail(file: string): { text: string; truncated: boolean } | null {
  let fd: number
  try {
    fd = openSync(file, 'r')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null
    throw err
  }
  try {
    const size = fstatSync(fd).size
    const len = Math.min(size, CI_HEAL_LOG_TAIL_BYTES)
    const buf = Buffer.alloc(len)
    readSync(fd, buf, 0, len, size - len)
    const text = buf.toString('utf8')
    // A cut tail starts mid-row: drop the partial first line.
    return size > len
      ? { text: text.slice(text.indexOf('\n') + 1), truncated: true }
      : { text, truncated: false }
  } finally {
    closeSync(fd)
  }
}

/** Newest `ci_red_no_lock` / `ci_log_unreadable` / `ci_lock_retired_policy` rows of the ci-heal ledger at `logFile`. */
export function readCiRedStatus(logFile: string): CiRedStatus {
  const tail = readTail(logFile)
  let lastRedNoLock: CiRedRow | null = null
  let lastLockRetired: CiLockRetiredRow | null = null
  let lastLogUnreadable: CiLogUnreadableRow | null = null
  let lastHealStoppedRedLock: HealStoppedRedLockRow | null = null
  let unparsable = 0
  for (const line of (tail?.text ?? '').split('\n')) {
    if (line.trim() === '') continue
    let row: Record<string, unknown>
    try {
      row = JSON.parse(line) as Record<string, unknown>
    } catch {
      unparsable += 1
      continue
    }
    const at = str(row.at) ?? ''
    if (row.type === CI_RED_NO_LOCK_EVENT)
      lastRedNoLock = {
        at,
        runId: str(row.runId),
        headSha: str(row.headSha),
        reason: str(row.reason),
      }
    else if (row.type === CI_LOG_UNREADABLE_EVENT)
      lastLogUnreadable = {
        at,
        runId: str(row.runId),
        runAttempt: typeof row.runAttempt === 'number' ? row.runAttempt : null,
        reason: str(row.reason),
      }
    else if (row.type === HEAL_STOPPED_RED_LOCK_EVENT)
      lastHealStoppedRedLock = {
        at,
        runId: str(row.runId),
        attempt: typeof row.attempt === 'number' || row.attempt === 'owned' ? row.attempt : null,
        stage: str(row.stage),
        lockToken: str(row.lockToken),
      }
    else if (row.type === CI_LOCK_RETIRED_POLICY_EVENT)
      lastLockRetired = {
        at,
        lockToken: str(row.lockToken) ?? '',
        lockSource: str(row.lockSource) ?? '',
      }
  }
  return {
    lastRedNoLock,
    lastHealStoppedRedLock,
    lastLogUnreadable,
    lastLockRetired,
    truncated: tail?.truncated ?? false,
    unparsable,
  }
}

/** `merge-queue-daemon --status` view: the ledger in the caller env's `ciHeal` state dir. */
export function collectCiRedStatus(env: NodeJS.ProcessEnv = process.env): CiRedStatus {
  return readCiRedStatus(join(resolveKovoStatePath('ciHeal', env), CI_HEAL_LOG_FILE))
}

/** Human `--status` lines (none when the ledger holds neither event). */
export function ciRedStatusLines(s: CiRedStatus): string[] {
  const lines: string[] = []
  const r = s.lastRedNoLock
  if (r) {
    const sha = r.headSha ? ` sha=${r.headSha.slice(0, 12)}` : ''
    lines.push(
      `  ci_red_no_lock:      run=${r.runId ?? '?'}${sha} at=${r.at} reason=${r.reason ?? '-'} (main not locked)`,
    )
  }
  const u = s.lastLogUnreadable
  if (u)
    lines.push(
      `  ci_log_unreadable:   run=${u.runId ?? '?'} attempt=${u.runAttempt ?? '?'} at=${u.at} ` +
        `reason=${u.reason ?? '-'} (no flake verdict; healed as a real red)`,
    )
  const h = s.lastHealStoppedRedLock
  if (h)
    lines.push(
      `  heal_stopped_red_lock: run=${h.runId ?? '?'} attempt=${h.attempt ?? '?'} stage=${h.stage ?? '-'} ` +
        `lock=${h.lockToken ?? '-'} at=${h.at} (heal loop stopped; no further attempts)`,
    )
  const l = s.lastLockRetired
  if (l) lines.push(`  ci_lock_retired:     ${l.lockToken} source=${l.lockSource} at=${l.at}`)
  if (lines.length > 0 && (s.truncated || s.unparsable > 0))
    lines.push(`  ci_heal_log:         truncated=${s.truncated} unparsable=${s.unparsable}`)
  return lines
}
