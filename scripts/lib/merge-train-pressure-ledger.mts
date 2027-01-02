/**
 * merge-train-pressure-ledger: the append-only `dispatch-backpressure.jsonl` ledger of merge-train-pressure.mts
 * (row ADTs, torn-tail-safe append, replay) and the landing reconciliation that releases parked runs.
 *
 * Release rule: each unconsumed branch landing releases the best run parked strictly before it (priority, then oldest
 * park). While over target, QUEUE-DRAIN (a) holds back every 5th such landing (a `hold` row: the landing is consumed,
 * nobody is released), so 4 of every 5 landings release a run and the train drains instead of holding level. A landing
 * with nobody parked before it is consumed by nothing and never advances the cycle (no banking).
 */
import {
  appendFileSync,
  closeSync,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
} from 'node:fs'
import { dirname } from 'node:path'
import { type BootIdentity, ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import type { Prediction, QueueWaiting } from './merge-train-queue-wait.mts'
import { TICKET_PRIORITIES, type TicketPriority } from './merge-train-priority.mts'

// QUEUE-DRAIN (a): while over target, release 4 parked runs per 5 landings (the 5th landing drains the queue).
export const QUEUE_DRAIN_RELEASES_PER_CYCLE = 4
export const QUEUE_DRAIN_LANDINGS_PER_CYCLE = 5

export const RUN_MODES = ['implement', 'research', 'review', 'ops'] as const
export type RunMode = (typeof RUN_MODES)[number]

/**
 * NEVER-AGAIN (a): queue-unblocking repair runs the train spawns or waits on; backpressure never parks them.
 * `conflict_repair`: a `--target-branch` / `remerge-*` run; `post_merge_p0`: a `fix-p0-*`
 * fix-forward; `flaky_fix`: a flaky-test fix worker (`fix-flaky-*`).
 */
export const REPAIR_CLASSES = ['conflict_repair', 'post_merge_p0', 'flaky_fix'] as const
export type RepairClass = (typeof REPAIR_CLASSES)[number]
export type ExemptReason =
  | 'read_only_mode'
  | 'operator_critical'
  | 'critical_priority'
  | 'main_red'
  | 'train_tooling'
  /** A held run that may write tests only: a review that proves its bugs (prove-review-job.mts). */
  | 'proof_only'
  | RepairClass
export type ReleaseCause =
  | {
      readonly kind: 'landing'
      readonly sha: string
      readonly branch: string
      readonly mergedAt: string
    }
  | { readonly kind: 'operator' }
export type AdmitWhy =
  | { readonly kind: 'exempt'; readonly reason: ExemptReason }
  | {
      readonly kind: 'under_target'
      readonly prediction: Prediction
      readonly queuedWaitTargetMin: number
    }
  | { readonly kind: 'released'; readonly cause: ReleaseCause }
  | { readonly kind: 'fail_open'; readonly error: string }

export interface ParkRow {
  readonly v: 1
  readonly at: string
  readonly kind: 'park'
  readonly stream: string
  readonly priority: TicketPriority
  readonly mode: RunMode
  readonly ownerPid: number
  /** `ownerPid`'s boot-safe identity (null on a park row written before it: judged by the pid probe alone). */
  readonly owner: BootIdentity | null
  readonly position: number
  /** PRESSURE-FRESH-STATS (a): the live oldest queued wait that parked the run. */
  readonly prediction: QueueWaiting
}
type LandingCause = Extract<ReleaseCause, { kind: 'landing' }>
export type LedgerRow =
  | {
      readonly v: 1
      readonly at: string
      readonly kind: 'admit'
      readonly stream: string
      readonly priority: TicketPriority
      readonly mode: RunMode
      readonly why: AdmitWhy
    }
  | ParkRow
  | {
      readonly v: 1
      readonly at: string
      readonly kind: 'release'
      readonly stream: string
      readonly cause: ReleaseCause
    }
  | {
      // QUEUE-DRAIN: the landing was consumed without a release; `stream` stays parked (it was next in line).
      readonly v: 1
      readonly at: string
      readonly kind: 'hold'
      readonly stream: string
      readonly cause: LandingCause
    }
  | {
      readonly v: 1
      readonly at: string
      readonly kind: 'drop'
      readonly stream: string
      // owner_gone: the parked/released run's dispatcher exited; abandoned: its dispatcher cancelled / timed out.
      // Neither grants a release: the stream's next dispatch is judged afresh under back-pressure.
      readonly reason: 'owner_gone' | 'abandoned'
      readonly ownerPid: number
    }
const ROW_KINDS: readonly LedgerRow['kind'][] = ['admit', 'park', 'release', 'hold', 'drop']
export type ReleaseRow = Extract<LedgerRow, { kind: 'release' }>

// A release is bound to the parked run it freed (`ownerPid`): admission consumes it, and it dies with that run.
type StreamState =
  | { readonly kind: 'parked'; readonly row: ParkRow }
  | {
      readonly kind: 'released'
      readonly cause: ReleaseCause
      readonly ownerPid: number
      readonly owner: BootIdentity | null
    }
export interface LedgerState {
  readonly streams: Map<string, StreamState>
  readonly consumedLandings: Set<string>
  /** Landings consumed by a landing release or a QUEUE-DRAIN hold: the drain cycle's phase. */
  drainCycle: number
  lastRelease: ReleaseRow | null
}

export interface Landing {
  readonly key: string
  readonly sha: string
  readonly branch: string
  readonly mergedAt: string
  readonly mergedAtMs: number
}

export const errCode = (err: unknown): string | undefined => (err as NodeJS.ErrnoException)?.code

// ---------------------------------------------------------------------------------------------
// Read + replay
// ---------------------------------------------------------------------------------------------

export interface LedgerRead {
  readonly rows: readonly LedgerRow[]
  /** 1-based line numbers failing JSON or the row schema (a torn append or a foreign writer); never dropped silently. */
  readonly malformedLines: readonly number[]
}

export function readLedger(file: string): LedgerRead {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    if (errCode(err) === 'ENOENT') return { rows: [], malformedLines: [] }
    throw err
  }
  const rows: LedgerRow[] = []
  const malformedLines: number[] = []
  text.split('\n').forEach((line, i) => {
    if (line.trim() === '') return
    let row: LedgerRow
    try {
      row = JSON.parse(line) as LedgerRow
    } catch {
      malformedLines.push(i + 1) // surfaced by replayLedger (stderr) / status.malformedLedgerLines
      return
    }
    if (row?.v !== 1 || typeof row.stream !== 'string' || !ROW_KINDS.includes(row.kind))
      malformedLines.push(i + 1)
    else rows.push(row)
  })
  return { rows, malformedLines }
}

/** Replays the readable rows; malformed lines are reported on stderr (stdout stays the decision). */
export function replayLedger(file: string): LedgerState {
  const { rows, malformedLines } = readLedger(file)
  if (malformedLines.length > 0)
    process.stderr.write(
      `merge-train-pressure: DISPATCH_BACKPRESSURE_LEDGER_MALFORMED ${file} lines=${malformedLines.join(',')}\n`,
    )
  return replay(rows)
}

export function replay(rows: readonly LedgerRow[]): LedgerState {
  const state: LedgerState = {
    streams: new Map(),
    consumedLandings: new Set(),
    drainCycle: 0,
    lastRelease: null,
  }
  for (const r of rows) applyRow(state, r)
  return state
}

const landingKey = (c: LandingCause): string => `${c.sha}\0${c.branch}`

export function applyRow(state: LedgerState, r: LedgerRow): void {
  switch (r.kind) {
    case 'park':
      // A stored row's `owner` is untrusted JSON (absent on rows written before it): normalized on replay.
      state.streams.set(r.stream, {
        kind: 'parked',
        row: { ...r, owner: parseBootIdentity((r as { owner?: unknown }).owner) },
      })
      return
    case 'release': {
      const prior = state.streams.get(r.stream)
      if (prior?.kind !== 'parked') return // a release only ever frees a parked run (never banked)
      state.streams.set(r.stream, {
        kind: 'released',
        cause: r.cause,
        ownerPid: prior.row.ownerPid,
        owner: prior.row.owner,
      })
      if (r.cause.kind === 'landing') {
        state.consumedLandings.add(landingKey(r.cause))
        state.drainCycle++
      }
      state.lastRelease = r
      return
    }
    case 'hold':
      state.consumedLandings.add(landingKey(r.cause))
      state.drainCycle++
      return
    case 'admit':
    case 'drop':
      state.streams.delete(r.stream)
      return
    default:
      assertNever(r)
  }
}

function assertNever(x: never): never {
  throw new Error(`unexpected ledger row ${JSON.stringify(x)}`)
}

const priorityRank = (p: TicketPriority): number => TICKET_PRIORITIES.indexOf(p)

/** Parked rows in release order: priority (critical first), then oldest park, then stream. */
export function parkedInOrder(state: LedgerState): ParkRow[] {
  const parked: ParkRow[] = []
  for (const s of state.streams.values()) if (s.kind === 'parked') parked.push(s.row)
  return parked.sort(
    (a, b) =>
      priorityRank(a.priority) - priorityRank(b.priority) ||
      Date.parse(a.at) - Date.parse(b.at) ||
      a.stream.localeCompare(b.stream),
  )
}

export const positionOf = (state: LedgerState, stream: string): number =>
  parkedInOrder(state).findIndex(r => r.stream === stream) + 1

/**
 * Rows that bring `state` up to date with the landing bus: drop parks whose dispatcher is gone (exited, or its pid
 * reused by another process: the park's boot-safe `owner`), then let each
 * unconsumed landing release the best run parked strictly before it, holding every 5th such landing back while
 * `overTarget` (QUEUE-DRAIN). Applies the rows to `state` as it goes.
 */
export function reconcile(
  state: LedgerState,
  landings: readonly Landing[],
  overTarget: boolean,
  at: string,
): LedgerRow[] {
  const out: LedgerRow[] = []
  const push = (row: LedgerRow) => {
    applyRow(state, row)
    out.push(row)
  }
  for (const [stream, s] of [...state.streams]) {
    const { ownerPid, owner } = s.kind === 'parked' ? s.row : s
    if (!ownerAlive(ownerPid, owner))
      push({ v: 1, at, kind: 'drop', stream, reason: 'owner_gone', ownerPid })
  }
  for (const l of landings) {
    if (state.consumedLandings.has(l.key)) continue
    const best = parkedInOrder(state).find(r => Date.parse(r.at) < l.mergedAtMs)
    if (!best) continue // nobody parked before this landing: it releases nothing, now or later
    const cause = { kind: 'landing', sha: l.sha, branch: l.branch, mergedAt: l.mergedAt } as const
    const drain =
      overTarget &&
      state.drainCycle % QUEUE_DRAIN_LANDINGS_PER_CYCLE >= QUEUE_DRAIN_RELEASES_PER_CYCLE
    push({ v: 1, at, kind: drain ? 'hold' : 'release', stream: best.stream, cause })
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// Append
// ---------------------------------------------------------------------------------------------

export function appendRows(file: string, rows: readonly LedgerRow[]): void {
  if (rows.length === 0) return
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  // A torn trailing row (no newline) would glue this append onto it; terminate it so only that row stays malformed.
  const lead = endsTorn(file) ? '\n' : ''
  appendFileSync(file, lead + rows.map(r => `${JSON.stringify(r)}\n`).join(''), { mode: 0o600 })
}

/** True when `file` exists, is non-empty, and its last byte is not a newline. */
function endsTorn(file: string): boolean {
  let fd: number
  try {
    fd = openSync(file, 'r')
  } catch (err) {
    if (errCode(err) === 'ENOENT') return false
    throw err
  }
  try {
    const size = fstatSync(fd).size
    if (size === 0) return false
    const last = Buffer.alloc(1)
    readSync(fd, last, 0, 1, size - 1)
    return last[0] !== 0x0a
  } finally {
    closeSync(fd)
  }
}
