/**
 * fleet-saturation-check's memory between its hourly ticks (`<state>/fleet-saturation-ticks.json`) and its standstill
 * rule. recall-factory-watchdog reads the same file and posts what it says to the coordinator's room.
 *
 * Standstill: a p0/p1 ticket could start and a machine is free, at this check and at the one before, and the ticket
 * worker has started nothing for an hour. Whether the worker is alive, and why it holds, never excuses it.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { filesMeet, rankNext } from './coord-backlog.mts'
import type { BacklogItem } from './coord-backlog.mts'
import type { DrainerProgress } from './coord-backlog-drainer-progress.mts'
import { APPROVED_TRACKS } from './coord-backlog-drainer-route.mts'

export const TICKS_FILE = 'fleet-saturation-ticks.json'
const TICKS_SCHEMA = 'kovo.fleet-saturation-ticks/v1' as const
const STANDSTILL_MS = 3_600_000
/** Consecutive failed checks before the failure is reported. */
export const FAILED_CHECKS = 2

export interface Standstill {
  readonly since: string
  readonly text: string
}
export interface SaturationTicks {
  readonly schema: typeof TICKS_SCHEMA
  /** Consecutive checks that saw open backlog, a free machine and no coding work (the UNDERUTILIZED verdict). */
  readonly violatingTicks: number
  readonly since: string | null
  /** First of the consecutive checks that saw a startable p0/p1 ticket beside a free machine. */
  readonly waitingSince: string | null
  readonly standstill: Standstill | null
  /** The unbroken run of checks that could not get their facts; null after one that could. */
  readonly failures: {
    readonly count: number
    readonly since: string
    readonly reason: string
  } | null
}

export const NO_TICKS: SaturationTicks = {
  schema: TICKS_SCHEMA,
  violatingTicks: 0,
  since: null,
  waitingSince: null,
  standstill: null,
  failures: null,
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0
const isText = (v: unknown): v is string => typeof v === 'string'

/** The document, or why it is not one. A file from before a field existed reads that field as null. */
export function decodeTicks(raw: Record<string, unknown>): SaturationTicks | string {
  const { schema, violatingTicks } = raw
  const { since = null, waitingSince = null, standstill = null, failures = null } = raw
  if (schema !== TICKS_SCHEMA) return `schema is not ${TICKS_SCHEMA}`
  if (!isCount(violatingTicks)) return '`violatingTicks` must be a count'
  if (since !== null && !isText(since)) return '`since` must be a string or null'
  if (waitingSince !== null && !isText(waitingSince))
    return '`waitingSince` must be a string or null'
  const base = { schema: TICKS_SCHEMA, violatingTicks, since, waitingSince }
  let stall: Standstill | null = null
  if (standstill !== null) {
    if (!isRecord(standstill) || !isText(standstill.since) || !isText(standstill.text))
      return '`standstill` must be null or carry `since` and `text`'
    stall = { since: standstill.since, text: standstill.text }
  }
  if (failures === null) return { ...base, standstill: stall, failures }
  if (!isRecord(failures)) return '`failures` must be an object or null'
  const { count, since: failingSince, reason } = failures
  if (!isCount(count) || !isText(failingSince) || !isText(reason))
    return '`failures` must carry `count`, `since` and `reason`'
  return { ...base, standstill: stall, failures: { count, since: failingSince, reason } }
}

/** Missing: no earlier check. Unreadable: a hard error, never a reset. */
export function readTicks(stateDir: string): SaturationTicks {
  const path = join(stateDir, TICKS_FILE)
  if (!existsSync(path)) return NO_TICKS
  const raw: unknown = JSON.parse(readFileSync(path, 'utf8'))
  const ticks = isRecord(raw) ? decodeTicks(raw) : 'root must be an object'
  if (typeof ticks === 'string') throw new Error(`${path}: ${ticks}; refusing to overwrite it`)
  return ticks
}

export const writeTicks = (stateDir: string, ticks: SaturationTicks): void =>
  writeFileAtomic(join(stateDir, TICKS_FILE), `${JSON.stringify(ticks)}\n`)

/** Count a check that could not get its facts. What the last good check saw stays as it was. */
export function recordFailedCheck(stateDir: string, reason: string, now: string): string {
  const prior = readTicks(stateDir)
  const { count, since } = prior.failures ?? { count: 0, since: now }
  const failures = { count: count + 1, since, reason }
  writeTicks(stateDir, { ...prior, failures })
  return formatFailures(failures)
}

export const formatFailures = (f: NonNullable<SaturationTicks['failures']>): string =>
  `the fleet saturation check failed ${f.count} time(s) in a row since ${f.since}, so nobody is watching for idle ` +
  `machines. Last error: ${f.reason}`

/** Open p0/p1 rows the drainer may pull whose files no claimed (running) row holds, best first. */
function startableTickets(items: readonly BacklogItem[]): BacklogItem[] {
  const claimed = items.filter(i => i.status === 'claimed').flatMap(i => i.files)
  return items.filter(
    i =>
      i.status === 'open' &&
      i.urgency === 'pull' &&
      (i.priority === 'p0' || i.priority === 'p1') &&
      APPROVED_TRACKS.has(i.track) &&
      !i.files.some(f => claimed.some(c => filesMeet(f, c))),
  )
}

/** One check's standstill verdict. `prior`: the last good check; `progress`: the worker's own record (null: none). */
export function judgeStandstill(facts: {
  readonly items: readonly BacklogItem[]
  readonly freeNodes: readonly string[]
  readonly progress: DrainerProgress | null
  readonly prior: SaturationTicks
  readonly nowMs: number
}): Pick<SaturationTicks, 'waitingSince' | 'standstill'> {
  const { freeNodes, progress, prior, nowMs } = facts
  const tickets = startableTickets(facts.items)
  const first = rankNext(tickets)[0]
  if (first === undefined || freeNodes.length === 0) return { waitingSince: null, standstill: null }
  const now = new Date(nowMs).toISOString()
  const waitingSince = prior.waitingSince ?? now
  const since = progress ? (progress.lastStartedAt ?? progress.recordedSince) : waitingSince
  const quietMs = nowMs - Date.parse(since)
  // A worker with nothing to do is quiet too: the oldest ticket must have waited the hour itself. And one sighting is
  // not enough: the only free machine may have become free a moment ago.
  const waitedMs = nowMs - Math.min(...tickets.map(t => Date.parse(t.updatedAt)))
  if (prior.waitingSince === null || Math.min(quietMs, waitedMs) < STANDSTILL_MS)
    return { waitingSince, standstill: null }
  const why = progress?.hold
    ? `Its last reason, at ${progress.hold.at}: ${progress.hold.reason}.`
    : progress
      ? 'It has given no reason since.'
      : 'It has left no record at all.'
  const text =
    `${tickets.length} p0/p1 ticket(s) could start (first: \`${first.id}\`) and ${freeNodes.length} machine(s) are ` +
    `free (${freeNodes.map(n => `\`${n}\``).join(', ')}), but the ticket worker has started nothing since ${since} ` +
    `(${Math.floor(quietMs / 60_000)} min). ${why}`
  return { waitingSince, standstill: { since, text } }
}
