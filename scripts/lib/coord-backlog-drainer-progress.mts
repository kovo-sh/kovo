/**
 * What the coord-backlog drainer last did: `<state>/coord-backlog-drainer-progress.json`, written only by the drainer
 * that holds the lock. fleet-saturation-check judges a standstill by it, so a drainer that is alive but holds every
 * tick is no longer taken for a working one.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'

const PROGRESS_FILE = 'coord-backlog-drainer-progress.json'
const PROGRESS_SCHEMA = 'kovo.coord-backlog-drainer-progress/v1' as const

export interface DrainerProgress {
  readonly schema: typeof PROGRESS_SCHEMA
  /** When this record began: the earliest time a drainer without a start is known to have started nothing. */
  readonly recordedSince: string
  readonly lastStartedAt: string | null
  /** Why the latest tick that did not end in a start held, in the drainer's own words; null once it starts work. */
  readonly hold: { readonly at: string; readonly reason: string } | null
}

const isTime = (v: unknown): v is string => typeof v === 'string' && Number.isFinite(Date.parse(v))

/** Null: no drainer has written one yet. A malformed file throws (never read as a working drainer). */
export function readDrainerProgress(stateDir: string): DrainerProgress | null {
  const path = join(stateDir, PROGRESS_FILE)
  if (!existsSync(path)) return null
  const doc = JSON.parse(readFileSync(path, 'utf8')) as Partial<DrainerProgress> | null
  const { hold } = doc ?? {}
  if (
    doc?.schema !== PROGRESS_SCHEMA ||
    !isTime(doc.recordedSince) ||
    (doc.lastStartedAt !== null && !isTime(doc.lastStartedAt)) ||
    (hold !== null && !(isTime(hold?.at) && typeof hold.reason === 'string'))
  )
    throw new Error(`${path}: not a ${PROGRESS_SCHEMA} document`)
  return doc as DrainerProgress
}

/** One event field in words; of a list of records (skipped tickets) only the first is told, so the file stays small. */
function words(value: unknown): string {
  if (Array.isArray(value))
    return value.every(v => typeof v === 'string')
      ? value.join(', ')
      : `${value.length} item(s), first: ${words(value[0])}`
  if (typeof value !== 'object' || value === null) return String(value)
  return Object.entries(value)
    .map(([key, v]) => `${key} ${words(v)}`.trim())
    .join(', ')
}

/** The drainer events that end a tick without a start. */
const HOLD_STATUSES: ReadonlySet<unknown> = new Set(['blocked', 'backfill-yield', 'error'])
const idsOf = (v: unknown): readonly unknown[] => (Array.isArray(v) ? v : [])

/**
 * Records each start and each hold of the drainer's own event stream while `owns()`. A failed write is warned about and
 * never stops a tick: the record then goes stale, which the check reports as a standstill. A dispatch that hands back
 * every ticket it took started nothing: its start is taken back.
 */
export function progressRecorder(
  stateDir: string,
  owns: () => boolean,
  warn: (line: string) => void,
): (event: object, line?: string) => void {
  /** The latest start and what `lastStartedAt` was before it. */
  let latest: { readonly at: string; readonly before: string | null } | null = null
  return event => {
    const { status, reason, ...detail } = event as Record<string, unknown>
    const started = status === 'dispatched'
    const released = idsOf(detail.released).length
    const bounced = released > 0 && released === idsOf(detail.ids).length
    if (!owns() || (!started && !bounced && !HOLD_STATUSES.has(status))) return
    try {
      const at = new Date().toISOString()
      const prior = readDrainerProgress(stateDir)
      const last = prior?.lastStartedAt ?? null
      if (started) latest = { at, before: last }
      const why = [reason ?? status, words(detail)].filter(Boolean).join(': ')
      const next: DrainerProgress = {
        schema: PROGRESS_SCHEMA,
        recordedSince: prior?.recordedSince ?? at,
        lastStartedAt: started ? at : bounced && latest?.at === last ? latest.before : last,
        hold: started ? null : { at, reason: why.replace(/\s+/g, ' ') },
      }
      writeFileAtomic(join(stateDir, PROGRESS_FILE), `${JSON.stringify(next)}\n`)
    } catch (err) {
      warn(`WARN cannot record drainer progress: ${(err as Error).message}`)
    }
  }
}
