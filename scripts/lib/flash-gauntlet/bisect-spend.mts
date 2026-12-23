/**
 * The Flash bisector's fail-closed `$20.00` UTC-day spend ledger (`~/.cache/kovo/flash-bisect-spend.json`), in integer
 * micro-USD: reserve the worst case before a live child spawns, settle to the actual spend afterwards. Every update runs
 * under `<ledger>.lock` and publishes by temp file + rename; an unreadable ledger throws, never reads as empty.
 */
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { z } from 'zod'
import { writeFileAtomic } from '../atomic-write.mts'
import { currentOwner, ownerAlive, parseBootIdentity } from '../boot-safe-lock.mts'
import { type FileLockOptions, withFileLockSync } from '../file-lock.mts'
import { readStateRecord } from '../state-record-read.mts'
import { assertNever } from './gate.mts'

/** Operator hard cap per UTC day over all live probes; no flag raises it. */
export const DAILY_CAP_USD = 20

/** Lock budget of the bisector's two small JSON files (this ledger and the suite state). */
export const BISECT_LOCK: FileLockOptions = {
  staleMs: 30_000,
  timeoutMs: 10_000,
  retryMs: 20,
  label: 'flash-bisect',
  busyCode: 'FLASH_BISECT_LOCK_BUSY',
}

/** One strictly validated JSON file; `null` when absent, throws when torn or off-shape (never read as empty). */
export function readStrict<T>(file: string, schema: z.ZodType<T>): T | null {
  const read = readStateRecord(file, v => schema.safeParse(v).data ?? null)
  switch (read.kind) {
    case 'parsed':
      return read.value
    case 'absent':
      return null
    case 'unreadable':
      throw new Error(`flash-bisect: ${file} is unreadable (${read.why}); refusing to run`)
    default:
      return assertNever(read)
  }
}


const micro = z.int().nonnegative()
const day = z.iso.date()
const LEDGER = z.strictObject({
  schema: z.literal('kovo.flash-bisect-spend/v1'),
  entries: z.array(
    z.strictObject({
      id: z.string(),
      /** UTC day of the reservation. */
      day,
      pid: z.int().positive(),
      owner: z.unknown(),
      label: z.string(),
      reservedMicroUsd: micro,
      settled: z.strictObject({ day, microUsd: micro }).nullable(),
    }),
  ),
})
type LedgerEntry = z.infer<typeof LEDGER>['entries'][number]

const utcDay = (now: Date): string => now.toISOString().slice(0, 10)
const toMicro = (usd: number): number => {
  if (!Number.isFinite(usd) || usd < 0) throw new Error(`flash-bisect: invalid spend ${usd}`)
  return Math.ceil(Number((usd * 1e6).toFixed(3)))
}
const usdOf = (microUsd: number): number => microUsd / 1e6
const chargeOf = (e: LedgerEntry): number => e.settled?.microUsd ?? e.reservedMicroUsd

/**
 * Does `e` count against `today`? Yes when reserved or settled today (or later: a clock that stepped back frees
 * nothing), and while an older reservation's process is still running (it may be spending across midnight).
 */
const countsToday = (e: LedgerEntry, today: string): boolean =>
  e.day >= today ||
  (e.settled === null ? ownerAlive(e.pid, parseBootIdentity(e.owner)) : e.settled.day >= today)

/** Read, transform and atomically publish the ledger under its lock; entries of past days are pruned on write. */
function updateLedger<T>(
  home: string,
  now: Date,
  fn: (entries: LedgerEntry[]) => { readonly entries: LedgerEntry[] | null; readonly result: T },
): T {
  const file = join(home, '.cache', 'kovo', 'flash-bisect-spend.json')
  const update = (): T => {
    const live = (readStrict(file, LEDGER)?.entries ?? []).filter(e => countsToday(e, utcDay(now)))
    const { entries, result } = fn(live)
    if (entries !== null)
      writeFileAtomic(
        file,
        `${JSON.stringify({ schema: 'kovo.flash-bisect-spend/v1', entries }, null, 2)}\n`,
      )
    return result
  }
  return withFileLockSync(file, update, BISECT_LOCK)
}

export interface SpendSnapshot {
  readonly day: string
  readonly capUsd: number
  /** Settled spend. */
  readonly spentUsd: number
  /** Open (or crashed, never settled) reservations. */
  readonly reservedUsd: number
  readonly remainingUsd: number
}

function snapshotOf(entries: readonly LedgerEntry[], now: Date): SpendSnapshot {
  const sum = (es: readonly LedgerEntry[]): number => es.reduce((n, e) => n + chargeOf(e), 0)
  const total = sum(entries)
  return {
    day: utcDay(now),
    capUsd: DAILY_CAP_USD,
    spentUsd: usdOf(sum(entries.filter(e => e.settled !== null))),
    reservedUsd: usdOf(sum(entries.filter(e => e.settled === null))),
    remainingUsd: usdOf(Math.max(0, toMicro(DAILY_CAP_USD) - total)),
  }
}

export const inspectSpend = (home: string, now: Date): SpendSnapshot =>
  updateLedger(home, now, entries => ({ entries: null, result: snapshotOf(entries, now) }))

export type Reservation =
  | { readonly kind: 'reserved'; readonly id: string }
  | { readonly kind: 'exhausted'; readonly detail: string }

/** Reserve worst-case spend; `exhausted` (nothing written) when `spent + reservation` would pass the day cap. */
export function reserveSpend(home: string, usd: number, label: string, now: Date): Reservation {
  return updateLedger<Reservation>(home, now, entries => {
    const want = toMicro(usd)
    const committed = entries.reduce((n, e) => n + chargeOf(e), 0)
    if (committed + want > toMicro(DAILY_CAP_USD))
      return {
        entries: null,
        result: {
          kind: 'exhausted',
          detail:
            `DAILY_BUDGET_EXHAUSTED: $${usdOf(committed).toFixed(2)} committed on ${utcDay(now)} UTC` +
            ` + $${usd.toFixed(2)} for ${label} > $${DAILY_CAP_USD.toFixed(2)}`,
        },
      }
    const id = randomUUID()
    const entry: LedgerEntry = {
      id,
      day: utcDay(now),
      pid: process.pid,
      owner: currentOwner(),
      label,
      reservedMicroUsd: want,
      settled: null,
    }
    return { entries: [...entries, entry], result: { kind: 'reserved', id } }
  })
}

/** Reconcile a reservation to its actual spend; `null` (unknown) keeps the full reservation charged. */
export function settleSpend(home: string, id: string, actualUsd: number | null, now: Date): void {
  updateLedger(home, now, entries => {
    const open = entries.find(e => e.id === id && e.settled === null)
    if (open === undefined) throw new Error(`flash-bisect: no open spend reservation ${id}`)
    const microUsd = actualUsd === null ? open.reservedMicroUsd : toMicro(actualUsd)
    const settled = { day: utcDay(now), microUsd }
    return {
      entries: entries.map(e => (e === open ? { ...e, settled } : e)),
      result: undefined,
    }
  })
}

