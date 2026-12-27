/**
 * Baseline side of the unwired-export ratchet (`scripts/check-unwired.ts`): loading and validating
 * `scripts/unwired-baseline.json`, the base-relative comparator, and the baseline a scan result produces.
 */
import { existsSync, readFileSync } from 'node:fs'
import { expandKeyAliases, type LiveShimPooling, type PathMoveLedger } from './path-aliases.ts'
import { canonicalizeCycle } from './unwired-import-cycles.ts'
import {
  DEFAULT_KEEP_UNWIRED,
  hasAliasedKey,
  type KeepUnwiredEntry,
  type TicketedBaselineAddition,
  type UnwiredBaseline,
  type UnwiredCheckResult,
} from './unwired-model.ts'
import {
  unauthorizedKeepUnwiredAdditions,
  unauthorizedTicketedAdditions,
} from './unwired-ticket-gate.mts'

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/

export function loadUnwiredBaseline(baselinePath: string): UnwiredBaseline {
  if (!existsSync(baselinePath)) {
    return {
      version: 1,
      allowedCycles: [],
      keepUnwired: [...DEFAULT_KEEP_UNWIRED],
      baselinedExports: [],
    }
  }
  return parseUnwiredBaseline(readFileSync(baselinePath, 'utf8'), baselinePath)
}

/**
 * Every baseline array is a set (keyed by `key` for the metadata arrays): a repeated entry, exact or conflicting,
 * makes the structural generated-JSON merge refuse every train merge that touches the file.
 */
export function findDuplicateBaselineEntries(baseline: UnwiredBaseline): string[] {
  const keyed: Array<[string, readonly string[]]> = [
    ['allowedCycles', baseline.allowedCycles],
    ['baselinedExports', baseline.baselinedExports],
    ['keepUnwired', baseline.keepUnwired.map(e => e.key)],
    ['ticketedAdditions', (baseline.ticketedAdditions ?? []).map(e => e.key)],
  ]
  const out: string[] = []
  for (const [field, keys] of keyed) {
    const counts = new Map<string, number>()
    for (const k of keys) counts.set(k, (counts.get(k) ?? 0) + 1)
    for (const [k, n] of counts) if (n > 1) out.push(`${field}: ${k} (x${n})`)
  }
  return out
}

export function parseUnwiredBaseline(text: string, label: string): UnwiredBaseline {
  const doc = JSON.parse(text) as Partial<UnwiredBaseline>
  const strings = (v: unknown): boolean => Array.isArray(v) && v.every(x => typeof x === 'string')
  if (
    doc.version !== 1 ||
    !strings(doc.allowedCycles) ||
    !strings(doc.baselinedExports) ||
    !Array.isArray(doc.keepUnwired)
  ) {
    throw new Error(
      `${label}: malformed unwired baseline (want version 1, allowedCycles/baselinedExports string[], keepUnwired[])`,
    )
  }
  return doc as UnwiredBaseline
}

/**
 * How a `ticketedAdditions` row new over base is admitted: an `Allow-unwired-ticket: <ticket>` trailer in
 * `base..HEAD` (read lazily), or the manual-maintenance `--allow-new-ticketed-addition` CLI opt-in.
 */
export type NewTicketGate =
  | { readonly kind: 'trailers'; readonly allowed: () => ReadonlySet<string> }
  | { readonly kind: 'cli-override' }

/**
 * Base-relative ratchet comparator: runtime cycles the candidate allows beyond the base, baselined exports it
 * adds (ledger-aliased) without a `ticketedAdditions` entry (the only sanctioned way to admit a new unwired export),
 * and `ticketedAdditions` rows new over (or widening) base plus `keepUnwired` rows new over base that `ticketGate`
 * does not authorize (both shrink-only by default).
 */
export function raisedUnwiredBaseline(
  base: UnwiredBaseline,
  candidate: UnwiredBaseline,
  ticketGate: NewTicketGate,
  ledger: PathMoveLedger,
  pooling?: LiveShimPooling,
): string[] {
  const canon = (c: string) => canonicalizeCycle(c, ledger, pooling)
  const baseCycles = new Set(base.allowedCycles.map(canon))
  const baseExports = new Set(base.baselinedExports)
  const ticketed = new Set((candidate.ticketedAdditions ?? []).map(ta => ta.key))
  const baseTicketed = new Map((base.ticketedAdditions ?? []).map(ta => [ta.key, ta] as const))
  const baseTicketedRow = (k: string) =>
    [k, ...(ledger.moves.length ? expandKeyAliases(k, ledger) : [])]
      .map(a => baseTicketed.get(a))
      .find(Boolean)
  const baseKeep = new Set(base.keepUnwired.map(e => e.key))
  const newTickets =
    ticketGate.kind === 'cli-override'
      ? []
      : [
          ...unauthorizedTicketedAdditions(
            candidate.ticketedAdditions ?? [],
            baseTicketedRow,
            ticketGate.allowed,
          ),
          ...unauthorizedKeepUnwiredAdditions(
            candidate.keepUnwired,
            k => hasAliasedKey(baseKeep, k, ledger),
            ticketGate.allowed,
          ),
        ]
  return [
    ...candidate.allowedCycles
      .filter(c => !baseCycles.has(canon(c)))
      .map(c => `allowedCycles + ${c}`),
    ...candidate.baselinedExports
      .filter(k => !hasAliasedKey(baseExports, k, ledger) && !hasAliasedKey(ticketed, k, ledger))
      .map(k => `baselinedExports + ${k} (no ticketedAdditions entry)`),
    ...newTickets,
  ]
}

export function todayIsoDate(): string {
  return new Date().toISOString().slice(0, 10)
}

export function isValidIsoDate(s: string): boolean {
  if (!ISO_DATE_RE.test(s)) return false
  const ms = Date.parse(`${s}T00:00:00Z`)
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === s
}

function firstByKey<T extends { key: string }>(entries: readonly T[]): T[] {
  const first = new Map<string, T>()
  for (const e of entries) if (!first.has(e.key)) first.set(e.key, e)
  return [...first.values()]
}

export function buildBaselineFromResult(
  result: UnwiredCheckResult,
  existingKeepUnwired: readonly KeepUnwiredEntry[] = DEFAULT_KEEP_UNWIRED,
  existingTicketedAdditions: readonly TicketedBaselineAddition[] = [],
): UnwiredBaseline {
  const unwiredKeys = new Set(result.unwiredExports.map(u => u.key))
  const keepUnwired = firstByKey(existingKeepUnwired)
    .filter(e => unwiredKeys.has(e.key))
    .sort((a, b) => a.key.localeCompare(b.key))
  const keepSet = new Set(keepUnwired.map(e => e.key))
  const baselinedExports = result.unwiredExports
    .map(u => u.key)
    .filter(k => !keepSet.has(k))
    .sort()
  const baselinedSet = new Set(baselinedExports)
  const ticketedAdditions = firstByKey(existingTicketedAdditions)
    .filter(ta => baselinedSet.has(ta.key))
    .sort((a, b) => a.key.localeCompare(b.key))
  const out: UnwiredBaseline = {
    version: 1,
    allowedCycles: [...result.cycles].sort(),
    keepUnwired,
    baselinedExports,
  }
  if (ticketedAdditions.length > 0) out.ticketedAdditions = ticketedAdditions
  return out
}
