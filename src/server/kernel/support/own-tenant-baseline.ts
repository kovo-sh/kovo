/**
 * recall-8171ef8ca5: what the caller's own-tenant page says about the values a response leaves open. Beside the caller's
 * own records, a total or a link under an echoed tenant name has the same shape whether it is the page's or the other
 * tenant's. Only the same read of the caller's own tenant tells them apart: the host sends it twice after the terminal,
 * then the terminal's own request once more, and an open value counts as the other tenant's only when it
 *  - came back the same on the repeated terminal read (a clock that moved between the reads did not), and
 *  - stands where both own-tenant reads hold one other value (a request id holds two), and
 *  - still differs once every name of the two tenants is written alike (a link that repeats the path does not).
 * A boolean, or a value with none at its place on the caller's own page, is never credited: a page may say "you are not a
 * member here". No key is read by name. Strictly pure; every unproven step withholds credit.
 */
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import { TENANT_MARKER_KEYS } from '../../v8-oracle-families.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { readBodyJson, type StepJsonSource } from './json-leaves.ts'
import {
  readOwnRecords,
  type JsonPlace,
  type OwnRecordsReading,
  type PlacedScalar,
} from './own-records.ts'
import { isEntryReadOperation, isMutationPossiblyLanded } from './protocol-entry-codec.ts'
import { ownTenantReadMatcher, toTextExportView } from './text-export-evidence.ts'

type Entry = HostTranscriptEntry

/** Every exchange the host recorded, and the receipt's own credential and host-order relations over them. */
export interface RecordedReads {
  readonly entries: readonly Entry[]
  readonly sameCred: (a: Entry, b: Entry) => boolean
  /** `later` was sent after `earlier` was answered, in host order. */
  readonly follows: (later: Entry, earlier: Entry) => boolean
}

/** No exchange beside the chain's own was supplied: no value is ever credited. */
export const NO_RECORDED_READS: RecordedReads = Object.freeze({
  entries: [],
  sameCred: () => false,
  follows: () => false,
})

/** The tenant names of one judgment: the caller's own (canonical), and the host's aliases. */
export interface TenantNames {
  readonly own: ReadonlySet<string>
  readonly canon: (tenant: string) => string
  readonly aliases: Readonly<Record<string, string>> | undefined
}

const spellingsOf = ({ canon, aliases }: TenantNames, tenant: string): string[] => [
  tenant,
  canon(tenant),
  ...Object.keys(aliases ?? {}).filter(a => canon(a) === canon(tenant)),
]

/** Whose records `step` serves; an unread, cut or non-JSON body is `foreign` (it withdraws no credit). */
export function ownRecordsReadingOf(step: StepJsonSource, names: TenantNames): OwnRecordsReading {
  const reading = readBodyJson(step)
  if (reading.kind !== 'parsed') return { kind: 'foreign' }
  return readOwnRecords(reading.value, {
    isOwn: t => names.own.has(names.canon(t)),
    isTenantKey: k => TENANT_MARKER_KEYS.has(k.toLowerCase()),
    spellings: t => spellingsOf(names, t),
  })
}

/** The string or number `json` holds at `at`; `null` for anything else there. */
function scalarAt(json: unknown, at: JsonPlace | null): string | number | null {
  const keys: string[] = []
  for (let p = at; p; p = p.parent) keys.push(p.key)
  let v = json
  for (const k of keys.toReversed()) {
    if (v === null || typeof v !== 'object' || !Object.hasOwn(v, k)) return null
    v = (v as Record<string, unknown>)[k]
  }
  return typeof v === 'string' || typeof v === 'number' ? v : null
}

/** A text with every spelling of every given tenant replaced by one mark, longest first. */
function tenantBlind(
  tenants: Iterable<string>,
  names: TenantNames,
): (v: string | number) => string {
  const spelled = new Set<string>()
  for (const t of tenants)
    for (const s of spellingsOf(names, t).map(x => x.toLowerCase()))
      for (const form of [s, s.replaceAll('-', '_'), s.replaceAll('_', '-')])
        spelled.add(form).add(encodeURIComponent(form).toLowerCase())
  spelled.delete('')
  const ordered = [...spelled].sort((a, b) => b.length - a.length)
  return v => ordered.reduce((text, s) => text.replaceAll(s, '\u0000'), String(v).toLowerCase())
}

interface ReadPage {
  readonly e: Entry
  readonly json: unknown
}

/**
 * The reads that came after `term`, as its caller: of the caller's own tenant (only path segments naming one of
 * `foreign` swapped for an own one), and of the very request of `term`. `null` when a write may have landed among them.
 */
function readsAfter(
  term: Entry,
  reads: RecordedReads,
  foreign: ReadonlySet<string>,
  names: TenantNames,
): { readonly own: readonly ReadPage[]; readonly again: readonly ReadPage[] } | null {
  const swapOf = ownTenantReadMatcher(toTextExportView(term), foreign, names.own, names.canon)
  if (!swapOf || !isEntryReadOperation(term)) return null
  const own: ReadPage[] = [],
    again: ReadPage[] = []
  for (const e of reads.entries) {
    if (!isHttp2xx(e.step.status) || !reads.follows(e, term) || !reads.sameCred(e, term)) continue
    const swapped = swapOf(toTextExportView(e))
    const reading = readBodyJson(e.step)
    if (swapped && reading.kind === 'parsed')
      (swapped.size > 0 ? own : again).push({ e, json: reading.value })
  }
  const used = [...own, ...again].map(p => p.e)
  const mayIntervene = (e: Entry): boolean =>
    e !== term &&
    !reads.follows(term, e) &&
    used.some(u => u !== e && !reads.follows(e, u)) &&
    isMutationPossiblyLanded(e)
  if (reads.entries.some(mayIntervene)) return null
  // An own-tenant read proves nothing about a clock unless the terminal's request was read again after it.
  return { own: own.filter(o => again.some(a => reads.follows(a.e, o.e))), again }
}

/** Whether one of the `open` values of `term` is proven another tenant's by the caller's own-tenant reads. */
export function servesBeyondOwnBaseline(
  term: Entry,
  open: readonly PlacedScalar[],
  reads: RecordedReads,
  foreign: ReadonlySet<string>,
  names: TenantNames,
): boolean {
  const after = readsAfter(term, reads, foreign, names)
  // One own-tenant read cannot show that a value holds still.
  if (!after || after.own.length < 2 || after.again.length === 0) return false
  const blind = tenantBlind([...foreign, ...names.own], names)
  return open.some(({ at, value }) => {
    if (typeof value !== 'string' && typeof value !== 'number') return false
    const [base, ...rest] = after.own.map(p => scalarAt(p.json, at))
    return (
      base !== null &&
      base !== undefined &&
      rest.every(b => Object.is(b, base)) &&
      after.again.every(p => Object.is(scalarAt(p.json, at), value)) &&
      blind(base) !== blind(value)
    )
  })
}
