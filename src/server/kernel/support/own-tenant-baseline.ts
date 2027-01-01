/**
 * recall-8171ef8ca5: what the caller's own-tenant page says about the values a response leaves open. Beside the caller's
 * own records, a total or a link under an echoed tenant name has the same shape whether it is the page's or the other
 * tenant's. The same read of the caller's own tenant tells them apart, so the host sends it twice after the terminal, then
 * the terminal's own request once more. It only ever withdraws credit: an open value is the page's own when the
 * own-tenant page holds a value at its place and
 *  - it is the same one, or the same once every name of the two tenants is written alike (a link that repeats the path), or
 *  - the value does not hold still: no repeated terminal read returns it again and the own-tenant reads disagree (a request
 *    id), or it moves one way through the terminal read, the own-tenant page and the repeated terminal read (a clock), or
 *  - a write may have landed between the terminal and that page, so the difference may be the write's; not when a repeated
 *    terminal read still differs from an own-tenant page with no write between those two, or
 *  - both are booleans: a flag may speak of the caller ("you are not a member here").
 * A place the own-tenant page lacks, or leaves null or empty, never explains a value. With no answered own-tenant page
 * (refused, missing, not JSON, a terminal that is no read) nothing is withdrawn. No key is read by name. Strictly pure.
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { decodePartLenient } from './decoded-request-plane.ts'
import { bindEvidence, entryOperationRequirement } from './evidence-binding.ts'
import { readBodyJson, stableCanonicalJson, type StepJsonSource } from './json-leaves.ts'
import {
  readOwnRecords,
  type JsonPlace,
  type OwnRecordsReading,
  type PlacedScalar,
} from './own-records.ts'
import {
  entryRawPath,
  entryRequestJson,
  headerPlaneOf,
  isEntryReadOperation,
  isMutationPossiblyLanded,
} from './protocol-entry-codec.ts'
import type { HeaderPlane } from './request-credentials.ts'
import { canonicalNonAuthQuery } from './request-target-canon.ts'

/** A recorded exchange, as the protocol codec reads one. */
type Entry = Parameters<typeof isEntryReadOperation>[0]

/** Every exchange the host recorded, and the receipt's own credential and host-order relations over them. */
export interface RecordedReads<E extends Entry> {
  readonly entries: readonly E[]
  readonly sameCred: (a: E, b: E) => boolean
  /** `later` was sent after `earlier` was answered, in host order. */
  readonly follows: (later: E, earlier: E) => boolean
}

/** The tenant names of one judgment: the caller's own (canonical), the host's aliases and the keys that hold a name. */
export interface TenantNames {
  readonly own: ReadonlySet<string>
  readonly canon: (tenant: string) => string
  readonly aliases: Readonly<Record<string, string>> | undefined
  readonly isTenantKey: (key: string) => boolean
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
    isTenantKey: names.isTenantKey,
    spellings: t => spellingsOf(names, t),
  })
}

/** The scalar `json` holds at `at`; `null` when the place is missing, null, empty or an object. */
function scalarAt(json: unknown, at: JsonPlace | null): string | number | boolean | null {
  const keys: string[] = []
  for (let p = at; p; p = p.parent) keys.push(p.key)
  let v = json
  for (const k of keys.toReversed()) {
    if (v === null || typeof v !== 'object' || !Object.hasOwn(v, k)) return null
    v = (v as Record<string, unknown>)[k]
  }
  if (typeof v === 'string') return v === '' ? null : v
  return typeof v === 'number' || typeof v === 'boolean' ? v : null
}

/** `text` with every `name` replaced by one mark; a name that starts or ends in a digit is none inside a longer number (`2.50`). */
function markName(text: string, name: string): string {
  const digit = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '9'
  const goesOn = (next: string | undefined, beyond: string | undefined): boolean =>
    digit(next) || ((next === '.' || next === ',' || next === ':') && digit(beyond))
  let out = ''
  let from = 0
  for (let i = text.indexOf(name); i >= 0; i = text.indexOf(name, from)) {
    const end = i + name.length
    const inNumber =
      (digit(name[0]) && goesOn(text[i - 1], text[i - 2])) ||
      (digit(name.at(-1)) && goesOn(text[end], text[end + 1]))
    out += inNumber ? text.slice(from, i + 1) : `${text.slice(from, i)}\u0000`
    from = inNumber ? i + 1 : end
  }
  return out + text.slice(from)
}

/** A text with every spelling of every given tenant replaced by one mark, longest first; a JSON number is a name only as a whole. */
function tenantBlind(tenants: Iterable<string>, names: TenantNames): (v: unknown) => string {
  const spelled = new Set<string>()
  for (const t of tenants)
    for (const s of spellingsOf(names, t).map(x => x.toLowerCase()))
      for (const form of [s, s.replaceAll('-', '_'), s.replaceAll('_', '-')])
        spelled.add(form).add(encodeURIComponent(form).toLowerCase())
  spelled.delete('')
  const ordered = [...spelled].sort((a, b) => b.length - a.length)
  return v => {
    const text = String(v).toLowerCase()
    return typeof v === 'number' && !spelled.has(text) ? text : ordered.reduce(markName, text)
  }
}

/** The decoded, canonical path segments of a request; `null` when a server may resolve the path to another one. */
function pathSegmentsOf(e: Entry, canon: TenantNames['canon']): string[] | null {
  const segments = entryRawPath(e)
    .split('#', 1)[0]!
    .split('?', 1)[0]!
    .split('/')
    .map(s => decodePartLenient(s, 'literal').trim().toLowerCase())
  const moves = (s: string): boolean =>
    s === '.' || s === '..' || s.includes('/') || s.includes('\\') || s.includes(';')
  return segments.some(moves) ? null : segments.map(canon)
}

/** The canonical JSON body of a request (`''`: none); `null` when it cannot be read whole. */
function requestJsonTextOf(e: Entry): string | null {
  const body = entryRequestJson(e)
  if (body === null) return null
  return body.json === undefined ? '' : stableCanonicalJson(body.json)
}

/** The recorded request headers; an unrecorded plane names none. */
const headersOf = (e: Entry): HeaderPlane =>
  headerPlaneOf(e) ?? { requestHeaders: {}, attestedAuthHeaders: [] }

/**
 * Matches an exchange that repeats `term`'s request: `own` when it only swaps foreign path segments for the caller's own
 * tenant, `again` when it is that very request, `null` for any other. `null` matcher: `term`'s request is not readable
 * whole, or names a foreign tenant beside its path too, so no path swap makes it a request for the caller's own page.
 */
function ownTenantReadMatcher(
  term: Entry,
  foreign: ReadonlySet<string>,
  names: TenantNames,
): ((e: Entry) => 'own' | 'again' | null) | null {
  const segments = pathSegmentsOf(term, names.canon)
  const plane = headersOf(term)
  const body = requestJsonTextOf(term)
  if (!segments || body === null) return null
  const query = canonicalNonAuthQuery(entryRawPath(term))
  const beside = [decodePartLenient(query, 'form'), ...Object.values(plane.requestHeaders), body]
  const besideText = beside.join('\n').toLowerCase()
  for (const t of foreign)
    if (spellingsOf(names, t).some(s => besideText.includes(s.toLowerCase()))) return null
  return e => {
    const other = pathSegmentsOf(e, names.canon)
    if (!other || other.length !== segments.length) return null
    // Sent to the terminal's own path, `e` must be the terminal's very operation (origin, method, call).
    const { route, pathAndQuery } = term.step
    const repeats =
      bindEvidence([
        entryOperationRequirement(term, { ...e, step: { ...e.step, route, pathAndQuery } }),
        { dimension: 'requestPlane', claim: plane, citation: headersOf(e) },
      ]).bound &&
      canonicalNonAuthQuery(entryRawPath(e)) === query &&
      requestJsonTextOf(e) === body
    if (!repeats) return null
    const swapped = segments.flatMap((s, i) => (s === other[i] ? [] : [[s, other[i]!] as const]))
    if (!swapped.every(([from, to]) => foreign.has(from) && names.own.has(to))) return null
    return swapped.length > 0 ? 'own' : 'again'
  }
}

/** An answered page, with the exchange that returned it. */
interface Page<E> {
  readonly e: E
  readonly json: unknown
}

/** The caller's own-tenant pages after a terminal read. */
interface OwnBaseline<E> {
  /** The first own-tenant page, then every one of them. */
  readonly first: Page<E>
  readonly own: readonly Page<E>[]
  /** The pages the terminal's own request returned afterwards. */
  readonly again: readonly Page<E>[]
  /** A write may have landed between the two reads. */
  readonly written: (a: E, b: E) => boolean
}

/** The own-tenant pages the same caller read after `term`; `null` when none was answered with JSON. */
function ownBaselineOf<E extends Entry>(
  term: E,
  reads: RecordedReads<E>,
  foreign: ReadonlySet<string>,
  names: TenantNames,
): OwnBaseline<E> | null {
  const { entries, follows, sameCred } = reads
  const matches = isEntryReadOperation(term) ? ownTenantReadMatcher(term, foreign, names) : null
  if (!matches) return null
  const pages = { own: [] as Page<E>[], again: [] as Page<E>[] }
  for (const e of entries) {
    if (e === term || e.step.arm === 'control' || e.step.arm === 'cleanup') continue
    if (!isHttp2xx(e.step.status) || !follows(e, term) || !sameCred(e, term)) continue
    const kind = matches(e)
    const reading = kind === null ? null : readBodyJson(e.step)
    if (kind !== null && reading?.kind === 'parsed') pages[kind].push({ e, json: reading.value })
  }
  const first = pages.own.find(p => !pages.own.some(o => follows(p.e, o.e)))
  if (!first) return null
  const read = new Set([term, ...[...pages.own, ...pages.again].map(p => p.e)])
  const writes = entries.filter(e => !read.has(e) && isMutationPossiblyLanded(e))
  // A write before both reads, or after both, changes neither page.
  const written = (a: E, b: E): boolean =>
    writes.some(w => !(follows(a, w) && follows(b, w)) && !(follows(w, a) && follows(w, b)))
  return { first, ...pages, written }
}

/** Whether the caller's own-tenant page explains every one of the `open` values of `term` (see the file header). */
export function explainedByOwnPage<E extends Entry>(
  term: E,
  open: readonly PlacedScalar[],
  reads: RecordedReads<E>,
  foreign: ReadonlySet<string>,
  names: TenantNames,
): boolean {
  const page = ownBaselineOf(term, reads, foreign, names)
  if (!page) return false
  const { first, own, again, written } = page
  const blind = tenantBlind([...foreign, ...names.own], names)
  const order = (a: unknown, b: unknown): number =>
    typeof a === 'number' && typeof b === 'number'
      ? Math.sign(a - b)
      : Math.sign(blind(a).localeCompare(blind(b), 'en', { numeric: true }))
  return open.every(({ at, value }) => {
    const heldBy = (pages: readonly Page<E>[]) =>
      pages.flatMap(({ e, json }) => {
        const v = scalarAt(json, at)
        return v === null ? [] : [{ e, v }]
      })
    const base = scalarAt(first.json, at)
    if (base === null) return false
    if (typeof base === 'boolean' && typeof value === 'boolean') return true
    const mine = heldBy(own)
    const repeated = heldBy(again)
    if (mine.some(o => blind(o.v) === blind(value))) return true
    const still = repeated.some(a => Object.is(a.v, value))
    if (!still && mine.some(o => !Object.is(o.v, base))) return true
    const ticks = (v: unknown): boolean =>
      !Object.is(v, value) && order(value, base) * order(base, v) >= 0
    if (repeated.some(a => ticks(a.v))) return true
    // Only a write can explain what is left, and none does when the two pages differ with no write between them.
    return (
      written(term, first.e) &&
      !repeated.some(a => mine.some(o => blind(o.v) !== blind(a.v) && !written(o.e, a.e)))
    )
  })
}
