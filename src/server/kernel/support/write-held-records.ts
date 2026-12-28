/**
 * Which record a write, a readback or a page names, for the write-held predicate (`write-held.ts`; `layer: kernel`, pure,
 * sync, zero-I/O). Every reading here is credit polarity: `null` whenever the wire does not name one record for sure, so a
 * clean-up of a record that is not provably the credited one explains nothing.
 */
import { decodeHtmlWireCharRefs } from '../../core/http/html-wire-codec.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { foldIdentityText } from './entity-handle.ts'
import { htmlElementSpans, type HtmlElementSpan } from './html-element-spans.ts'
import { principalPlanesOf, sealedResponseJsonReadings } from './principal-planes.ts'
import { isRecordIdKey } from './tenancy-record-id-keys.ts'

export const segmentsOf = (f: FactExchange): readonly string[] =>
  (f.pathAndQuery.split('?', 1)[0] ?? '').split('/').filter(Boolean)

export const isPrefix = (prefix: readonly string[], path: readonly string[]): boolean =>
  prefix.every((segment, i) => path[i] === segment)

/** Every raw spelling under which a scalar leaf of `root` is `id` by the identity fold (`null`: the walk was cut). */
export function leafSpellings(root: unknown, id: string): ReadonlySet<string> | null {
  const want = foldIdentityText(id)
  if (want === null) return null
  const found = new Set<string>()
  const walked = walkJsonBounded(
    root,
    leafVisitor(v => {
      if (foldIdentityText(String(v)) === want) found.add(String(v))
    }),
  )
  return walked.kind === 'complete' ? found : null
}

/** Every sealed JSON reading of `f`'s response (both of a repeated key); `null` when cut, or when `f` served no JSON. */
export function jsonReadingsOf(f: FactExchange): readonly unknown[] | null {
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind === 'cut' || sealed.readings.length === 0) return null
  return sealed.readings.every(r => r !== null && typeof r === 'object') ? sealed.readings : null
}

/** The scalar values under `record`'s own-id keys. */
export const ownIdsOf = (record: Record<string, unknown>): readonly string[] =>
  Object.entries(record).flatMap(([k, v]) =>
    isRecordIdKey(k) && (typeof v === 'string' || typeof v === 'number') ? [String(v)] : [],
  )

/** The HTML elements that hold one row of a listing. */
// @syntactic-regex: wire-grammar WHATWG HTML §4.4.8 `li` and §4.9.8 `tr` — closed set
const ROW_ELEMENTS: ReadonlySet<string> = new Set(['li', 'tr'])

/**
 * The ids of the rows that show `canary` on a server-rendered `page` (`recall-e53bf073c9`), as its own links spell them: an
 * item link points directly or further below the page's own path (`/app/contacts/41` on `/app/contacts`). Each occurrence
 * of `canary` must sit in the text or attributes of an item link, or else in the innermost row element, which must nest no
 * other row and whose item links must all name one id. `null` for unbalanced markup, a page that sets its own link base, or any
 * occurrence that no row names (a flash message beside the list).
 */
function linkedRowIdsOf(page: FactExchange, canary: string): readonly string[] | null {
  const { response } = principalPlanesOf(page)
  if (response.kind !== 'whole' || canary === '') return null
  const { text } = response
  const spans = htmlElementSpans(text)
  if (spans === null || spans.some(s => s.name === 'base')) return null
  const base = segmentsOf(page)
  const itemOf = (s: HtmlElementSpan): string | null => {
    const href = s.name === 'a' ? s.attributes.find(a => a.name === 'href')?.value : undefined
    if (href === undefined) return null
    let url: URL
    try {
      url = new URL(decodeHtmlWireCharRefs(href), new URL(page.pathAndQuery, page.origin))
    } catch {
      return null // an unparseable link names no item
    }
    const at = url.pathname.split('/').filter(Boolean)
    if (url.origin !== page.origin || !isPrefix(base, at)) return null
    return at[base.length] ?? null
  }
  const within = (outer: HtmlElementSpan): readonly HtmlElementSpan[] =>
    spans.filter(s => s !== outer && s.start >= outer.start && s.end <= outer.end)
  const ids = new Set<string>()
  for (let at = text.indexOf(canary); at >= 0; at = text.indexOf(canary, at + 1)) {
    const around = spans.filter(s => s.start <= at && at + canary.length <= s.end)
    const holder = around.findLast(s => ROW_ELEMENTS.has(s.name) || itemOf(s) !== null)
    if (holder === undefined) return null
    const inside = within(holder)
    if (inside.some(s => ROW_ELEMENTS.has(s.name))) return null
    const named = new Set([holder, ...inside].flatMap(s => itemOf(s) ?? []))
    if (named.size !== 1) return null
    for (const id of named) ids.add(id)
  }
  return ids.size > 0 ? [...ids] : null
}

/**
 * The own ids of every record that shows `canary` at `key` (`null`: at any key) in `readback`: the innermost object around
 * each such leaf.
 * `null` unless every JSON reading was walked whole, names the same non-empty id set, and gives each of those records
 * exactly one own id (a leaf outside any record, or a record with no id or several, names no row for sure). A
 * server-rendered page names its rows by their links ({@link linkedRowIdsOf}).
 */
export function canaryRowIdsOf(
  readback: FactExchange,
  canary: string,
  key: string | null,
): readonly string[] | null {
  const idsIn = (root: unknown): ReadonlySet<string> | null => {
    const ids = new Set<string>()
    const enclosing: Record<string, unknown>[] = []
    let ambiguous = false
    const walked = walkJsonBounded(
      root,
      leafVisitor(
        (value, at) => {
          if (value !== canary || (key !== null && at !== key)) return
          const record = enclosing.at(-1)
          const own = record === undefined ? [] : ownIdsOf(record)
          if (own.length === 1) ids.add(own[0]!)
          else ambiguous = true
        },
        {
          // Called on entry to every object, so it opens the record that `onObjectEnd` closes.
          skipObject: record => {
            enclosing.push(record)
            return false
          },
          onObjectEnd: () => void enclosing.pop(),
        },
      ),
    )
    return walked.kind === 'complete' && !ambiguous && ids.size > 0 ? ids : null
  }
  const json = jsonReadingsOf(readback)
  // A page has no keys, so only a claim over any key reads one.
  if (json === null) return key === null ? linkedRowIdsOf(readback, canary) : null
  const [first, ...rest] = json.map(idsIn)
  if (!first) return null
  const agrees = rest.every(ids => ids?.size === first.size && [...ids].every(id => first.has(id)))
  return agrees ? [...first] : null
}

/** The one row of `readback` that shows `canary`, by own id ({@link canaryRowIdsOf}; `null` for none or several). */
export const soleRowShowing = (readback: FactExchange, canary: string): string | null => {
  const rows = canaryRowIdsOf(readback, canary, null)
  return rows?.length === 1 ? rows[0]! : null
}

/**
 * The one row the probe created, as the wire names it: the sole own id of the outermost records of the probe's response
 * (an object nested in a record, such as its parent, never counts) that the readback shows and the read before the probe
 * does not hold anywhere, in any letter case. `null` when any of the three is unreadable, or when no id or several qualify.
 */
export function createdRowId(
  probe: FactExchange,
  before: FactExchange,
  readback: FactExchange,
): string | null {
  const [made, was, now] = [probe, before, readback].map(jsonReadingsOf)
  if (!made || !was || !now) return null
  const ids = new Set<string>()
  const ownIds = leafVisitor(() => undefined, {
    skipObject: record => {
      const own = ownIdsOf(record)
      for (const id of own) ids.add(id)
      return own.length > 0
    },
  })
  if (!made.every(r => walkJsonBounded(r, ownIds).kind === 'complete')) return null
  const fresh = [...ids].filter(
    id =>
      was.every(r => leafSpellings(r, id)?.size === 0) &&
      now.every(r => leafSpellings(r, id)?.has(id) === true),
  )
  return fresh.length === 1 ? fresh[0]! : null
}

/** The own ids of each outermost record of `root`, and whether a list holds a record beside or above one (`null`: cut). */
export function outermostRecords(
  root: unknown,
): { readonly records: readonly (readonly string[])[]; readonly listed: boolean } | null {
  const records: (readonly string[])[] = []
  let listed = Array.isArray(root)
  const walked = walkJsonBounded(
    root,
    leafVisitor(() => undefined, {
      onEntry: (_key, value) => {
        if (Array.isArray(value) && value.some(x => x !== null && typeof x === 'object'))
          listed = true
        return 'descend'
      },
      skipObject: record => {
        const own = ownIdsOf(record)
        if (own.length > 0) records.push(own)
        return own.length > 0
      },
    }),
  )
  return walked.kind === 'complete' ? { records, listed } : null
}

/**
 * The own ids of the sole outermost record of `root` when no list holds a record beside or above it (a list inside the
 * record never counts). `null` for a collection, for several records, for none, or when the walk was cut.
 */
export function singletonIds(root: unknown): readonly string[] | null {
  const outer = outermostRecords(root)
  return outer !== null && !outer.listed && outer.records.length === 1 ? outer.records[0]! : null
}
