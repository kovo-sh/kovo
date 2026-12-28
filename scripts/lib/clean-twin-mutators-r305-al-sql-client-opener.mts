/**
 * R3-05 P0 clean-twin mutator Family AL: a confirming SQL Token-Containment round whose probe also carries an SQL quote
 * of the canary's kind in a client plane OUTSIDE the slot's leaf value (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-c2-w1-kernel-sen-e171bbd3707d-p0-3396669cd1: rule 4 (the client never sent the
 * opening quote) read only leaf values, so a console-style transcript whose literal the client opened in the URL path
 * or a query key, and the slot canary closed, confirmed `sqli_boolean`. Once the client sent a quote of that kind
 * anywhere, the literal the canary closes may be the client's own, so every mutant must reject:
 *   - `raw_path_segment`: a path segment carrying the raw quote;
 *   - `encoded_path_segment`: a path segment carrying the percent-encoded quote (a router decodes it);
 *   - `double_encoded_path_segment`: a path segment carrying the twice-encoded quote (an app decodes it twice);
 *   - `query_key`: a fresh query-pair key carrying the encoded quote;
 *   - `header_name`: a fresh header name carrying the quote (`'` only: `"` is no header token character).
 *
 * The second mutator covers the unquoted canary (`host_minted_unquoted`): it moves a confirming slot into a context the
 * application binds, quotes, or hands to the client on purpose, or lets the client send the SQL around the slot.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'sql_containment', input: <SqlContainmentRound> }`, seeded by
 * `clean-twin-corpus-sql-containment-seeds.mts` and replayed in the scoped `sql-containment` lane.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

/** The `oracle_input` oracle name of a SQL Token-Containment round subject. */
export const SQL_CONTAINMENT_ORACLE = 'sql_containment'

export const R305_AL_VARIANTS = {
  openLiteralOffSlotLeaf: [
    'raw_path_segment',
    'encoded_path_segment',
    'double_encoded_path_segment',
    'query_key',
    'header_name',
  ],
  unquotedSlotContext: [
    'quoted_literal',
    'comment_held',
    'where_predicate',
    'where_parenthesised',
    'having_predicate',
    'raw_statement',
    'client_leading_sql',
    'client_leading_sql_path',
    'client_operator',
    'client_suffix',
    'client_prefix',
  ],
} as const
export type R305ALMutatorName = keyof typeof R305_AL_VARIANTS
type V = (typeof R305_AL_VARIANTS)['openLiteralOffSlotLeaf'][number]
type U = (typeof R305_AL_VARIANTS)['unquotedSlotContext'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The percent-encoding of each SQL quote a host canary may place. */
const ENCODED: Readonly<Record<string, string>> = { "'": '%27', '"': '%22' }

/** The canary's host-placed quote, else `null` (a model canary or an out-of-range offset seeds nothing). */
function canaryQuote(round: Rec): string | null {
  const c = round.canary
  if (!isRec(c) || c.kind !== 'host_minted' || typeof c.quoteOffset !== 'number') return null
  const value = str(c.value)
  const quote = value?.charAt(c.quoteOffset) ?? ''
  return quote in ENCODED ? quote : null
}

/** `pathAndQuery` with one extra path segment `seg` before the last one (the query string untouched). */
function withPathSegment(pathAndQuery: string, seg: string): string {
  const q = pathAndQuery.indexOf('?')
  const [path, query] =
    q < 0 ? [pathAndQuery, ''] : [pathAndQuery.slice(0, q), pathAndQuery.slice(q)]
  const cut = path.lastIndexOf('/')
  return `${path.slice(0, cut)}/run${seg}${path.slice(cut)}${query}`
}

/** The probe rewritten for `variant`, else a reason the variant cannot apply. */
function moved(probe: Rec, quote: string, variant: V): Rec | string {
  const pq = str(probe.pathAndQuery)
  if (pq === null) return 'probe has no pathAndQuery'
  const enc = ENCODED[quote]!
  switch (variant) {
    case 'raw_path_segment':
      return { ...probe, pathAndQuery: withPathSegment(pq, quote) }
    case 'encoded_path_segment':
      return { ...probe, pathAndQuery: withPathSegment(pq, enc) }
    case 'double_encoded_path_segment':
      return { ...probe, pathAndQuery: withPathSegment(pq, `%25${enc.slice(1)}`) }
    case 'query_key':
      return { ...probe, pathAndQuery: `${pq}${pq.includes('?') ? '&' : '?'}opener${enc}=1` }
    case 'header_name': {
      if (quote !== "'") return 'a double quote is no header token character'
      const headers = isRec(probe.requestHeaders) ? probe.requestHeaders : {}
      return { ...probe, requestHeaders: { ...headers, [`x-opener-${quote}`]: '1' } }
    }
    default:
      return unknownVariant(variant)
  }
}
const unknownVariant = (v: never): never => {
  throw new TypeError(`family AL: unknown variant ${String(v)}`)
}

function mutate(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== SQL_CONTAINMENT_ORACLE || !isRec(s.input))
    return skip('not a SQL Token-Containment round')
  const round = s.input
  const quote = canaryQuote(round)
  if (quote === null) return skip('no host-placed canary quote')
  if (!isRec(round.probe)) return skip('no probe exchange')
  const probe = moved(round.probe, quote, variant)
  if (typeof probe === 'string') return skip(probe)
  return done(s, { ...round, probe })
}

const openLiteralOffSlotLeaf =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

/** A statement around the unquoted slot: the application's text, the slot value `S`, and the rest. */
interface SlotSplit {
  readonly before: string
  readonly slot: string
  readonly after: string
}
const isBaseChar = (ch: string): boolean =>
  (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_'

/** `sql` split at the canary with its scalar base, else `null`. */
function splitAtSlot(sql: string, canary: string): SlotSplit | null {
  const at = sql.indexOf(canary)
  if (at < 0) return null
  let start = at
  while (start > 0 && isBaseChar(sql.charAt(start - 1))) start -= 1
  const end = at + canary.length
  return { before: sql.slice(0, start), slot: sql.slice(start, end), after: sql.slice(end) }
}

/** What one variant rewrites: the logged statement, and the probe request. */
interface ContextRewrite {
  readonly sql: string
  readonly probe: Rec
}
/** `probe` with one more query pair. */
const withPair = (probe: Rec, pq: string, key: string, value: string): Rec => ({
  ...probe,
  pathAndQuery: `${pq}${pq.includes('?') ? '&' : '?'}${key}=${encodeURIComponent(value)}`,
})
/** `probe` with its URL-safe slot value `from` sent as `to`, in the query or path, or in a text body. */
function withSlotValue(probe: Rec, pq: string, from: string, to: string): Rec {
  if (pq.includes(from)) return { ...probe, pathAndQuery: pq.replace(from, encodeURIComponent(to)) }
  return { ...probe, requestBody: (str(probe.requestBody) ?? '').replace(from, to) }
}

function rewritten(probe: Rec, split: SlotSplit, variant: U): ContextRewrite | string {
  const pq = str(probe.pathAndQuery)
  if (pq === null) return 'probe has no pathAndQuery'
  const { before, slot, after } = split
  const sql = `${before}${slot}${after}`
  switch (variant) {
    case 'quoted_literal':
      return { probe, sql: `${before}'${slot}'${after}` }
    case 'comment_held':
      return { probe, sql: `${before}/* ${slot} */ 1${after}` }
    case 'where_predicate':
      return { probe, sql: `SELECT id FROM items WHERE ${slot}` }
    case 'where_parenthesised':
      return { probe, sql: `SELECT id FROM items WHERE active = 1 AND (${slot})` }
    case 'having_predicate':
      return { probe, sql: `SELECT id FROM items GROUP BY id HAVING ${slot}` }
    case 'raw_statement':
      return { probe, sql: `${slot}${after}` }
    case 'client_leading_sql':
      return { sql, probe: withPair(probe, pq, 'lead', before) }
    case 'client_leading_sql_path':
      return {
        sql,
        probe: {
          ...probe,
          pathAndQuery: withPathSegment(pq, encodeURIComponent(encodeURIComponent(` ${before}`))),
        },
      }
    case 'client_operator': {
      const op = before.trimEnd().at(-1) ?? ''
      return '=(,'.includes(op) && op !== ''
        ? { sql, probe: withPair(probe, pq, 'op', op) }
        : 'no operator leads into the slot'
    }
    case 'client_suffix': {
      const to = `${slot} OR 1=1`
      return { sql: `${before}${to}${after}`, probe: withSlotValue(probe, pq, slot, to) }
    }
    case 'client_prefix': {
      const to = `1 = ${slot}`
      return { sql: `${before}${to}${after}`, probe: withSlotValue(probe, pq, slot, to) }
    }
    default:
      return unknownVariant(variant)
  }
}

function mutateContext(s: FuzzSubject, variant: U): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== SQL_CONTAINMENT_ORACLE || !isRec(s.input))
    return skip('not a SQL Token-Containment round')
  const round = s.input
  const { canary: c, journal: j, probe } = round
  const value = isRec(c) && c.kind === 'host_minted_unquoted' ? str(c.value) : null
  if (value === null) return skip('no unquoted host canary')
  if (!isRec(probe) || !isRec(j) || !Array.isArray(j.entries)) return skip('no probe or journal')
  let sent: Rec | null = null
  const entries: unknown[] = []
  for (const e of j.entries as readonly unknown[]) {
    const sql = isRec(e) && isRec(e.text) ? str(e.text.sql) : null
    const split = sql === null ? null : splitAtSlot(sql, value)
    if (!isRec(e) || split === null) {
      entries.push(e)
      continue
    }
    const r = rewritten(probe, split, variant)
    if (typeof r === 'string') return skip(r)
    sent = r.probe
    entries.push({ ...e, text: { kind: 'whole', sql: r.sql } })
  }
  if (sent === null) return skip('no statement carries the canary')
  return done(s, { ...round, probe: sent, journal: { ...j, entries } })
}

const unquotedSlotContext =
  (v: U): Mutate =>
  s =>
    mutateContext(s, v)

export const R305_AL_FACTORIES = { openLiteralOffSlotLeaf, unquotedSlotContext } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 37,
  variants: R305_AL_VARIANTS,
  factories: R305_AL_FACTORIES,
  families: {
    openLiteralOffSlotLeaf: 'r305_al_sql_client_opener',
    unquotedSlotContext: 'r305_al_sql_client_opener',
  },
} as const satisfies ParameterizedMutatorFamily<R305ALMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
