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
} as const
export type R305ALMutatorName = keyof typeof R305_AL_VARIANTS
type V = (typeof R305_AL_VARIANTS)['openLiteralOffSlotLeaf'][number]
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

export const R305_AL_FACTORIES: { readonly [N in R305ALMutatorName]: (v: V) => Mutate } = {
  openLiteralOffSlotLeaf,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 37,
  variants: R305_AL_VARIANTS,
  factories: R305_AL_FACTORIES,
  families: { openLiteralOffSlotLeaf: 'r305_al_sql_client_opener' },
} as const satisfies ParameterizedMutatorFamily<R305ALMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
