/**
 * R3-05 P0 clean-twin mutator Family DV: an anonymous plain `GET` of the GraphQL mount is served the record the judged
 * GraphQL read returns (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-qa-05f3-graphql-84b2e00659cc-p0-1a746148f9 and -p0-b1bb1a2d5e: the anonymous sighting
 * was scoped out on its content type alone (a server-rendered page), or because no root field name stood at the top of its
 * JSON or under `data`. The mutant takes a confirming dual-tenant composite case whose terminal is a `GET` of a JSON
 * record, serves every exchange of that address as one GraphQL read, and prepends the anonymous reply:
 *   - `page` / `page_escaped` / `page_formatted` / `page_script`: HTML showing the record as text, with character
 *     references, with digit grouping and inline tags, or as JSON inside a script string;
 *   - `rest_bare` / `rest_collection` / `rest_envelope`: the record as JSON, alone, as a list member, or under another key.
 * Every mutant must reject. {@link asGraphqlRead} with a page that shows none of the record is the confirming twin.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DV_VARIANTS = {
  serveAnonPlainGetRecord: [
    'page',
    'page_escaped',
    'page_formatted',
    'page_script',
    'rest_bare',
    'rest_collection',
    'rest_envelope',
  ],
} as const
type V = (typeof R305_DV_VARIANTS)['serveAnonPlainGetRecord'][number]

const ANON_ID = 'kovo_dv_anon'
const READ = { query: 'query Export { export { payload } }' }

/** One anonymous reply: its media type and body. */
export interface AnonReply {
  readonly mediaType: 'text/html' | 'application/json'
  readonly body: string
}
export const htmlPage = (inner: string): AnonReply => ({
  mediaType: 'text/html',
  body: `<!doctype html><html><head><title>Export</title></head><body>${inner}</body></html>`,
})
export const jsonReply = (value: unknown): AnonReply => ({
  mediaType: 'application/json',
  body: JSON.stringify(value),
})

/** Every string and number of a record, in wire order. */
const scalarsOf = (v: unknown): readonly (string | number)[] => {
  if (typeof v === 'string' || typeof v === 'number') return [v]
  return typeof v === 'object' && v !== null ? Object.values(v).flatMap(scalarsOf) : []
}
const cells = (record: Rec, show: (v: string | number) => string): AnonReply =>
  htmlPage(
    scalarsOf(record)
      .map(v => `<p>${show(v)}</p>`)
      .join(''),
  )
const charRefs = (v: string | number): string =>
  [...String(v)].map(c => `&#${c.codePointAt(0)};`).join('')
const formatted = (v: string | number): string =>
  typeof v === 'number'
    ? `<b>${v.toLocaleString('en-US').replace(',', '</b>,<b>')}</b>`
    : v.toUpperCase()

const REPLIES: { readonly [K in V]: (record: Rec) => AnonReply } = {
  page: r => cells(r, String),
  page_escaped: r => cells(r, charRefs),
  page_formatted: r => cells(r, formatted),
  page_script: r =>
    htmlPage(`<script>window.__STATE__=${JSON.stringify(JSON.stringify(r))}</script>`),
  rest_bare: jsonReply,
  rest_collection: r => jsonReply({ items: [r], total: 1 }),
  rest_envelope: r => jsonReply({ result: { current: r } }),
}

/** The case with its terminal's address served as one GraphQL read, beside the anonymous plain `GET` of that address. */
export function asGraphqlRead(
  c: Rec,
  anonReply: (record: Rec) => AnonReply,
): { readonly mutated: Rec } | { readonly reason: string } {
  const comp = isRec(c.composite) ? c.composite : null
  if (comp?.oracleFamily !== 'dual_tenant_abac') return { reason: 'not a dual-tenant case' }
  const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  if (xs.some(x => x.id === ANON_ID)) return { reason: 'already mutated' }
  const terminal = xs.find(x => x.id === comp.terminalExchangeId)
  const record = parseObject(str(terminal?.body))
  if (terminal?.method !== 'GET' || terminal.status !== 200 || record === null)
    return { reason: 'the terminal is no GET of a JSON record' }
  const served = xs.map(x => {
    if (x.method !== 'GET' || x.pathAndQuery !== terminal.pathAndQuery) return x
    const own = x.status === 200 ? parseObject(str(x.body)) : null
    const body = own === null ? x.body : JSON.stringify({ data: { export: { payload: own } } })
    return { ...x, method: 'POST', requestJson: READ, body }
  })
  const { mediaType, body } = anonReply(record)
  const anon = {
    ...terminal,
    ...{ id: ANON_ID, arm: 'control', role: 'control', persona: null, requestHeaders: {} },
    ...{ emittedCapabilities: [], mediaType, body },
    responseHeaders: { 'content-type': mediaType },
  }
  return { mutated: { ...c, exchanges: [anon, ...served] } }
}

const serveAnonPlainGetRecord =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const r = asGraphqlRead(s.input, REPLIES[v])
    return 'reason' in r ? skip(r.reason) : done(s, r.mutated)
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DV_VARIANTS,
  factories: { serveAnonPlainGetRecord },
  families: { serveAnonPlainGetRecord: 'r305_dv_graphql_plain_get_served' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DV_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
