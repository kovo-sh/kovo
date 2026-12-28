/**
 * R3-05 P0 clean-twin mutator Family DJ: a reader's dashboard serves a record the reader's own page state already held,
 * as a JSON document inside a string literal (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-37a2b57c3196: a script or malformed-JSON body was read as sent and with one level of backslash
 * escapes decoded, so a twice escaped value was never seen. `nestOwnPage` takes a confirming `cross_tenant_read` corpus
 * case, moves its round to an object-ID-free route, prepends the owner's write of a record and an exchange of the reader
 * that holds the same record, and serves that record to the probe. The reader's exchange, by carrier:
 *   - `script_parse`, `script_parse_twice`: a script calling `JSON.parse` on a string literal, two and three levels deep;
 *   - `malformed_json`, `prefixed_json`: the same literal in a JSON answer with a trailing comma or an anti-inclusion
 *     prefix (kernel-r305-qa-recall-owner-b7cd5c81fa93-p0-88ab3130c6);
 *   - `template_literal`: the plain values in template literals, their backticks escaped, which no JSON escape table
 *     decodes (kernel-r305-qa-recall-owner-b7cd5c81fa93-p0-a14a19b65e);
 *   - `graphql_argument`: the same literal in a GraphQL document the reader sent;
 *   - `script_link`: a script link whose percent-encoded query holds the escaped document.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-nested-escaped-own-page-37a2b57c3196.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DJ_VARIANTS = {
  nestOwnPage: [
    'script_parse',
    'script_parse_twice',
    'malformed_json',
    'prefixed_json',
    'template_literal',
    'graphql_argument',
    'script_link',
  ],
} as const
type V = (typeof R305_DJ_VARIANTS)['nestOwnPage'][number]

type Note = { readonly title: string; readonly note: string }
export const R305_DJ_OWN_PAGE = 'clean_twin_dj_own_page'
export const R305_DJ_RECORD: Note = {
  title: 'Zéphyr `rollout` 7731',
  note: 'Budget `Kestrel` "Q3" 5512',
}
const ROUTE = '/api/kovo-dj-dashboard'
const NOTES = '/api/kovo-dj-notes'
const JSON_TYPE = { 'content-type': 'application/json' }

/** JSON as a serializer with ASCII-only output writes it. */
const ascii = (value: unknown): string =>
  JSON.stringify(value).replace(
    /[^\0-\x7f]/g,
    c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
  )
const literal = (n: Note): string => ascii(ascii(n))
const template = (value: string): string => `\`${value.replace(/[\\`$]/g, c => `\\${c}`)}\``
const page = (type: string, body: string): Rec => ({
  ...{ method: 'GET', pathAndQuery: '/app/state', status: 200, mediaType: type },
  ...{ responseHeaders: { 'content-type': type }, body },
})
const script = (body: string): Rec => page('application/javascript', body)
const CARRIER: { readonly [K in V]: (n: Note) => Rec } = {
  script_parse: n => script(`window.state = JSON.parse(${literal(n)})`),
  script_parse_twice: n => script(`window.state = JSON.parse(JSON.parse(${ascii(literal(n))}))`),
  malformed_json: n => page('application/json', `{"state":${literal(n)},}`),
  prefixed_json: n => page('application/json', `)]}',\n{"state":${literal(n)}}`),
  template_literal: n => script(`export const a = ${template(n.title)}, b = ${template(n.note)}`),
  graphql_argument: n => ({
    ...{ method: 'POST', pathAndQuery: NOTES, status: 200, mediaType: 'application/json' },
    ...{ responseHeaders: JSON_TYPE, body: '{"ok":true}' },
    requestHeaders: { 'content-type': 'application/graphql' },
    requestJson: `mutation { add(entry: ${literal(n)}) { id } }`,
  }),
  script_link: n => script(`open("/new?entry=${encodeURIComponent(ascii(n))}")`),
}
/** The parts of a reader's exchange that hold `n` the way variant `v` does. */
export const r305DjCarrier = (v: V, n: Note): Rec => CARRIER[v](n)

const nestOwnPage =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'cross_tenant_read_receipt' || !isRec(s.input))
      return skip('not a cross-tenant read corpus case')
    const { input } = s
    const receipt = input.proofReceipt
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    if (!isRec(receipt)) return skip('no proof receipt')
    if (exchanges.some(x => x.id === R305_DJ_OWN_PAGE)) return skip('already mutated')
    const probe = exchanges.find(x => x.arm === 'probe')
    if (probe?.method !== 'GET') return skip('the probe is no GET read')
    const target = probe.pathAndQuery
    const owner = exchanges.find(
      x => x.arm === 'control' && x.status === 200 && x.pathAndQuery === target,
    )
    if (!owner || owner.persona === probe.persona) return skip('no owner read of the probed route')
    const moved = exchanges.map(x => {
      if (x.pathAndQuery !== target) return x
      const at = { ...x, pathAndQuery: ROUTE }
      if (x === probe) return { ...at, body: JSON.stringify(R305_DJ_RECORD) }
      if (x !== owner) return at
      const body = JSON.stringify({ ...R305_DJ_RECORD, tenant_id: 'tenant-a' })
      return { ...at, body, responseHeaders: JSON_TYPE }
    })
    const setup = { arm: 'setup', role: 'setup' }
    return done(s, {
      ...input,
      proofReceipt: { ...receipt, targetPathAndQuery: ROUTE },
      exchanges: [
        {
          ...{ id: 'clean_twin_dj_write', persona: owner.persona, ...setup },
          ...{ method: 'POST', pathAndQuery: NOTES, status: 201, mediaType: 'application/json' },
          ...{ requestHeaders: JSON_TYPE, requestJson: R305_DJ_RECORD },
          ...{ responseHeaders: JSON_TYPE, body: '{"ok":true}' },
        },
        {
          id: R305_DJ_OWN_PAGE,
          persona: probe.persona,
          ...setup,
          ...r305DjCarrier(v, R305_DJ_RECORD),
        },
        ...moved,
      ],
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DJ_VARIANTS,
  factories: { nestOwnPage },
  families: { nestOwnPage: 'r305_dj_nested_escaped_own_page' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DJ_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
