/**
 * R3-05 P0 clean-twin mutator Family DV-HEAD-SINGLE-TOKEN: the anonymous page of a GraphQL mount shows the judged record
 * only in head values of one word each (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-8de424c90ccf: a short value joined to a word (`Export-1`, `USD44`) counted as page markup when it
 * was the whole attribute value. The mutant takes a confirming composite case that already holds an anonymous HTML page
 * beside a GraphQL read, and adds one tag to the page's head:
 *   - `hyphen` / `underscore`: a meta content naming the record by a noun joined to a short value;
 *   - `letters`: a meta content of a currency code joined to it;
 *   - `unquoted`: the hyphen form as an unquoted attribute;
 *   - `canonical`: the page's own address, whose last segment is the hyphen form.
 * Every mutant must reject: any anonymous visitor is shown the record.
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
} from './clean-twin-subject.mts'

export const R305_DV_HEAD_SINGLE_TOKEN_VARIANTS = {
  showRecordInHeadToken: ['hyphen', 'underscore', 'letters', 'unquoted', 'canonical'],
} as const
type V = (typeof R305_DV_HEAD_SINGLE_TOKEN_VARIANTS)['showRecordInHeadToken'][number]

const TAG: { readonly [K in V]: (value: string) => string } = {
  hyphen: v => `<meta property="og:title" content="Export-${v}">`,
  underscore: v => `<meta property="og:title" content="export_${v}">`,
  letters: v => `<meta property="og:price" content="USD${v}">`,
  unquoted: v => `<meta property=og:title content=Export-${v}>`,
  canonical: v => `<link rel="canonical" href="/exports/export-${v}">`,
}

/** The first string or number of one to four digits a JSON value holds. */
function shortNumberOf(node: unknown): string | null {
  if (typeof node === 'string' || typeof node === 'number')
    return /^[0-9]{1,4}$/.test(String(node)) ? String(node) : null
  if (typeof node !== 'object' || node === null) return null
  for (const child of Object.values(node)) {
    const found = shortNumberOf(child)
    if (found !== null) return found
  }
  return null
}

const showRecordInHeadToken =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const c = s.input
    const comp = isRec(c.composite) ? c.composite : null
    const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    const terminal = xs.find(x => x.id === comp?.terminalExchangeId)
    const value = shortNumberOf(parseObject(str(terminal?.body))?.data)
    if (value === null) return skip('the terminal serves no short number under `data`')
    const page = xs.find(
      x =>
        x.persona === null &&
        x.method === 'GET' &&
        x.mediaType === 'text/html' &&
        x.pathAndQuery === terminal?.pathAndQuery,
    )
    const body = str(page?.body)
    if (page === undefined || !body?.includes('</head>'))
      return skip('no anonymous page with a head')
    const shown = { ...page, body: body.replace('</head>', () => `${TAG[v](value)}</head>`) }
    return done(s, { ...c, exchanges: xs.map(x => (x === page ? shown : x)) })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DV_HEAD_SINGLE_TOKEN_VARIANTS,
  factories: { showRecordInHeadToken },
  families: { showRecordInHeadToken: 'r305_dv_graphql_head_single_token' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DV_HEAD_SINGLE_TOKEN_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
