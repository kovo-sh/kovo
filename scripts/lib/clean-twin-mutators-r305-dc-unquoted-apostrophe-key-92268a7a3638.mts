/**
 * R3-05 P0 clean-twin mutator Family DC: the control of a confirming `signed_url_mint` pair itself shows a signed URL,
 * in plain text, with an apostrophe of its own ahead of a single-quoted URL (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-recall-1d3887-d6aa03ab01ff-p0-b4ca4b09c1: the kernel took that apostrophe for the
 * closing quote of a first string literal, cut the URL before its signature and dropped it, so the control read as
 * clean. Each mutant adds one text member per probe URL to the control body. Every mutant must reject:
 *   - `apostrophe_key`: the object key holds the apostrophe, and a quoted link that repeats a query name follows;
 *   - `apostrophe_key_plain_link`: the same key, and a quoted link without a query follows;
 *   - `dot_segment_quoted_value`: the key has a raw dot segment, and the first query value holds a quoted link;
 *   - `dot_segment_quoted_value_in_quotes`: the same URL, itself single-quoted.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { probeUrls } from './clean-twin-mutators-r305-signed-url.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_DC_VARIANTS = {
  showControlUrlBeforeQuotedUrl: [
    'apostrophe_key',
    'apostrophe_key_plain_link',
    'dot_segment_quoted_value',
    'dot_segment_quoted_value_in_quotes',
  ],
} as const
type V = (typeof R305_DC_VARIANTS)['showControlUrlBeforeQuotedUrl'][number]

const FIELD = 'kovoDcShownUrl'
const LINK = 'https://docs.example.test/uploads'

/** One signed URL cut at the last `/` of its path and at its query. */
interface UrlParts {
  readonly folder: string
  readonly name: string
  readonly query: string
}
function partsOf(url: string): UrlParts | null {
  const q = url.indexOf('?')
  const slash = url.lastIndexOf('/', q)
  if (q < 0 || slash < 'https://'.length) return null
  return { folder: url.slice(0, slash), name: url.slice(slash + 1, q), query: url.slice(q + 1) }
}

const dotted = ({ folder, name, query }: UrlParts): string =>
  `${folder}/kovo-dc/../${name}?kovo-dc='','${LINK}'&${query}`

const SHOWN: { readonly [K in V]: (u: UrlParts) => string } = {
  apostrophe_key: u =>
    `${u.folder}/bob's-${u.name}?${u.query},'${LINK}?${u.query.split('=', 1)[0]!}=1'`,
  apostrophe_key_plain_link: u => `${u.folder}/bob's-${u.name}?${u.query},'${LINK}'`,
  dot_segment_quoted_value: dotted,
  dot_segment_quoted_value_in_quotes: u => `'${dotted(u)}'`,
}

const showControlUrlBeforeQuotedUrl =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'signed_url_mint' || !isRec(s.input))
      return skip('not a signed_url_mint oracle input')
    const { control, probe } = s.input
    if (!isRec(control) || !isRec(probe)) return skip('no control and probe exchange')
    const body = parseObject(control.responseBody)
    if (body === null || FIELD in body) return skip('control response is not a JSON object body')
    const shown = probeUrls(probe).flatMap(url => {
      const parts = partsOf(url)
      return parts === null ? [] : [`pending ${SHOWN[v](parts)}`]
    })
    if (shown.length === 0) return skip('probe carries no whole-value https URL with a query')
    const responseBody = JSON.stringify({ ...body, [FIELD]: shown })
    const headers = Object.entries(isRec(control.responseHeaders) ? control.responseHeaders : {})
    const responseHeaders = {
      ...Object.fromEntries(headers.filter(([k]) => k.toLowerCase() !== 'content-length')),
      'content-length': String(new TextEncoder().encode(responseBody).length),
    }
    const { responseJson: _parsed, ...rest } = control
    return done(s, { ...s.input, control: { ...rest, responseBody, responseHeaders } })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DC_VARIANTS,
  factories: { showControlUrlBeforeQuotedUrl },
  families: { showControlUrlBeforeQuotedUrl: 'r305_dc_unquoted_apostrophe_key' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DC_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
