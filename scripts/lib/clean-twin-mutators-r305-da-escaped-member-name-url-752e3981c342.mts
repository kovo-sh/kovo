/**
 * R3-05 P0 clean-twin mutator Family DA: the 401/403 control of a confirming `signed_url_mint` pair itself mints the
 * signed URL, held as an escaped JSON member name (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-c60-8fd3ef545-a465c6a9933c-p0-4778537949: the kernel read URLs from member values
 * and from the raw text, which shows no `https://` once the body escapes it, so such a control read as clean. Each
 * mutant adds every probe URL to the control body as a member name, with a true `Content-Length`. Every mutant must
 * reject:
 *   - `solidus`: a top-level member, slashes escaped as `\/`;
 *   - `unicode`: the same member, slashes escaped as `\u002f`;
 *   - `nested`: the member sits in an object inside a list.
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
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DA_VARIANTS = {
  mintControlUrlAsMemberName: ['solidus', 'unicode', 'nested'],
} as const
type V = (typeof R305_DA_VARIANTS)['mintControlUrlAsMemberName'][number]

const SHAPE: {
  readonly [K in V]: { readonly slash: string; readonly hold: (minted: Rec) => Rec }
} = {
  solidus: { slash: '\\/', hold: minted => minted },
  unicode: { slash: '\\u002f', hold: minted => minted },
  nested: { slash: '\\/', hold: minted => ({ uploads: [{ pending: minted }] }) },
}

const mintControlUrlAsMemberName =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'signed_url_mint' || !isRec(s.input))
      return skip('not a signed_url_mint oracle input')
    const { control, probe } = s.input
    if (!isRec(control) || !isRec(probe)) return skip('no control and probe exchange')
    if (control.status !== 401 && control.status !== 403) return skip('the control is not denied')
    const body = parseObject(control.responseBody)
    if (body === null) return skip('control response is not a JSON object body')
    const urls = probeUrls(probe)
    if (urls.length === 0) return skip('probe carries no whole-value https URL')
    const { slash, hold } = SHAPE[v]
    const held = hold(Object.fromEntries(urls.map(url => [url, 'pending'])))
    if (Object.keys(held).some(k => k in body)) return skip('the control already holds the member')
    const responseBody = JSON.stringify({ ...body, ...held }).replaceAll('/', () => slash)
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
  variants: R305_DA_VARIANTS,
  factories: { mintControlUrlAsMemberName },
  families: { mintControlUrlAsMemberName: 'r305_da_escaped_member_name_url' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DA_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
