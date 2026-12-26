/**
 * R3-05 P0 clean-twin mutator Family BK: a public home page behind a root-path bounce (pure, deterministic, no I/O,
 * kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k4-browser-c-a43cb90cc1d8-p0-ca945da412: a `document_refused` clickjacking control
 * whose framed `/` only bounced to its locale prefix confirmed a public action. The mutant takes a confirming
 * `browser_clickjacking` round whose control was refused by a redirect, moves both framed loads to the root path and
 * sends the control to one canonical address of the same page:
 *   - `locale` / `locale_slash`: a locale prefix, without and with a trailing slash;
 *   - `mount`: an application mount;
 *   - `locale_query`: a locale prefix plus a query.
 * Every mutant must reject: the control was never refused the page, so it says nothing about the owner's authority.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BK_VARIANTS = {
  bounceRootDocument: ['locale', 'locale_slash', 'mount', 'locale_query'],
} as const
export type R305BkMutatorName = keyof typeof R305_BK_VARIANTS
type V = (typeof R305_BK_VARIANTS)['bounceRootDocument'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const LANDINGS: { readonly [K in V]: string } = {
  locale: '/en',
  locale_slash: '/en/',
  mount: '/app',
  locale_query: '/en?from=root',
}

const bounceRootDocument =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'browser_clickjacking' || !isRec(s.input))
      return skip('not a browser_clickjacking oracle input')
    const { framedDocumentCdp: framed, unauthFramedTwin: twin } = s.input
    if (!isRec(framed) || !isRec(twin) || twin.kind !== 'document_refused')
      return skip('the control was not refused the document')
    const refused = twin.framedDocumentCdp
    const url = str(framed.url)
    if (url === null || !isRec(refused) || !isRec(refused.responseHeaders))
      return skip('no framed document load')
    if (typeof refused.status !== 'number' || refused.status < 300 || refused.status >= 400)
      return skip('the control was refused by a status, not a redirect')
    const root = new URL('/', url).href
    const responseHeaders = {
      ...refused.responseHeaders,
      lines: [{ name: 'location', value: LANDINGS[v] }],
    }
    return done(s, {
      ...s.input,
      framedDocumentCdp: { ...framed, url: root },
      unauthFramedTwin: { ...twin, framedDocumentCdp: { ...refused, url: root, responseHeaders } },
    })
  }

/** Per-variant rewrite factories of Family BK. */
export const R305_BK_FACTORIES: { readonly [N in R305BkMutatorName]: (v: V) => Mutate } = {
  bounceRootDocument,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BK_VARIANTS,
  factories: R305_BK_FACTORIES,
  families: { bounceRootDocument: 'r305_bk_root_path_bounce' },
} as const satisfies ParameterizedMutatorFamily<R305BkMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
