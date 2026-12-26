/**
 * R3-05 P0 clean-twin mutator Family BK: sibling views the after-reader never made (pure, deterministic, no I/O,
 * kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k4-browser-c-a43cb90cc1d8-p0-f08dd8d6ff: an app that serves each reader a bounded
 * number of opens answers the last read of a live object `404`. The creator's reads of the older sibling cleared the
 * view-limit control, so a `DELETE` that was refused and changed nothing confirmed. The mutant takes a confirming
 * `removal_readback` round and turns every uncited read of the sibling into one that says nothing about the reader's own
 * budget:
 *   - `other_reader`: another persona of the tenant, under its own credential;
 *   - `other_header`: another non-credential request header;
 *   - `other_query`: another query string.
 * Every mutant must reject: the reader asked for the target more often than it was served the sibling.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'same_tenant_refused_then_done', input }`, replayed by
 * `evaluateSameTenantRefusedThenDone` in `tests/same-tenant-refused-then-done-sibling-views.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  credentialOf,
  done,
  exchangeIndex,
  isRec,
  patchExchanges,
  skip,
  str,
  withCredential,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BK_VARIANTS = {
  lendSiblingViews: ['other_reader', 'other_header', 'other_query'],
} as const
export type R305BkMutatorName = keyof typeof R305_BK_VARIANTS
type V = (typeof R305_BK_VARIANTS)['lendSiblingViews'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const LENT: { readonly [K in V]: (ex: Rec) => Rec } = {
  other_reader: ex => ({
    ...withCredential(
      ex,
      Object.fromEntries(
        Object.entries(credentialOf(ex)).map(([k, x]) => [k, `${String(x)}-peer`]),
      ),
    ),
    actorPersona: `${String(ex.actorPersona)}-peer`,
  }),
  other_header: ex => ({
    ...ex,
    requestHeaders: { ...(isRec(ex.requestHeaders) ? ex.requestHeaders : {}), 'x-view': 'preview' },
  }),
  other_query: ex => {
    const at = String(ex.pathAndQuery)
    return { ...ex, pathAndQuery: `${at}${at.includes('?') ? '&' : '?'}view=preview` }
  },
}

const lendSiblingViews =
  (v: V): Mutate =>
  s => {
    if (
      s.kind !== 'oracle_input' ||
      s.oracle !== 'same_tenant_refused_then_done' ||
      !isRec(s.input)
    )
      return skip('not a same_tenant_refused_then_done oracle input')
    const effect = s.input.effect
    if (!isRec(effect) || effect.kind !== 'removal_readback')
      return skip('the round witnesses no removal')
    const cited = str(effect.siblingAfterReadId)
    const after = cited === null ? undefined : exchangeIndex(s.input).get(cited)
    if (after === undefined || str(after.pathAndQuery) === null)
      return skip('the sibling after-read is not in the round')
    let lent = 0
    const root = patchExchanges(s.input, ex => {
      const view = ex.method === after.method && ex.pathAndQuery === after.pathAndQuery
      if (ex.exchangeId === cited || !view) return null
      lent += 1
      return LENT[v](ex)
    })
    return lent === 0 ? skip('no uncited read of the sibling') : done(s, root)
  }

/** Per-variant rewrite factories of Family BK. */
export const R305_BK_FACTORIES: { readonly [N in R305BkMutatorName]: (v: V) => Mutate } = {
  lendSiblingViews,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BK_VARIANTS,
  factories: R305_BK_FACTORIES,
  families: { lendSiblingViews: 'r305_bk_lent_sibling_views' },
} as const satisfies ParameterizedMutatorFamily<R305BkMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
