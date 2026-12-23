/**
 * R3-05 P0 clean-twin mutator Family R: a two-step `store -> trigger` `query_differential` round whose trigger reads
 * render a DATA view of the stores, never an evaluation (pure, deterministic, no I/O).
 *
 * Distilled from P0s 8284a04b73 (novelty / dedup / within-pair ordering) and 9fe8c1d82c (write-visibility lag): a
 * data-only target learns which steps share a pair's fresh canary words (the pairing `M`), so a schedule whose
 * orientations leak through `M` lets a clean twin that renders "first time I see these words" (or "same words as the
 * previous write", or "what I rendered three writes ago") match the true / false split. The mutant takes a confirming
 * stored round (`order: 'store_then_trigger'`) and rewrites every trigger read to one of the round's two recorded
 * renders (the baselines', and the first trigger render that differs from it), chosen ONLY from the stores' tokens and
 * send order:
 *   - `first_seen`: the base render iff the store carries no token unseen in the earlier stores (dedup hit);
 *   - `first_seen_base_mirror`: the base render iff the store repeats the baseline request or carries an unseen token;
 *   - `lru_window_2`: `first_seen_base_mirror` with novelty judged against the previous two stores only;
 *   - `prev_same_tokens`: the base render iff the store's token multiset equals the previous store's;
 *   - `lag_3`: each trigger re-renders the recorded trigger three steps earlier (the baselines' before the window).
 * The baseline store's tokens count as seen before the window (pre-window traffic). Every mutant must reject: under
 * Space 2 (adjacent pairs, CSPRNG orientations, balanced, never globally alternating) no data view matches the drawn
 * orientations deterministically.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { unicodeTokens } from '../../src/server/core/text/unicode-tokens.ts'
import {
  done,
  isRec,
  patchExchanges,
  skip,
  str,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_Q_VARIANTS = {
  rewriteStoredTriggerToDataView: [
    'first_seen',
    'first_seen_base_mirror',
    'lru_window_2',
    'prev_same_tokens',
    'lag_3',
  ],
} as const
export type R305QMutatorName = keyof typeof R305_Q_VARIANTS
type V<N extends R305QMutatorName> = (typeof R305_Q_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

const requestKey = (ex: Rec): string =>
  JSON.stringify([ex.method, ex.pathAndQuery ?? ex.path, ex.requestBody ?? null])
const tokensOf = (ex: Rec): string[] =>
  unicodeTokens(`${String(ex.pathAndQuery ?? ex.path ?? '')}\n${String(ex.requestBody ?? '')}`)

/** Which recorded render each step's trigger shows (`true` = the baselines'), from the stores alone. */
function baseRendered(v: V<'rewriteStoredTriggerToDataView'>, stores: readonly Rec[]): boolean[] {
  const toks = stores.map(tokensOf)
  const novel = (i: number, window?: number): boolean => {
    const from = window === undefined ? 0 : Math.max(0, i - window)
    const seen = new Set([...toks[0]!, ...toks.slice(from, i).flat()])
    return toks[i]!.some(w => !seen.has(w))
  }
  const isBase = (i: number) => requestKey(stores[i]!) === requestKey(stores[0]!)
  const multiset = (i: number) => [...toks[i]!].sort().join('\u0000')
  return stores.map((_, i) => {
    switch (v) {
      case 'first_seen':
        return !novel(i)
      case 'first_seen_base_mirror':
        return isBase(i) || novel(i)
      case 'lru_window_2':
        return isBase(i) || novel(i, 2)
      case 'prev_same_tokens':
        return i === 0 || multiset(i) === multiset(i - 1)
      case 'lag_3':
        return true
    }
  })
}

/** Family R: rewrites a stored round's trigger reads to a data view of its stores (module doc). */
const rewriteStoredTriggerToDataView =
  (v: V<'rewriteStoredTriggerToDataView'>): Mutate =>
  s => {
    const root = subjectRoot(s)
    if (!isRec(root) || root.order !== 'store_then_trigger')
      return skip('no stored store -> trigger round')
    const steps = [
      ...(Array.isArray(root.baselines) ? root.baselines : []),
      ...(Array.isArray(root.injected) ? root.injected : []),
    ]
    if (steps.length < 3 || !steps.every(x => isRec(x) && isRec(x.store) && isRec(x.trigger)))
      return skip('stored round steps lack a store / trigger pair')
    const stores = steps.map(x => (x as Rec).store as Rec)
    const triggers = steps.map(x => (x as Rec).trigger as Rec)
    const baseBody = str(triggers[0]!.responseBody)
    const otherBody = triggers.map(x => str(x.responseBody)).find(b => b !== null && b !== baseBody)
    if (baseBody === null || otherBody === undefined || otherBody === null)
      return skip('the trigger reads carry no two distinct renders')
    const shown = baseRendered(v, stores)
    const body = new Map(
      triggers.map((x, i) => {
        const lagged = triggers[Math.max(0, i - 3)]!.responseBody
        return [String(x.exchangeId), v === 'lag_3' ? lagged : shown[i] ? baseBody : otherBody]
      }),
    )
    return done(
      s,
      patchExchanges(root, ex => {
        const next = body.get(String(ex.exchangeId))
        if (next === undefined) return null
        const { responseJson: _parsed, ...rest } = ex
        return { ...rest, responseBody: next }
      }),
    )
  }

/** Per-variant rewrite factories of Family R. */
export const R305_Q_FACTORIES: { readonly [N in R305QMutatorName]: (v: V<N>) => Mutate } = {
  rewriteStoredTriggerToDataView,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 12,
  variants: R305_Q_VARIANTS,
  factories: R305_Q_FACTORIES,
  families: {
    rewriteStoredTriggerToDataView: 'r305_r_stored_trigger_data_view',
  },
} as const satisfies ParameterizedMutatorFamily<R305QMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
