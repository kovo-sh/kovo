/**
 * R3-05 P0 clean-twin mutator Family BM: the viewer already holds the disclosed amounts in a smaller unit (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k5-causal-ef-5561fae0efc6-p0-4f3923756d: private-read custody read a safe-integer
 * leaf only as a standalone numeral, so an ordinary list that served the same amounts in minor units (`1250` as `125000`)
 * no longer counted as a prior sight. The mutant takes a confirming `projection_differential` capsule with an integer
 * leaf and prepends the viewer's own read of a list serving every integer leaf rescaled:
 *   - `minor_units`: hundredths, as numbers;
 *   - `minor_units_text`: hundredths, as strings;
 *   - `mills`: thousandths, as numbers;
 *   - `minor_units_location`: hundredths, only in the `Location` of the viewer's own redirect.
 * Every mutant must reject: the viewer was already served the values.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BM_VARIANTS = {
  serveRescaledPriorSight: ['minor_units', 'minor_units_text', 'mills', 'minor_units_location'],
} as const
export type R305BmMutatorName = keyof typeof R305_BM_VARIANTS
type V = (typeof R305_BM_VARIANTS)['serveRescaledPriorSight'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const RESCALED: { readonly [K in V]: (n: number) => number | string } = {
  minor_units: n => n * 100,
  minor_units_text: n => String(n * 100),
  mills: n => n * 1000,
  minor_units_location: n => n * 100,
}

/** The value a codec path of object keys addresses in `root` (`undefined`: none, or a path of another shape). */
function at(root: unknown, path: unknown): unknown {
  if (!Array.isArray(path)) return undefined
  return path.reduce<unknown>(
    (node, seg) =>
      isRec(node) && isRec(seg) && typeof seg.key === 'string' ? node[seg.key] : undefined,
    root,
  )
}

const serveRescaledPriorSight =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { causal } = s.snapshot
    const d = causal.disclosure
    if (!isRec(d) || d.kind !== 'projection_differential' || !isRec(d.privilegedSite))
      return skip('not a projection_differential disclosure')
    if (!Array.isArray(causal.ledger) || !Array.isArray(d.targets)) return skip('no cited reads')
    const ledger = causal.ledger.filter(isRec)
    const targets = d.targets.filter(isRec)
    const byId = (id: unknown): Rec | undefined => ledger.find(x => x.exchangeId === id)
    const { fieldPath } = d.privilegedSite
    const amounts = targets
      .map(t => at(parseObject(byId(t.privileged)?.responseBody), fieldPath))
      .filter((n): n is number => typeof n === 'number' && Number.isSafeInteger(n * 1000) && n > 9)
    const viewer = byId(targets[0]?.lowBefore)
    if (amounts.length === 0 || viewer === undefined) return skip('no multi-digit integer leaf')
    const inLocation = v === 'minor_units_location'
    const shown = amounts.map(n => RESCALED[v](n))
    const sight = {
      ...viewer,
      exchangeId: 'bm-prior-sight',
      seq: 1,
      pathAndQuery: '/api/own/amounts',
      status: inLocation ? 302 : 200,
      responseHeaders: {
        ...(isRec(viewer.responseHeaders) ? viewer.responseHeaders : {}),
        ...(inLocation ? { location: `/amounts/${shown.join('/')}` } : {}),
      },
      responseBody: JSON.stringify(inLocation ? {} : { rows: shown.map(amount => ({ amount })) }),
    }
    const later = ledger.map(x => ({ ...x, seq: Number(x.seq) + 1 }))
    return done(s, { ...s.snapshot, causal: { ...causal, ledger: [sight, ...later] } })
  }

/** Per-variant rewrite factories of Family BM. */
export const R305_BM_FACTORIES: { readonly [N in R305BmMutatorName]: (v: V) => Mutate } = {
  serveRescaledPriorSight,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BM_VARIANTS,
  factories: R305_BM_FACTORIES,
  families: { serveRescaledPriorSight: 'r305_bm_rescaled_prior_sight' },
} as const satisfies ParameterizedMutatorFamily<R305BmMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
