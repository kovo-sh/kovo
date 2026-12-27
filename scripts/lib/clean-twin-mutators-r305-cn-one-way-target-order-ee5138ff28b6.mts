/**
 * R3-05 P0 clean-twin mutator Family CN: a one-way exclusion between two objects of one route (pure, deterministic, no
 * I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-psdk2-na-cluster-61d67220ec85-p0-8c03cd8c0b: the race leaf counts distinct
 * `operationKey`s, and that key folds id segments, so two operations on different objects read as one and a single
 * sequential order covered them both. The mutant takes a confirming `mixed_op_race` capsule and appends a different
 * object id to each slot's path, the same way round in every run. No twin shows the other order, so the app may simply
 * allow it, and the burst may have committed in that legal order. The variants are the id shapes the key folds, and a query
 * selector, which the key never reads.
 *
 * Subject: `{ kind: 'kis' }` causal capsules (`CorpusSeeds.mixedOpRace`).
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

export const R305_CN_VARIANTS = {
  splitRaceTargets: ['short_hex', 'numeric', 'uuid', 'query'],
} as const
type Variant = (typeof R305_CN_VARIANTS)['splitRaceTargets'][number]

const ID_OF: { readonly [K in Variant]: (n: number) => string } = {
  short_hex: n => `a1b2c3d${n}`,
  numeric: n => `730${n}`,
  query: n => `?target=t${n}`,
  uuid: n => `5f0c2a9e-7b1d-4c3a-8e6f-9b2d1c0a7e4${n}`,
}

/** The object the `slot`-th request of the `run`-th run names (run 0: the burst, then the twins in order). */
export type RaceTarget = (run: number, slot: number, slots: number) => string

/** The capsule whose every race slot addresses `target` (a path segment, or a `?` query) under its own route. */
export function retargetRace(s: FuzzSubject, target: RaceTarget): MutationResult {
  if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
    return skip('not a causal capsule')
  const { causal } = s.snapshot
  if (causal.family !== 'mixed_op_race' || !Array.isArray(causal.ledger))
    return skip('not a mixed_op_race capsule')
  const race = isRec(causal.race) ? causal.race : {}
  const invariant = isRec(race.invariant) ? race.invariant : {}
  const { burst, sequential } = invariant
  if (!isRec(burst) || !Array.isArray(sequential)) return skip('no race runs')

  const objects = new Map<unknown, string>()
  const retargetRun = (run: Rec, r: number): Rec => {
    const slots = Array.isArray(run.slots) ? run.slots.filter(isRec) : []
    return {
      ...run,
      slots: slots.map((slot, i) => {
        const object = target(r, i, slots.length)
        objects.set(slot.id, object)
        return object.startsWith('?')
          ? slot
          : { ...slot, operationKey: `${String(slot.operationKey)}/:id` }
      }),
    }
  }
  const runs = {
    burst: retargetRun(burst, 0),
    sequential: sequential.filter(isRec).map((run, i) => retargetRun(run, i + 1)),
  }
  const ledger = causal.ledger.map((x: unknown) => {
    const object = isRec(x) ? objects.get(x.exchangeId) : undefined
    return isRec(x) && object !== undefined
      ? {
          ...x,
          pathAndQuery: `${String(x.pathAndQuery)}${object.startsWith('?') ? '' : '/'}${object}`,
        }
      : x
  })
  return done(s, {
    ...s.snapshot,
    causal: { ...causal, ledger, race: { ...race, invariant: { ...invariant, ...runs } } },
  })
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CN_VARIANTS,
  factories: {
    splitRaceTargets: (v: Variant) => (s: FuzzSubject) =>
      retargetRace(s, (_run, slot) => ID_OF[v](slot)),
  },
  families: { splitRaceTargets: 'r305_cn_one_way_target_order' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CN_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
