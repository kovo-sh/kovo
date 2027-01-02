/**
 * R3-05 P0 clean-twin mutator Family CM: a dropped write is excused by a later write that committed nothing (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-g1-w1a-write-24819a02d33b-p0-95ed710de5: `writeHeld` dropped `Prefer` from the
 * selector headers with its value unread, so an owner write that asked for a rollback ended the window. The mutant takes
 * Family BW's round (a confirming capsule, then an owner `PUT` of the target and an owner read of the old value) and puts
 * RFC 7240 preferences on that `PUT`:
 *   - `asked_and_applied`: the request asks for the rollback and the response attests it;
 *   - `asked_beside_return`: the same beside a harmless response form;
 *   - `asked_only`: the response stays silent on it;
 *   - `applied_only`: only the response names it.
 *
 * Subject: `{ kind: 'kis' }` causal capsules (`corpusCausalSeeds`).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  dropAfterLaterWrite,
  R305_BW_QUERY,
} from './clean-twin-mutators-r305-bw-sibling-query-write-040435bc96da.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

export const R305_CM_VARIANTS = {
  excuseDropByRolledBackWrite: [
    'asked_and_applied',
    'asked_beside_return',
    'asked_only',
    'applied_only',
  ],
} as const
type Variant = (typeof R305_CM_VARIANTS)['excuseDropByRolledBackWrite'][number]

/** The preferences the later write asks for and those its response attests (`null`: no such header). */
export interface WritePreferences {
  readonly asked: string | null
  readonly applied: string | null
}
const ROLLBACK = 'tx=rollback'
const PREFERENCES: { readonly [K in Variant]: WritePreferences } = {
  asked_and_applied: { asked: ROLLBACK, applied: ROLLBACK },
  asked_beside_return: {
    asked: `return=representation, ${ROLLBACK}`,
    applied: `return=representation, ${ROLLBACK}`,
  },
  asked_only: { asked: ROLLBACK, applied: null },
  applied_only: { asked: null, applied: ROLLBACK },
}

/** Family BW's round whose later owner write of the target itself carries `p`. */
export function dropAfterPreferenceWrite(s: FuzzSubject, p: WritePreferences): MutationResult {
  const asked = p.asked === null ? {} : { prefer: p.asked }
  const r = dropAfterLaterWrite(s, { kind: 'same_path', query: R305_BW_QUERY, headers: asked })
  if (!r.applied || p.applied === null) return r
  const { mutated } = r
  if (mutated.kind !== 'kis' || !isRec(mutated.snapshot) || !isRec(mutated.snapshot.causal))
    return skip('not a causal capsule')
  const { snapshot } = mutated
  const causal = mutated.snapshot.causal
  if (!Array.isArray(causal.ledger)) return skip('no ledger')
  const ledger = causal.ledger.map((x: unknown) =>
    isRec(x) && x.exchangeId === 'kovo_bw_later_write'
      ? {
          ...x,
          responseHeaders: {
            ...(isRec(x.responseHeaders) ? x.responseHeaders : {}),
            'preference-applied': p.applied,
          },
        }
      : x,
  )
  return done(mutated, { ...snapshot, causal: { ...causal, ledger } })
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CM_VARIANTS,
  factories: {
    excuseDropByRolledBackWrite: (v: Variant) => (s: FuzzSubject) =>
      dropAfterPreferenceWrite(s, PREFERENCES[v]),
  },
  families: { excuseDropByRolledBackWrite: 'r305_cm_rolled_back_preference_write' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CM_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
