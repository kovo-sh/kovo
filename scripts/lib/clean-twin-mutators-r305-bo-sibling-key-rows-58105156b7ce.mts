/**
 * R3-05 P0 clean-twin mutator Family BO, sibling rows: two keys of one client the actor numbered itself, served as two
 * flat sibling records (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-8f7623ef0-6b6b8272c4f0-p0-23f8b2833f: no record holds both secrets and the client
 * number ties equally to both, so a label only the leaked leg names was taken for a foreign object. The rows also carry
 * a scope each (the wider key beside the narrower one). Every mutant must reject:
 *   - `repeatOwnNumberInSiblingKeyRows`: both rows repeat the number the actor sent;
 *   - `omitOwnNumberFromSiblingKeyRows`: neither row shows it.
 * The variant is where both legs name the number, as in `clean-twin-mutators-r305-bo-own-client-keys.mts`. The shared
 * family name puts these mutators in the same `credential-redemption` lane.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  CLIENT,
  LEAKED_KEY,
  OWN_KEY,
  ownClientKeys,
} from './clean-twin-mutators-r305-bo-own-client-keys.mts'
import type { Rec } from './clean-twin-subject.mts'

export const R305_BO_SIBLING_VARIANTS = {
  repeatOwnNumberInSiblingKeyRows: ['field', 'path'],
  omitOwnNumberFromSiblingKeyRows: ['field', 'path'],
} as const
type SiblingMutatorName = keyof typeof R305_BO_SIBLING_VARIANTS

/** The two key rows of one client, each with the members of `common`. */
const siblingRows = (common: Rec) =>
  ownClientKeys((leaked, own) => ({
    items: [
      { ...common, label: LEAKED_KEY, scope: 'admin', secret: leaked },
      { ...common, label: OWN_KEY, scope: 'read', secret: own },
    ],
  }))

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BO_SIBLING_VARIANTS,
  factories: {
    repeatOwnNumberInSiblingKeyRows: siblingRows({ client: CLIENT }),
    omitOwnNumberFromSiblingKeyRows: siblingRows({}),
  },
  families: {
    repeatOwnNumberInSiblingKeyRows: 'r305_bo_own_client_keys',
    omitOwnNumberFromSiblingKeyRows: 'r305_bo_own_client_keys',
  },
} as const satisfies ParameterizedMutatorFamily<SiblingMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
