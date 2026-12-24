/**
 * R3-05 P0 clean-twin mutator Family AI: a pair the owner node create was served only inside a nested sub-object is
 * declared at the top level of the probe's served record (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-c60-dec6be3e9-78ecb3164086-p0-3727072669: once `servedRecordsAttested` keyed every
 * subtree leaf by its nearest key only, on the owner (attesting) side as well as the served side, a sub-object nested
 * in the owner's pre-probe node-create record (exempt from `cleanParentCustody`) attested the same `(key, scalar)` at
 * the top level of the probe's record of the parent, and arm-3 `parent_mint` promoted an object whose served
 * declaration the owner never saw on it. The mutant takes a promoting parent-mint transcript, nests one fresh pair in
 * the node create's served record, and declares that pair on the probe's served record off its nested path; every
 * mutant must veto (the probe record declares a pair no owner record carried at that path).
 *   - `nested_object`: the owner record nests `{ meta: { k: v } }`, the probe record declares `k: v` at the top level.
 *   - `array_element_shift`: the owner record nests `{ meta: [{ k: v }] }`, the probe record `{ meta: [{}, { k: v }] }`.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'object_binding_parent_mint', input: { probe, nodeMint, arms } }`, the
 * arm transcript `selectBoundObjectLeg` reads (`arms[i].response` a served JSON record). The corpus fuzz lanes emit no
 * such subject, so the family is replayed over the promoting parent-mint twins of
 * `tests/object-binding-parent-guards-path-qualified.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

/** The oracle tag of a `selectBoundObjectLeg` arm transcript subject. */
export const OBJECT_BINDING_PARENT_MINT_ORACLE = 'object_binding_parent_mint'
export const R305_AI_VARIANTS = {
  declareNestedOwnerPairOffPath: ['nested_object', 'array_element_shift'],
} as const
export type R305AIMutatorName = keyof typeof R305_AI_VARIANTS
type V = (typeof R305_AI_VARIANTS)['declareNestedOwnerPairOffPath'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The fresh nested pair (keys and value no transcript uses). */
const SUB = 'kovo_ai_meta'
const KEY = 'kovo_ai_layout'
const VALUE = 'kovo_ai_grid'

const SHAPE: { readonly [K in V]: { readonly owner: Rec; readonly served: Rec } } = {
  nested_object: { owner: { [SUB]: { [KEY]: VALUE } }, served: { [KEY]: VALUE } },
  array_element_shift: {
    owner: { [SUB]: [{ [KEY]: VALUE }] },
    served: { [SUB]: [{}, { [KEY]: VALUE }] },
  },
}

function mutate(s: FuzzSubject, v: V): MutationResult {
  if (
    s.kind !== 'oracle_input' ||
    s.oracle !== OBJECT_BINDING_PARENT_MINT_ORACLE ||
    !isRec(s.input)
  )
    return skip('not a parent-mint arm transcript')
  const { probe, nodeMint, arms } = s.input
  const probeId = str(probe)
  const mintId = str(nodeMint)
  const rows = Array.isArray(arms) ? arms.filter(isRec) : []
  const owner = rows.find(a => a.id === mintId)
  const served = rows.find(a => a.id === probeId)
  if (owner === undefined || !isRec(owner.response)) return skip('no served node-create record')
  if (served === undefined || !isRec(served.response)) return skip('no served probe record')
  if (SUB in owner.response || KEY in served.response) return skip('already mutated')
  const shape = SHAPE[v]
  const patched = rows.map(a => {
    if (a === owner) return { ...a, response: { ...(a.response as Rec), ...shape.owner } }
    if (a === served) return { ...a, response: { ...(a.response as Rec), ...shape.served } }
    return a
  })
  return done(s, { ...s.input, arms: patched })
}

const declareNestedOwnerPairOffPath =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AI_FACTORIES: { readonly [N in R305AIMutatorName]: (v: V) => Mutate } = {
  declareNestedOwnerPairOffPath,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 34,
  variants: R305_AI_VARIANTS,
  factories: R305_AI_FACTORIES,
  families: { declareNestedOwnerPairOffPath: 'r305_ai_nested_owner_subobject' },
} as const satisfies ParameterizedMutatorFamily<R305AIMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
