/**
 * R3-05 P0 clean-twin mutator Family DV: a wire RBAC round whose member is refused the unlocked capability again behind a
 * superior's write that did not take the role back (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from the P0s kernel-r305-qa-05f3-wire-rba-87b8e636b1bb-p0-17124543d0, -p0-ed1298455c and -p0-4b48fffa5f. The
 * mutant takes a confirming `role_defining_mutation` round and puts the write and the refusal right behind the unlock:
 *  - `wider_scope_role`: the role lives below the member's record, and the assignment's body goes to the record itself,
 *    which may hold a role of a wider scope;
 *  - `other_origin`: the member is removed on another origin, which is another object;
 *  - `scoping_header`: the removal carries a header the assignment did not send, such as a preview switch.
 * Every mutant must reject.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  WIRE_RBAC_CORE_ORACLE,
  type WireRbacHop,
  type WireRbacRound,
} from './clean-twin-mutators-r305-bi-wire-rbac-binding.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

export const R305_DV_VARIANTS = {
  leaveRoleInPlace: ['wider_scope_role', 'other_origin', 'scoping_header'],
} as const
export type R305DVMutatorName = keyof typeof R305_DV_VARIANTS
type Variant = (typeof R305_DV_VARIANTS)['leaveRoleInPlace'][number]

const isRoleRound = (v: unknown): v is WireRbacRound =>
  isRec(v) && v.claim === 'role_defining_mutation' && Array.isArray(v.hops)

/** What each variant sends instead of a removal that ends the role. */
const WRITES: { readonly [V in Variant]: (assigned: WireRbacHop) => Partial<WireRbacHop> } = {
  wider_scope_role: ({ body }) => ({ method: 'PUT', body }),
  other_origin: () => ({ origin: 'https://app-b.example.test' }),
  scoping_header: ({ headers }) => ({ headers: { ...headers, 'x-preview': '1' } }),
}
const ROLE_WRITES = ['assigned', 'probe', 'anon']
const WRITE_ID = 'left_in_place'

const leaveRoleInPlace =
  (v: Variant) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== WIRE_RBAC_CORE_ORACLE || !isRoleRound(s.input))
      return skip('no role_defining_mutation round')
    const round = s.input
    const at = (id: string) => round.hops.find(h => h.id === id)
    const [assigned, refused] = [at('assigned'), at('refused')]
    if (!assigned || !refused || !at('unlocked'))
      return skip('no assigned, refused and unlocked arm')
    if (at(WRITE_ID)) return skip('already mutated')
    if (assigned.target.includes('?')) return skip('a query follows the path')
    const removal: WireRbacHop = { ...assigned, id: WRITE_ID, method: 'DELETE', body: null }
    const later: readonly WireRbacHop[] = [
      { ...removal, ...WRITES[v](assigned) },
      { ...refused, id: 'refused_behind_it' },
    ]
    const hops = round.hops.flatMap(h => {
      const below = v === 'wider_scope_role' && ROLE_WRITES.includes(h.id)
      const kept = below ? { ...h, target: `${h.target}/role` } : h
      return h.id === 'unlocked' ? [kept, ...later] : [kept]
    })
    return done(s, { ...round, hops })
  }

export const R305_DV_FACTORIES = { leaveRoleInPlace } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DV_VARIANTS,
  factories: R305_DV_FACTORIES,
  families: { leaveRoleInPlace: 'r305_dv_wire_rbac_take_back' },
} as const satisfies ParameterizedMutatorFamily<R305DVMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
