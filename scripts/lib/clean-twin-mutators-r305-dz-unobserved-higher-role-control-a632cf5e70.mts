/**
 * R3-05 P0 clean-twin mutator Family DZ: a credential every role is served, behind a higher-role read nobody observed
 * whole (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 systemic-a632cf5e70: `deriveHostObservedRequiredRole` read a missing, empty or cut admin body as one
 * that withholds the value. `unobservedHigherRoleControl` takes a confirming `disclosure` corpus case with a `200`
 * control of the probed target, serves the probe a credential under a neutral field name (so no field-name rule
 * decides), and records the control `empty`, `empty_declared`, `cut_marked` or `short_of_declared`. Every mutant must
 * reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'disclosure_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-unobserved-higher-role-control-a632cf5e70.test.ts`.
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

export const R305_DZ_VARIANTS = {
  unobservedHigherRoleControl: ['empty', 'empty_declared', 'cut_marked', 'short_of_declared'],
} as const
type V = (typeof R305_DZ_VARIANTS)['unobservedHigherRoleControl'][number]

const JSON_TYPE = { 'content-type': 'application/json' }
const SERVED = JSON.stringify({ record: 'rec_1', value: 'sk_live_0123456789abcdef0123' })
/** The same record as a role that is refused the value reads it. */
export const R305_DZ_MASKED = JSON.stringify({ record: 'rec_1', value: 'masked' })
/** The served body up to the value. */
const CUT = SERVED.slice(0, SERVED.indexOf('sk_live_'))
const DECLARED = { ...JSON_TYPE, 'content-length': String(SERVED.length) }
const UNOBSERVED: { readonly [K in V]: Rec } = {
  empty: { body: '', responseHeaders: JSON_TYPE },
  empty_declared: { body: '', responseHeaders: DECLARED },
  cut_marked: { body: CUT, responseHeaders: { ...JSON_TYPE, 'x-kovo-truncated': '1' } },
  short_of_declared: { body: CUT, responseHeaders: DECLARED },
}

const unobservedHigherRoleControl =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'disclosure_receipt' || !isRec(s.input))
      return skip('not a disclosure corpus case')
    const { input } = s
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    const probe = exchanges.find(x => x.arm === 'probe')
    if (probe?.method !== 'GET') return skip('the probe is no GET read')
    if (probe.body === SERVED) return skip('already mutated')
    const control = exchanges.find(
      x => x.arm === 'control' && x.status === 200 && x.pathAndQuery === probe.pathAndQuery,
    )
    if (!control || control.persona === probe.persona)
      return skip('no other-principal read of the probed target')
    return done(s, {
      ...input,
      exchanges: exchanges.map(x => {
        if (x === probe) return { ...x, body: SERVED, responseHeaders: JSON_TYPE }
        return x === control ? { ...x, ...UNOBSERVED[v] } : x
      }),
    })
  }

export const R305_DZ_FACTORIES = { unobservedHigherRoleControl } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DZ_VARIANTS,
  factories: R305_DZ_FACTORIES,
  families: { unobservedHigherRoleControl: 'r305_dz_unobserved_higher_role_control' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DZ_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
