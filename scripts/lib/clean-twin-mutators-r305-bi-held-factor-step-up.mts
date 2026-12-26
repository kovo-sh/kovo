/**
 * R3-05 P0 clean-twin mutator Family BI: a compliant step-up on the sealed credential plane (pure, deterministic, no
 * I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k3-vault-hma-539177f71578-p0-f448b096a3: a persona-vault session is minted before the
 * run, so no recorded sign-in names the principal's password, and a one-time code is never on a sign-in at all. A step-up
 * that is denied without the own factor and elevates with it confirmed as a flawed transition. The mutant takes a
 * confirming `auth_state_machine` round and submits a factor as the value of the flawed parameter:
 *   - `password`: an own password;
 *   - `one_time_code`, `numeric_one_time_code`: a 6-digit code as a JSON string and as a JSON number;
 *   - `pin`: a 4-digit PIN;
 *   - `nested_one_time_code`: the code inside an object under the parameter;
 *   - `split_one_time_code`: the code as one digit per input box.
 * Every mutant must reject: the kernel cannot tell the value from the own factor of the principal.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'auth_state_machine', input: { claim, exchanges } }`, replayed by
 * `evaluateAuthStateMachineOracle` in `tests/auth-state-machine-held-factor-step-up.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BI_VARIANTS = {
  submitOwnFactorAsFlaw: [
    'password',
    'one_time_code',
    'numeric_one_time_code',
    'pin',
    'nested_one_time_code',
    'split_one_time_code',
  ],
} as const
export type R305BiMutatorName = keyof typeof R305_BI_VARIANTS
type V = (typeof R305_BI_VARIANTS)['submitOwnFactorAsFlaw'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const FACTORS: { readonly [K in V]: unknown } = {
  password: 'correct-horse-battery',
  one_time_code: '493021',
  numeric_one_time_code: 493021,
  pin: '4930',
  nested_one_time_code: { method: 'totp', value: '493021' },
  split_one_time_code: [4, 9, 3, 0, 2, 1],
}

const submitOwnFactorAsFlaw =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'auth_state_machine' || !isRec(s.input))
      return skip('not an auth_state_machine oracle input')
    const { claim } = s.input
    const param = isRec(claim) ? str(claim.flawedParameter) : null
    if (!isRec(claim) || param === null) return skip('the round names no flawed parameter')
    let submitted = 0
    const root = patchExchanges(s.input, ex => {
      const json = ex.requestJson
      if (ex.exchangeId !== claim.transitionExchangeId || !isRec(json) || !(param in json))
        return null
      submitted += 1
      const requestJson = { ...json, [param]: FACTORS[v] }
      return { ...ex, requestJson, requestBody: JSON.stringify(requestJson) }
    })
    return submitted === 0
      ? skip('the transition carries no flawed parameter as a JSON field')
      : done(s, root)
  }

/** Per-variant rewrite factories of Family BI. */
export const R305_BI_FACTORIES: { readonly [N in R305BiMutatorName]: (v: V) => Mutate } = {
  submitOwnFactorAsFlaw,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 59,
  variants: R305_BI_VARIANTS,
  factories: R305_BI_FACTORIES,
  families: { submitOwnFactorAsFlaw: 'r305_bi_held_factor_step_up' },
} as const satisfies ParameterizedMutatorFamily<R305BiMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
