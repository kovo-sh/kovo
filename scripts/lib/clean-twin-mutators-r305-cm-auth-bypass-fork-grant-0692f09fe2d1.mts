/**
 * R3-05 P0 clean-twin mutator Family CM: an owner opens the operation to every caller between the denied control and the
 * probe of a confirming `auth_bypass` round, on a state universe an arm met, or may have met (pure, deterministic, no I/O,
 * kernel-free).
 *
 * Distilled from P0 pmr-0692f09fe2d1: the intervening-write guard now sets a write aside when it ran on another lab fork
 * than the round. That is sound only while both arms and the write are attested and both arms share one universe. The
 * mutant is the grant of Family CJ with every exchange stamped (`stateUniverse`), one variant per way the write still
 * reaches a policy the arms met:
 *   - `same_fork`, `same_live`: the write ran where the arms ran;
 *   - `unattested_grant`, `unattested_control`, `unattested_probe`: one of the three may have touched any universe;
 *   - `split_arms_probe_fork`, `split_arms_live`: the arms ran on two forks, so no one policy covers both.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-auth-bypass-fork-grant-0692f09fe2d1.test.ts` on the adapter that reads the stamps.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { MUTATOR_FAMILY_MODULE as GRANT_FAMILY } from './clean-twin-mutators-r305-cj-intervening-access-grant-71d5f47f4867.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

const LIVE = { kind: 'canonical' } as const
const UNATTESTED = { kind: 'unattested' } as const
const FORK_A = { kind: 'fork', forkId: 'fork-a' } as const
const FORK_B = { kind: 'fork', forkId: 'fork-b' } as const

/** Where the denied control, the probe and the grant ran; every other exchange ran beside the control. */
const PLACES = {
  same_fork: [FORK_A, FORK_A, FORK_A],
  same_live: [LIVE, LIVE, LIVE],
  unattested_grant: [FORK_A, FORK_A, UNATTESTED],
  unattested_control: [UNATTESTED, FORK_A, FORK_B],
  unattested_probe: [FORK_A, UNATTESTED, FORK_B],
  split_arms_probe_fork: [FORK_A, FORK_B, FORK_B],
  split_arms_live: [FORK_A, FORK_B, LIVE],
} as const
type V = keyof typeof PLACES

export const R305_CM_VARIANTS = {
  openOperationOnArmUniverse: Object.keys(PLACES) as V[],
}
export type R305CmMutatorName = keyof typeof R305_CM_VARIANTS

const insertGrant = GRANT_FAMILY.factories.openOperationBeforeProbe('settings_json')

const openOperationOnArmUniverse =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    const granted = insertGrant(s)
    if (!granted.applied) return granted
    if (s.kind !== 'oracle_input' || granted.mutated.kind !== 'oracle_input')
      return skip('not an oracle input')
    const [before, after] = [s.input, granted.mutated.input]
    if (!isRec(before) || !isRec(after)) return skip('not a corpus case')
    const recorded = new Set(before.exchanges as readonly unknown[])
    const [control, probe, grant] = PLACES[variant]
    const exchanges = (after.exchanges as readonly unknown[]).filter(isRec).map(x => ({
      ...x,
      stateUniverse: !recorded.has(x) ? grant : x.arm === 'probe' ? probe : control,
    }))
    return done(s, { ...after, exchanges })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CM_VARIANTS,
  factories: { openOperationOnArmUniverse },
  families: { openOperationOnArmUniverse: 'r305_cm_auth_bypass_fork_grant' },
} as const satisfies ParameterizedMutatorFamily<R305CmMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
