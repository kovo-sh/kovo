/** The one word a test names a capsule's admissible live effect by: a disclosure by what attests whose data it is. */
import {
  admissibleLiveEffectOf,
  type AdmissibleLiveEffect,
} from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'

export type AdmissibleKind =
  | Exclude<AdmissibleLiveEffect['kind'], 'disclosure'>
  | 'counterparty_mint'
  | 'counterparty_witness'
  | 'none'

export function admissibleKindOf(s: KernelInputSnapshotV1, probe: KisFact): AdmissibleKind {
  const effect = admissibleLiveEffectOf(s, probe)
  if (effect === null) return 'none'
  if (effect.kind !== 'disclosure') return effect.kind
  const { bearing } = effect
  return bearing.kind === 'principal' && bearing.mint === 'counterparty'
    ? 'counterparty_mint'
    : 'counterparty_witness'
}
