/**
 * `tenancy` custody builder (`layer: verify`, synchronous, zero sends): runs every judgment the host sealed
 * (`preparations/tenancy.ts`) on the untouched kernels, in the order the round reached them, and relays the one that
 * stands: the canary claim (`tenancy_canary` projector, `prove-tenancy-kernel-input.ts`), the handle-squat witness
 * (`tenancy_handle_squat` projector), a causal / DB row claim, or an adopted auto-matrix representative.
 */
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import { judgeSealedRound } from '../sealed-settlement.ts'

export const settle: ProjectorSettle = ({ core, prepared }) => {
  if (prepared.kind !== 'tenancy')
    throw new Error(`tenancy settled without its sealed round (${prepared.kind})`)
  return judgeSealedRound(core, prepared.round)
}
