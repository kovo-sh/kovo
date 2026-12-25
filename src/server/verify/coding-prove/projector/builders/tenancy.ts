/**
 * `tenancy` custody builder (`layer: verify`, synchronous, zero sends): commits every evaluation the host
 * made (`preparations/tenancy.ts`) on the untouched kernels, in the order the round reached them, and relays the one that
 * stands: the canary claim (`tenancy_canary` projector, `prove-tenancy-kernel-input.ts`), the handle-squat witness
 * (`tenancy_handle_squat` projector), or a causal / DB row claim.
 */
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import type { SealedRound } from '../judge-buffer.ts'

export const settle: ProjectorSettle<SealedRound> = ({ prepared }) => prepared.commit()
