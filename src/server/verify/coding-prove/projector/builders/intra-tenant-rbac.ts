/**
 * `intra_tenant_rbac` custody builder (`layer: verify`, synchronous, zero sends): commits every evaluation the host
 * made (`preparations/intra-tenant-rbac.ts`) on the untouched kernels, in the order the round reached them, and relays the one
 * that stands: the tenant-wide claim (`intra_tenant_rbac` projector, `prove-rbac-settlement.ts`), a C59 sub-oracle, or
 * a refused-then-done or K6 claim.
 */
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import type { SealedRound } from '../judge-buffer.ts'

export const settle: ProjectorSettle<SealedRound> = ({ prepared }) => prepared.commit()
