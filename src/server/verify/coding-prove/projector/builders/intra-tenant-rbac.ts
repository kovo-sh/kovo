/**
 * `intra_tenant_rbac` custody builder (`layer: verify`, synchronous, zero sends): runs every judgment the host sealed
 * (`preparations/intra-tenant-rbac.ts`) on the untouched kernels, in the order the round reached them, and relays the one
 * that stands: the tenant-wide claim (`intra_tenant_rbac` projector, `prove-rbac-settlement.ts`), a C59 sub-oracle, a
 * refused-then-done or K6 claim, or an adopted auto-matrix representative.
 */
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import { judgeSealedRound } from '../sealed-settlement.ts'

export const settle: ProjectorSettle = ({ core, prepared }) => {
  if (prepared.kind !== 'intra_tenant_rbac')
    throw new Error(`intra_tenant_rbac settled without its sealed round (${prepared.kind})`)
  return judgeSealedRound(core, prepared.round)
}
