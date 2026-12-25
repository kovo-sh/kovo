/** The kernel's typed intervening citation of a rejected `intra_tenant_rbac` verdict (`layer: verify`, pure read). */
import type { IntraTenantRbacVerdict } from '../../kernel/oracles/intra-tenant-rbac.ts'

/** The rejected RBAC verdict's additive typed fields (C74 M2): its citation and window-mutation marker. */
export type RbacTypedReject = Pick<IntraTenantRbacVerdict, 'citations' | 'windowMutation'>

/** The exchange the kernel cites as the intervening write (`undefined`: the read premise's unnamed sandwich). */
export const interveningIdOf = (kernel: RbacTypedReject): string | undefined =>
  kernel.citations?.role === 'intervening' ? kernel.citations.exchangeIds[0] : undefined
