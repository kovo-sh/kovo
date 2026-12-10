/**
 * Tenant isolation primitives: the typed isolation error, tenant-id normalization, the
 * and the hash-chained audit-log digest.
 */
import { createHash } from 'node:crypto'

export class TenantIsolationError extends Error {
  readonly code = 'TENANT_ISOLATION_DENIED'
  readonly requestedTenant: string
  readonly resourceTenant: string
  readonly resourceId: string

  constructor(requestedTenant: string, resourceTenant: string, resourceId: string) {
    super(`Tenant "${requestedTenant}" is not authorized to access resource "${resourceId}".`)
    this.name = 'TenantIsolationError'
    this.requestedTenant = requestedTenant
    this.resourceTenant = resourceTenant
    this.resourceId = resourceId
  }
}

export function computeTenantAuditHash(fields: {
  id: string
  tenantId: string
  runId: string | null
  actor: string
  action: string
  resourceKind: string
  resourceId: string | null
  outcome: string
  detailJson: string
  prevHash: string
  createdAt: number
}): string {
  return createHash('sha256')
    .update(
      [
        'kovo.tenant-audit.v1',
        fields.prevHash,
        fields.id,
        fields.tenantId,
        fields.runId ?? '',
        fields.actor,
        fields.action,
        fields.resourceKind,
        fields.resourceId ?? '',
        fields.outcome,
        fields.detailJson,
        String(fields.createdAt),
      ].join('\0'),
      'utf8',
    )
    .digest('hex')
}

export function normalizeTenantId(tenantId: string): string {
  const trimmed = tenantId.trim()
  if (!trimmed || trimmed.length > 128 || /[\r\n\0]/.test(trimmed)) {
    throw new Error('Invalid tenantId: must be a non-empty identifier <= 128 characters.')
  }
  return trimmed
}
