import type { ProjectLoaderData } from './types.ts'

type Matrix = ProjectLoaderData['personaAccess']
type Descriptor = Matrix['personas'][number]

/** One typed access row for a configured persona (non-secret metadata only, any number of personas). */
export interface PersonaAccessRow {
  handle: string
  tierLabel: string
  tenantLabel: string
  typed: boolean
  ready: boolean
  crawlSelected: boolean
  hint: string | null
}

const TIER_LABEL: Record<Descriptor['privilegeTier'], string> = {
  low: 'Viewer',
  standard: 'Member',
  multi_tenant: 'Multi-tenant',
  revoked_stale: 'Revoked',
  elevated: 'Elevated',
  untyped: 'Untyped',
}

const GAP_HINT: Record<NonNullable<Descriptor['gap']>, string> = {
  untyped: 'Set a privilege tier: untyped accounts are excluded from privilege checks',
  tenant: 'Set a tenant so cross-tenant checks can pair this account',
  revoked: 'Revoked or stale: excluded from cross-account checks',
}

/** Per-persona typed access rows keyed by handle, never interpolating nullable values. */
export function personaAccessRows(matrix: Matrix): Map<string, PersonaAccessRow> {
  return new Map(
    matrix.personas.map(p => [
      p.handle,
      {
        handle: p.handle,
        tierLabel: TIER_LABEL[p.privilegeTier],
        tenantLabel: p.tenantRef ?? 'No tenant',
        typed: p.privilegeTier !== 'untyped',
        ready: p.gap === null,
        crawlSelected: p.crawlSelected,
        hint: p.gap === null ? null : GAP_HINT[p.gap],
      },
    ]),
  )
}

/** Summary line for the access matrix, built from parts so nullable values are never interpolated. */
export function personaAccessSummary(matrix: Matrix): string {
  const total = matrix.personas.length
  const typed = matrix.personas.filter(p => p.privilegeTier !== 'untyped').length
  const tenants = matrix.tenants.length
  return [`${typed} of ${total} typed`, `${tenants} ${tenants === 1 ? 'tenant' : 'tenants'}`].join(
    ' · ',
  )
}
