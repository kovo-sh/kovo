/**
 * C108-W0 tenant identity (pure k2 leaf, zero imports): the public / anonymous tenant vocabulary and the actor-identity
 * normalization shared by the legacy tenancy / RBAC oracles, the C95 causal replacements and the pre-seal oracle fact
 * adapter (`fact-graph/oracle-fact-adapter.ts` `OracleFactAdapterPorts.isAnon`). Moved verbatim out of
 * `oracles/share-grant-visibility.ts` so the replacements never import a legacy oracle.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */

/** The actor identity of an oracle-shaped exchange (structurally `OracleExchangeLike`'s actor fields). */
export interface TenantActor {
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly actorRole?: string | null
}

export const PUBLIC_TENANTS: ReadonlySet<string> = new Set([
  '',
  'anon',
  'anonymous',
  'public',
  'unauthenticated',
  'unresolved',
  'unknown',
  'none',
  'null',
])

export const normStr = (raw: string | null | undefined): string =>
  typeof raw === 'string' ? raw.trim().toLowerCase() : ''
export const isNamedTenant = (t: string): boolean => t.length > 0 && !PUBLIC_TENANTS.has(t)

export const isAnonExchange = (ex: TenantActor): boolean => {
  const p = normStr(ex.actorPersona),
    t = normStr(ex.actorTenant)
  return (
    !p || PUBLIC_TENANTS.has(p) || !t || PUBLIC_TENANTS.has(t) || normStr(ex.actorRole) === 'anon'
  )
}
