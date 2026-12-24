import type { PersonaPrivilege } from '../../domain/persona.ts'
import type { EndpointSource } from '../../domain/verification.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { RuntimeTemplateProvenance } from '../core/ports/kovo-scan-runtime-http.ts'



export type GridRouteProvenance = RuntimeTemplateProvenance

/**
 * The one mapping from a stored endpoint's discovery `source` to route provenance. Only wire-observed sources are
 * `captured`: `surface_probe` (a recorded exchange) and `spa_crawl` (a WireTap operation-ledger row). Spec / AST
 * sources (`openapi`, `graphql`, `repo_ast`, `js_ast`) are `declared`: no exchange shows the target serves them.
 */
export function endpointSourceProvenance(source: EndpointSource): Exclude<GridRouteProvenance, 'placeholder'> {
  switch (source) {
    case 'surface_probe':
    case 'spa_crawl':
      return 'captured'
    case 'openapi':
    case 'graphql':
    case 'repo_ast':
    case 'js_ast':
      return 'declared'
    default:
      return assertNever(source, 'endpointSourceProvenance')
  }
}

export interface GridRoute {
  routeKey: string
  origin: string
  method: string
  pathTemplate: string
  authSchemes: string[]
  isMutation: boolean
  isAuthInfra: boolean
  authoritative: boolean
  /** V10-P1 canonical Operation IR key (`formatOperationKey`); absent on legacy REST-only routes. */
  operationKey?: string
  /**
   * Why the host holds this row. `captured`: a recorded exchange or wire-observed stored endpoint shows the target
   * serves it (`endpointSourceProvenance`). `declared`: an advisory spec / AST / catalog row (uploaded OpenAPI, repo
   * SDL, runtime catalog, SPA call) no exchange attests.
   * `placeholder`: host-invented navigation start for an origin with no discovered endpoint. Only `captured` rows are
   * owed coverage: a declared-but-undeployed operation would otherwise hold `coverage_converged` open forever.
   */
  provenance: GridRouteProvenance
}

export interface GridPrincipal {
  id: string
  tenantId: string
  role: string
  privilegeTier: 'anon' | 'low' | 'mid' | 'high' | 'service'
  authState: 'active' | 'revoked' | 'unverified'
  multiTenant: boolean
  /** Vault-attested parent tenant (`Persona.parentTenantRef`; host config only, never the wire); absent = none. */
  parentTenantId?: string | null
  /** Vault/seed-declared privilege tier (`Persona.privilege`; host config only, never the wire); absent = undeclared. */
  privilege?: PersonaPrivilege | null
  /** Vault-attested platform scope (`Persona.platformScope`; host config only, never the wire); absent = `false`. */
  platformScope?: boolean
  /** Persona `originAllowlist` (normalized origins); the broker injects this persona's credentials ONLY on these origins. */
  originAllowlist?: string[]
}

/**
 * Persona-backed principal: `originAllowlist` is REQUIRED. An absent list means "valid on every origin" to the v9
 * pre-broker persona check (`personaAllowsOrigin`), so a live adapter that dropped it would silently re-open the
 * broker `origin_not_in_persona_allowlist` denial loop. Only the synthetic `anon` principal may omit it.
 */
export type GridPersonaPrincipal = GridPrincipal & { originAllowlist: string[] }

export interface PrincipalScopePolicy { readonly allowedPrincipalIds: readonly string[]; readonly policyName?: string; readonly stage?: string }

/** Structured fail-closed denial carrying the exact allowlist plus enforcement context. */
export class PrincipalScopeDeniedError extends Error {
  readonly code = 'PRINCIPAL_SCOPE_DENIED'
  readonly principalId: string; readonly allowedPrincipalIds: readonly string[]
  readonly origin?: string; readonly routeKey?: string; readonly policyName?: string; readonly stage?: string

  constructor(
    message: string,
    details: { principalId: string; allowedPrincipalIds: readonly string[]; origin?: string; routeKey?: string; policyName?: string; stage?: string },
  ) {
    super(message)
    this.name = 'PrincipalScopeDeniedError'
    this.principalId = details.principalId
    this.allowedPrincipalIds = [...details.allowedPrincipalIds]
    if (details.origin !== undefined) this.origin = details.origin
    if (details.routeKey !== undefined) this.routeKey = details.routeKey
    if (details.policyName !== undefined) this.policyName = details.policyName
    if (details.stage !== undefined) this.stage = details.stage
  }
}
