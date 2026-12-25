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
