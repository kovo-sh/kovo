import type { FrontierStoreOptions } from '../storage/repos/frontier-store.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'

export type SecurityInvariantKind =
  | 'tenant_isolation'
  | 'privilege_boundary'
  | 'credential_revocation'
  | 'state_conservation'
  | 'trust_boundary_forgery'
  | 'input_execution_safety'

export interface SecurityInvariant {
  readonly id: string
  readonly kind: SecurityInvariantKind
  readonly targetRouteKeys: readonly string[]
  readonly requiredEvidence: readonly string[]
  readonly priority: number
}

export interface CrossServiceSecretFlow {
  readonly identifier: string
  readonly kind: string
  readonly services: readonly string[]
}

export type HighSignalLeadKind = 'confirmed_config_match' | 'high_sibling_diff'

export interface CodeAuditHypothesis {
  readonly id: string
  readonly origin?: string
  readonly method?: string
  readonly pathTemplate?: string
  readonly routeOrAction?: string
  readonly file?: string
  readonly line?: number
  readonly sinkKind?: string
  readonly authCheck?: string
  readonly ownershipCheck?: string
  readonly assetKey?: string
  readonly category?: string
  readonly priority?: number
  readonly summary: string
  readonly detail?: string
  readonly leadSignal?: HighSignalLeadKind
}

export interface CrownJewelAsset {
  readonly assetId: string
  readonly category: string
  readonly title: string
  readonly origins: readonly string[]
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly invariants: readonly SecurityInvariant[]
  readonly crossServiceSecretFlows: readonly CrossServiceSecretFlow[]
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly asymmetryCount: number
  readonly score: number
}

export type EntityPurpose = 'victim_seed' | 'attacker_mutation' | 'control' | 'parent_fk'
export type EntityHandleScope = 'proof_plan' | 'world_seed'
export type EntityRecipeSource =
  | 'wire_exemplar'
  | 'observed_create'
  | 'flash_mint_spec'
  | 'explicit'

export interface EntityRecipe {
  readonly entityKind: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly contentType?: string
  readonly bodyTemplate?: unknown
  readonly canarySlot?: string
  readonly readbackPath?: string
  readonly source: EntityRecipeSource
}

export interface BoundEntityHandle {
  readonly entityId: string
  readonly entityKind: string
  readonly canary: string
  readonly createExchangeId: string
  readonly anchorExchangeId: string
  readonly readbackExchangeId?: string
  readonly createHasEchoJson: boolean
  readonly tenant: string
  readonly persona: string
  readonly purpose: EntityPurpose
  readonly scope: EntityHandleScope
  readonly planId: string
}

export interface WorldSetupResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
}

export interface WorldSetupRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId: string
  readonly arm?: 'setup' | 'control'
  readonly followRedirects?: boolean
}

export type WorldSetupTransport = (req: WorldSetupRequest) => Promise<WorldSetupResponse>

export type AssetFrontierStoreOptions = FrontierStoreOptions
