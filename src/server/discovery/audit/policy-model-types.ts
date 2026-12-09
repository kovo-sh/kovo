/**
 * Shared shapes of the polyglot policy model (`policy-model-extractor.ts`): the public rule / premise / lead / model
 * contracts plus the internal guard and handler-unit records its unit parser and assembly pass exchange.
 */
import type { GuardStrengthTier, SurfaceCohortLead } from './policy-surface-cohorts.ts'
export type PolicyLanguage = 'typescript' | 'python' | 'ruby' | 'go' | 'php' | 'java'
export type PolicyGuardKind =
  | 'role_decorator'
  | 'permission_decorator'
  | 'role_call'
  | 'ability_check'
  | 'role_comparison'
  | 'role_flag'
  | 'role_procedure'
  | 'policy_authorize'
  | 'before_action'
  | 'middleware'
  | 'policy_method'
  | 'permission_class'
  | 'dependency'
export type PolicyScope = 'tenant' | 'global' | 'unknown'

/** One extracted `can(role, action, objectType, scope)` authorization rule. */
export interface PolicyRule {
  readonly role: string
  readonly action: string
  readonly objectType: string
  readonly scope: PolicyScope
  readonly guardKind: PolicyGuardKind
  readonly file: string
  readonly line: number
  readonly enclosingSymbol: string
  readonly language: PolicyLanguage
  readonly routeHint?: string
}
export interface ResourcePolicySummary {
  readonly resource: string
  readonly file: string
  readonly language: PolicyLanguage
  readonly handlers: number
  readonly guardedHandlers: number
  readonly roles: readonly string[]
  readonly unguardedPrivileged: readonly string[]
}
/** Explicit role-restriction premise (white-box guard, sibling-handler, or schema annotation evidence) for `intra_tenant_rbac_bfla`. */
export interface ExtractedRolePremise {
  readonly kind: 'whitebox_guard_premise' | 'sibling_handler_premise' | 'schema_role_annotation'
  readonly resource: string
  readonly operationHint: string
  readonly requiredRoles: readonly string[]
  readonly file: string
  readonly line: number
  readonly evidenceSummary: string
}
export interface MissingRoleGuardLead {
  /** v11: guard strength observed on the handler (sibling-divergence leads are always unguarded => `none`). */
  readonly guardStrengthTier?: GuardStrengthTier
  readonly id: string
  readonly language: PolicyLanguage
  readonly resource: string
  readonly file: string
  readonly line: number
  readonly enclosingSymbol: string
  readonly operationHint: string
  readonly requiredRoles: readonly string[]
  readonly guardedSiblings: readonly string[]
  readonly confidence: 'high' | 'medium'
  readonly reason: 'role_defining_mutation' | 'privileged_sibling_divergence'
  readonly routeHint?: string
  readonly nextActionId?: string
  readonly rolePremise: ExtractedRolePremise
}
/** One sensitive handler (privileged action / privileged read / mutation) whose guard is weaker than a role check. */
export interface GuardLevelLead {
  readonly id: string
  readonly language: PolicyLanguage
  readonly resource: string
  readonly file: string
  readonly line: number
  readonly enclosingSymbol: string
  readonly operationHint: string
  readonly verb: string
  readonly guardStrengthTier: GuardStrengthTier
  readonly sensitivity: 'privileged_action' | 'privileged_read' | 'mutation'
  readonly routeHint?: string
  readonly nextActionId?: string
  readonly targetInput?: boolean // params / input schema let the client select the target (structural)
}
export interface PolicyModel {
  readonly rules: readonly PolicyRule[]
  readonly roleHierarchy: readonly string[]
  readonly resourcePolicies: readonly ResourcePolicySummary[]
  readonly missingGuardLeads: readonly MissingRoleGuardLead[]
  readonly rolePremises: readonly ExtractedRolePremise[]
  /** v11 recall leads: weakly guarded sensitive handlers incl. privileged reads (never kernel premises). */
  readonly guardLevelLeads: readonly GuardLevelLead[]
  /** Handler count per guard strength tier (every handler, incl. reads), for recall telemetry. */
  readonly guardTierCounts: Readonly<Record<GuardStrengthTier, number>>
  readonly truncated: boolean
  readonly filesScanned: number
  readonly unguardedOperations?: readonly string[] // canonical keys of route-bound handlers with no restricting guard
  readonly cohortLeads?: readonly SurfaceCohortLead[] // advisory cross-file cohort leads (never kernel premises)
}
/** One detected guard on a handler / class line (roles resolved later by helper, policy and Gate indexes). */
export interface Guard {
  readonly kind: PolicyGuardKind
  roles: string[]
  readonly line: number
  action?: string
  objectType?: string
  readonly text: string
  readonly refs?: readonly string[]
  readonly only?: readonly string[]
  readonly except?: readonly string[]
}
/** One handler-like unit (function / method / procedure) with its own guards, route hint and deny signal. */
export interface Unit {
  readonly name: string
  readonly file: string
  readonly lang: PolicyLanguage
  readonly start: number
  readonly end: number
  readonly deco: number
  readonly cls?: string
  readonly resource: string
  readonly isPrivate: boolean
  readonly policyClass: boolean
  handlerLike: boolean
  readonly isServerAction: boolean
  readonly mutatesRole: boolean
  readonly denySignal: boolean
  readonly tokens: ReadonlySet<string>
  guards: Guard[]
  routeHint?: string
  nextActionId?: string
  ambiguous?: boolean
}
export interface ParsedFile {
  readonly file: string
  readonly lang: PolicyLanguage
  readonly units: Unit[]
  readonly classGuards: Array<{ cls: string; g: Guard }>
}
