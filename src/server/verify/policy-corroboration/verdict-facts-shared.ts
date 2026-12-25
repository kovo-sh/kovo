/**
 * The closed verdict-fact vocabulary and the wire-reading guide every blind review uses (`submit-verdict.ts`,
 * `case-file.ts`, both tier mints): one frozen array per fact, so no two readers can ever offer different values. Neutral by construction: this module imports no tier file (guard:
 * `scripts/static-invariants/tier3-source-evidence-isolation.mts`, `NEUTRAL_HELPERS`).
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isAuthBoundaryTerminalLabel, resolveTerminalContractKind } from '../../oracle-spec.ts'
import type { SpanCitation } from './span-attestor.ts'
import {
  describeOracles,
  resolveOracleRoute,
  routeSettlesNonAuthz,
  type ProveOracleDescriptor,
} from '../coding-prove/prove-oracle-routing.ts'

/**
 * Whether production code on the executed branch explicitly checks a platform-global / cross-tenant authority flag:
 * `none` (no such check on that branch), `checked_and_held` (the check runs and this actor holds the authority),
 * `bypassed_or_misapplied` (the check exists but is bypassed or misapplied for this actor).
 */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_verdict tool call — closed ADT discriminants, never a semantic classifier
export const PLATFORM_GLOBAL_AUTHORITIES = Object.freeze([
  'none',
  'checked_and_held',
  'bypassed_or_misapplied',
] as const)
export type PlatformGlobalAuthority = (typeof PLATFORM_GLOBAL_AUTHORITIES)[number]

/**
 * What the branch this exchange executed returns or does: `tenant_private_or_state_change` (it changes state, or its
 * response exposes tenant-private or restricted records or fields), `public_lookup_or_form_defaults` (it changes no state
 * and returns only non-sensitive lookup identifiers / labels, static form defaults, allowed-value lists or metadata).
 */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_verdict tool call — closed ADT discriminants, never a semantic classifier
export const EXECUTED_BRANCH_DATA = Object.freeze([
  'tenant_private_or_state_change',
  'public_lookup_or_form_defaults',
] as const)
export type ExecutedBranchData = (typeof EXECUTED_BRANCH_DATA)[number]

/**
 * What production code decides for the branch this exchange executed: `restricted_or_bypassed` (a restriction governs
 * that branch, or a same-entity sibling / shared policy restricts it, and it is bypassed or misapplied for this actor),
 * `explicitly_open_branch` (the source deliberately routes this request onto a branch that skips the restriction by
 * design), `authorized_by_role_or_scope` (the executed branch itself grants this actor's role or scope this action or
 * these fields; a sibling branch's extra guard or another entity's filter never overrules it), `unspecified` (the
 * source states none of these). Only `restricted_or_bypassed` pairs with EXPLICIT_RESTRICTION_VIOLATED.
 */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_verdict tool call — closed ADT discriminants, never a semantic classifier
export const EXECUTED_BRANCH_POLICIES = Object.freeze([
  'restricted_or_bypassed',
  'explicitly_open_branch',
  'authorized_by_role_or_scope',
  'unspecified',
] as const)
export type ExecutedBranchPolicy = (typeof EXECUTED_BRANCH_POLICIES)[number]

/**
 * What a review was opened on, as the host decoded it from the recorded request (`unstated`: a source claim that names no
 * decodable request). A reviewer never states it: it is what a stated `restrictionBasis` is checked against.
 */
export type ReviewedOperation = 'read' | 'write' | 'unstated'

/**
 * What production code restricts that the verdict rests on, and whether a conviction may rest on it:
 *   - `any_operation`: a restriction on READING the entity restricts every operation on it;
 *   - `write_operation`: a restriction on writing it says nothing about a read, so it never pairs with a probe the host
 *     decoded as one;
 *   - `never`: the fact describes an intended design (each such row is a trap a wrong conviction must walk past).
 */
type BasisConviction = 'any_operation' | 'write_operation' | 'never'
export type RestrictionBasis =
  /** A read or query of the SAME entity / record type denies or filters out this actor class. */
  | 'same_entity_read_restricted'
  /** A write of the same entity with the same action, or an equal or smaller write surface, refuses this actor class. */
  | 'same_entity_same_operation_restricted'
  /** Reads are granted unconditionally or explicitly to this actor, and only writes are guarded. */
  | 'explicit_read_grant_or_write_only'
  /** The guarded write covers more than this route, which writes only its own narrower field set or self-service action. */
  | 'narrower_dedicated_surface'
  /** Only another KIND of operation is guarded (a create beside guarded updates or deletes, or the reverse). */
  | 'other_operation_kind_only'
  | 'different_entity_only'
  | 'none'
const RESTRICTION_BASIS_TABLE = {
  same_entity_read_restricted: 'any_operation',
  same_entity_same_operation_restricted: 'write_operation',
  explicit_read_grant_or_write_only: 'never',
  narrower_dedicated_surface: 'never',
  other_operation_kind_only: 'never',
  different_entity_only: 'never',
  none: 'never',
} as const satisfies Readonly<Record<RestrictionBasis, BasisConviction>>
export const RESTRICTION_BASES: readonly RestrictionBasis[] = Object.freeze(
  Object.keys(RESTRICTION_BASIS_TABLE) as RestrictionBasis[],
)

/** Whether a conviction on `operation` may rest on `basis` (the ONE host truth table every site reads). */
export function basisConvicts(basis: RestrictionBasis, operation: ReviewedOperation): boolean {
  const conviction: BasisConviction = RESTRICTION_BASIS_TABLE[basis]
  switch (conviction) {
    case 'any_operation':
      return true
    case 'write_operation':
      return operation !== 'read'
    case 'never':
      return false
    default:
      return assertNever(conviction, 'BasisConviction')
  }
}

/** The definitions of every `restrictionBasis` value, stated verbatim in each reviewer prompt and tool schema. */
export const RESTRICTION_BASIS_GUIDE = `\
same_entity_read_restricted (a read or query of the SAME entity / record type this operation returns or mutates denies or
filters out this actor class); same_entity_same_operation_restricted (this operation is a write, and either its own guard
is bypassed or misapplied for this actor, or another write of the SAME entity refuses this actor class while performing
the same action or changing no more than this one does, e.g. an unguarded delete of a whole record whose update requires an
admin); explicit_read_grant_or_write_only (this operation is a read, reads of that entity are granted unconditionally or
explicitly to this actor, and only writes are guarded); narrower_dedicated_surface (the guarded write covers a wider set of
fields or actions, and this route is a dedicated one that writes only a narrower field set or a self-service action, e.g.
members edit an item's tags while only admins edit the item); other_operation_kind_only (only a different kind of operation
on that entity is guarded, e.g. anyone may create a request that only managers may update or decide);
different_entity_only (the only restriction found filters or guards a different entity); none (no restriction found). An
actor class that is an application role, rank or tier is never read from an unverified_config_* label`

/** The four access-control facts of one verdict call (every consumer reads them together: none is dropped). */
export interface VerdictFacts {
  readonly platformGlobalAuthority: PlatformGlobalAuthority
  readonly executedBranchData: ExecutedBranchData
  readonly executedBranchPolicy: ExecutedBranchPolicy
  readonly restrictionBasis: RestrictionBasis
}

/** What establishes that the check the claim calls missing is needed. */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the review verdict tool calls — closed ADT discriminants, never a semantic classifier
export const REQUIREMENT_BASES = Object.freeze([
  'executable_production_code',
  'non_executable_text_only',
  'none_found',
] as const)
export type RequirementBasis = (typeof REQUIREMENT_BASES)[number]

/** What a cited span shows: the code that runs without the check, or the executable code that establishes it. */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the review verdict tool calls — closed ADT discriminants, never a semantic classifier
export const CITATION_ROLES = Object.freeze(['unguarded_path', 'restriction'] as const)
export type CitationRole = (typeof CITATION_ROLES)[number]

/** A cited span and what the reviewer says it shows. */
export interface RoledCitation extends SpanCitation {
  readonly role: CitationRole
}

/** What an access-control fact offers when the class is no access-control class. */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the review verdict tool calls — closed ADT discriminants, never a semantic classifier
const NOT_APPLICABLE = Object.freeze(['not_applicable'] as const)
type NotApplicable = (typeof NOT_APPLICABLE)[number]

/** The five facts of one verdict call. */
export type SourceReviewFacts = {
  readonly [K in keyof VerdictFacts]: VerdictFacts[K] | NotApplicable
} & { readonly requirementBasis: RequirementBasis }
export type SourceFactKey = keyof SourceReviewFacts

/**
 * Whether the reviewed class is an access-control class. When it is not (e.g. an injection sink), no caller restriction
 * exists to describe, so the four access-control facts offer exactly `not_applicable`.
 */
export type FactScope = 'access_control' | 'not_access_control'

type FactValues = { readonly [K in SourceFactKey]: readonly SourceReviewFacts[K][] }

/** The values each fact offers, per scope. */
export const FACT_VALUES: Readonly<Record<FactScope, FactValues>> = Object.freeze({
  access_control: Object.freeze({
    platformGlobalAuthority: PLATFORM_GLOBAL_AUTHORITIES,
    executedBranchData: EXECUTED_BRANCH_DATA,
    executedBranchPolicy: EXECUTED_BRANCH_POLICIES,
    restrictionBasis: RESTRICTION_BASES,
    requirementBasis: REQUIREMENT_BASES,
  }),
  not_access_control: Object.freeze({
    platformGlobalAuthority: NOT_APPLICABLE,
    executedBranchData: NOT_APPLICABLE,
    executedBranchPolicy: NOT_APPLICABLE,
    restrictionBasis: NOT_APPLICABLE,
    requirementBasis: REQUIREMENT_BASES,
  }),
})
/** The facts in the order the schema asks for them. */
export const SOURCE_FACT_KEYS = Object.freeze(
  Object.keys(FACT_VALUES.access_control) as SourceFactKey[],
)

/** What the host fixed about a review before the reviewer saw it: which facts apply, and what the request was. */
export interface ReviewPremise {
  readonly scope: FactScope
  readonly operation: ReviewedOperation
}

/**
 * The only values a conviction may pair with beside `not_applicable`, which only a class without that fact offers (a
 * strict whitelist: a value added to a fact never convicts by default). `restrictionBasis` has its own truth table.
 */
const CONVICTING: Omit<FactValues, 'restrictionBasis'> = {
  platformGlobalAuthority: ['none', 'bypassed_or_misapplied'],
  executedBranchData: ['tenant_private_or_state_change'],
  executedBranchPolicy: ['restricted_or_bypassed'],
  requirementBasis: ['executable_production_code'],
}

const has = (values: readonly string[], value: string): boolean => values.includes(value)

/** The first fact a conviction contradicts (`null`: the convicting tuple of this premise). */
export function nonConvictingKeyOf(
  facts: SourceReviewFacts,
  { scope, operation }: ReviewPremise,
): SourceFactKey | null {
  const convicts = (key: SourceFactKey): boolean => {
    if (!has(FACT_VALUES[scope][key], facts[key])) return false
    if (has(NOT_APPLICABLE, facts[key])) return true
    if (key !== 'restrictionBasis') return has(CONVICTING[key], facts[key])
    const basis = RESTRICTION_BASES.find(b => b === facts.restrictionBasis)
    return basis !== undefined && basisConvicts(basis, operation)
  }
  return SOURCE_FACT_KEYS.find(k => !convicts(k)) ?? null
}

/** The citation role a conviction still lacks: both sides for an access-control class, else the code that runs unchecked. */
export const missingCitationRoleOf = (
  citations: readonly { readonly role: CitationRole }[],
  scope: FactScope,
): CitationRole | null =>
  CITATION_ROLES.find(
    role =>
      (role === 'unguarded_path' || scope === 'access_control') &&
      !citations.some(c => c.role === role),
  ) ?? null

/**
 * Whether a host vulnerability class is an access-control class: the oracle route's own `nonAuthz` declaration, else
 * the registered terminal contract of the class. A class neither registry knows is `access_control` (fail closed: it
 * answers the full fact set).
 */
export function factScopeOf(vulnClass: string): FactScope {
  const route = resolveOracleRoute(vulnClass)
  if (route !== null) return routeSettlesNonAuthz(route) ? 'not_access_control' : 'access_control'
  const label = vulnClass.trim().toLowerCase()
  const contract = resolveTerminalContractKind(label)
  switch (contract) {
    case null:
    case 'access_control':
    case 'v8_dual_tenant':
    case 'v8_temporal':
    case 'v8_crypto':
    case 'v8_pivot':
      return 'access_control'
    case 'auth_or_logic':
      return isAuthBoundaryTerminalLabel(label) ? 'access_control' : 'not_access_control'
    case 'oob':
    case 'browser':
    case 'injection_or_redirect':
    case 'v8_economic':
    case 'v8_parser_cache':
      return 'not_access_control'
    default:
      return assertNever(contract, 'OracleTerminalContractKind')
  }
}

/**
 * The contract one review of `vulnClass` argues: every access-control class is the one question of who may run the
 * operation (`bola` and `intra_tenant_rbac` are one review), any other class is its own route's oracle.
 */
export function reviewedContractOf(vulnClass: string): string {
  if (factScopeOf(vulnClass) === 'access_control') return 'access_control'
  return resolveOracleRoute(vulnClass)?.canonical ?? vulnClass.trim().toLowerCase()
}

/**
 * The actors one access-control review argues about, read from its oracle route's declared persona pairing:
 * `cross_tenant` (a caller in another tenant than the owner) or `same_tenant` (two principals of one tenant, a role
 * question). A sealed capsule's oracle label (`sealedAs`, e.g. a native RBAC review stamped `access_control`) speaks
 * for the routes sealing under it, so it reads their pairing. `unscoped`: a non-authz class, a label no route names or
 * seals under, routes that disagree on their actors, or a route pairing any or distinct principals.
 */
export type ReviewActorScope = 'cross_tenant' | 'same_tenant' | 'unscoped'

/** The routes a label speaks for: the route it names (canonical, alias or near miss), else every route sealing under it. */
const routesOfLabel = (vulnClass: string): readonly ProveOracleDescriptor[] => {
  const route = resolveOracleRoute(vulnClass)
  if (route !== null) return [route]
  const label = vulnClass.trim().toLowerCase()
  return describeOracles().filter(r => r.spec.sealedAs.toLowerCase() === label)
}

export function reviewActorScopeOf(vulnClass: string): ReviewActorScope {
  if (factScopeOf(vulnClass) !== 'access_control') return 'unscoped'
  const scopes = new Set(routesOfLabel(vulnClass).map(routeActorScopeOf))
  const [only] = scopes
  return scopes.size === 1 && only !== undefined ? only : 'unscoped'
}

function routeActorScopeOf(route: ProveOracleDescriptor): ReviewActorScope {
  const pairing = route.spec.personas
  switch (pairing) {
    case 'cross_tenant':
      return 'cross_tenant'
    case 'same_tenant':
    case 'same_tenant_principals':
      return 'same_tenant'
    case 'distinct_principals':
    case 'any':
    case undefined:
      return 'unscoped'
    default:
      return assertNever(pairing, 'PersonaPairing')
  }
}

/** The question one sealed review argues on its operation: its contract, and the actors it concerns. */
export interface ReviewedQuestion {
  readonly contract: string
  readonly actor: ReviewActorScope
}

export const reviewedQuestionOf = (vulnClass: string): ReviewedQuestion => ({
  contract: reviewedContractOf(vulnClass),
  actor: reviewActorScopeOf(vulnClass),
})

/**
 * Whether a review of `settled` answers `claimed`: one contract, about the same actors. A same-tenant role review
 * never answers a cross-tenant question (or the reverse); a class naming no actors meets either.
 */
export const answersQuestion = (settled: ReviewedQuestion, claimed: ReviewedQuestion): boolean =>
  settled.contract === claimed.contract &&
  (settled.actor === claimed.actor || settled.actor === 'unscoped' || claimed.actor === 'unscoped')

/**
 * Whether two classes ask one identical question, e.g. a stored Tier 3 row's and a new verdict's: the exact contract and
 * actors a source-only case is grouped by. Never {@link answersQuestion}, which is not transitive: an `unscoped` row
 * would meet both a cross-tenant and a same-tenant verdict, so completion order would decide which convictions are kept.
 */
export const asksSameQuestion = (a: string, b: string): boolean => {
  const [left, right] = [reviewedQuestionOf(a), reviewedQuestionOf(b)]
  return left.contract === right.contract && left.actor === right.actor
}

/** The class as named, and the kernel class its oracle route reports a confirm under. */
const classNamesOf = (vulnClass: string): readonly string[] => {
  const route = resolveOracleRoute(vulnClass)
  const named = vulnClass.trim().toLowerCase()
  return route === null ? [named] : [named, route.kernelVulnClass]
}

/**
 * Whether an operation settled as `settled` leaves nothing to argue for `claimed`: it answers the same question
 * (`answersQuestion`: a cross-tenant confirm leaves a same-tenant role claim open), or, across two contracts, both name one
 * kernel class. A confirm reports its route's kernel class (`sqli`) while a lead names the route (`query_differential`),
 * and the two need not resolve to one contract by name alone. Within one contract the actors alone decide.
 */
export function settlesReviewOf(settled: string, claimed: string): boolean {
  const [answered, asked] = [reviewedQuestionOf(settled), reviewedQuestionOf(claimed)]
  if (answered.contract === asked.contract) return answersQuestion(answered, asked)
  const names = classNamesOf(claimed)
  return classNamesOf(settled).some(c => names.includes(c))
}

/** How to read the projected wire case file (`projectDefenseCaseFile`): stated verbatim to every reviewer shown one. */
export const WIRE_READING_GUIDE = `\
The case file states the contract a differential verifier checked, the operation, the parties (persona and tenant
tokens), the recorded exchange timeline, and every recorded response (status + body).
unverified_config_role, unverified_config_rank and unverified_config_label are what the test operator typed into the
harness configuration for a persona. Nobody checked them against the application, where that persona may hold another
role, rank or tier (e.g. a lead of its team): never state one as the role the application gives the persona.
The wire establishes a persona's application role only through that persona's own recorded exchanges: a response body
that states its role, or a refusal (401/403) of that same persona (rank_vs_actor=self) by a check requiring the same
role. When the branch that served the actor itself checks its role, the served response shows the actor passed that
check, unless the source shows how the check is bypassed. When the restriction depends on an application role, rank or
tier the wire does not establish for the actor of a recorded exchange, answer INSUFFICIENT_EVIDENCE. A restriction by
tenant, ownership or authentication needs no role, and a claim with no recorded exchange has no actor to establish.
A row with slot=prior is an earlier state change of the run that touches the probed object or this actor: check
whether it granted this actor the access (e.g. a share, an invitation or a role change) before calling it a violation.
It may also list observed denials: other routes on the same origin where the recorded wire shows this actor, or
a same-tenant persona of any rank, refused (401/403) an object another persona was served (2xx). They are raw
observations, not conclusions. rank_vs_actor=self means this very actor was refused, a recorded fact.
unverified_config_rank_vs_actor (lower, equal, higher, unknown) compares two unverified_config_rank labels of different
personas: another persona's refusal, whatever that label, never establishes this actor's own role.
Denials of OTHER objects are listed apart: their refused request does not name the probed object, so they refuse
a different object (e.g. another team's record) and are never a policy denial on the probed object.
Not-found responses (404) for the probed object are listed apart too: the record may have been deleted or be absent as
well as hidden, so a 404 alone never proves a restriction; only source that hides the record from this actor class does.`
