/**
 * The closed facts a Tier 3 source reviewer states before its label, and the one tuple a defect may pair with.
 *
 * The four access-control facts are Tier 2's own frozen arrays (`verdict-facts-shared.ts`). `requirementBasis` is Tier
 * 3's own: a source review starts from a claim, so it must say WHAT establishes that the check is needed. A comment, a
 * disabled annotation or a document stating the need is `non_executable_text_only` and never convicts.
 *
 * `factScopeOf` decides from the host's oracle registry whether the class is an access-control class. When it is not
 * (e.g. an injection sink), no caller restriction exists to describe, so the four access-control facts offer exactly
 * `not_applicable`; every other class, an unregistered one included, answers the full set (fail closed).
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isAuthBoundaryTerminalLabel, resolveTerminalContractKind } from '../../oracle-spec.ts'
import { resolveOracleRoute, routeSettlesNonAuthz } from '../coding-prove/prove-oracle-routing.ts'
import {
  EXECUTED_BRANCH_DATA,
  EXECUTED_BRANCH_POLICIES,
  PLATFORM_GLOBAL_AUTHORITIES,
  RESTRICTION_BASES,
  type VerdictFacts,
} from '../policy-corroboration/verdict-facts-shared.ts'

/** What establishes that the check the claim calls missing is needed. */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_source_evidence_verdict tool call — closed ADT discriminants, never a semantic classifier
export const REQUIREMENT_BASES = Object.freeze([
  'executable_production_code',
  'non_executable_text_only',
  'none_found',
] as const)
export type RequirementBasis = (typeof REQUIREMENT_BASES)[number]

/** What a cited span shows: the code that runs without the check, or the executable code that establishes it. */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_source_evidence_verdict tool call — closed ADT discriminants, never a semantic classifier
export const CITATION_ROLES = Object.freeze(['unguarded_path', 'restriction'] as const)
export type CitationRole = (typeof CITATION_ROLES)[number]

/** What an access-control fact offers when the class is no access-control class. */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_source_evidence_verdict tool call — closed ADT discriminants, never a semantic classifier
const NOT_APPLICABLE = Object.freeze(['not_applicable'] as const)
type NotApplicable = (typeof NOT_APPLICABLE)[number]

/** The five facts of one verdict call. */
export type SourceReviewFacts = {
  readonly [K in keyof VerdictFacts]: VerdictFacts[K] | NotApplicable
} & { readonly requirementBasis: RequirementBasis }
export type SourceFactKey = keyof SourceReviewFacts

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

/**
 * The only values a defect may pair with beside `not_applicable`, which only a class without that fact offers (a strict
 * whitelist: a value added to a fact never convicts by default).
 */
const CONVICTING: FactValues = {
  platformGlobalAuthority: ['none', 'bypassed_or_misapplied'],
  executedBranchData: ['tenant_private_or_state_change'],
  executedBranchPolicy: ['restricted_or_bypassed'],
  restrictionBasis: ['same_entity_read_restricted'],
  requirementBasis: ['executable_production_code'],
}

const has = (values: readonly string[], value: string): boolean => values.includes(value)

/** The first fact a defect of this scope contradicts, as `key value` (`null`: the convicting tuple). */
export function nonConvictingFactOf(facts: SourceReviewFacts, scope: FactScope): string | null {
  const convicts = (key: SourceFactKey): boolean =>
    has(FACT_VALUES[scope][key], facts[key]) &&
    (has(NOT_APPLICABLE, facts[key]) || has(CONVICTING[key], facts[key]))
  const key = SOURCE_FACT_KEYS.find(k => !convicts(k))
  return key === undefined ? null : `${key} ${facts[key]}`
}

/**
 * Whether a host vulnerability class is an access-control class: the oracle route's own `nonAuthz` declaration, else
 * the registered terminal contract of the class. A class neither registry knows is `access_control`.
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
