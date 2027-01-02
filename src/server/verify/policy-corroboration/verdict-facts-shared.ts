/**
 * What a review is about, stated once for every blind review (`case-file.ts`, both tier mints): the host's premise and the
 * question its class asks. Neutral by construction: this module imports no tier file (guard:
 * `scripts/static-invariants/tier3-source-evidence-isolation.mts`, `NEUTRAL_HELPERS`).
 */
// @closed-union
import { assertNever } from '../../../shared/run-status.ts'
import {
  lookupVulnTaxonomy,
  vulnTaxonomyKey,
  type TaxonomyReviewScope,
} from '../../../vuln-taxonomy.ts'
import { isAuthBoundaryTerminalLabel, resolveTerminalContractKind } from '../../oracle-spec.ts'
import {
  resolveOracleRoute,
  routeSettlesNonAuthz,
  routesOfLabel,
  type ProveOracleDescriptor,
} from '../coding-prove/prove-oracle-routing.ts'
import { confirmedPairingOf } from '../coding-prove/oracle-spec-compile.ts'

/** What the host read the probe as: off the recorded request and the live effect it settled (`reviewedOperationOf`). */
export type ReviewedOperation =
  | { readonly kind: 'decoded'; readonly effect: 'read' | 'write' }
  /** The capsule records no probe. */
  | { readonly kind: 'unstated' }

/**
 * Whether a class is an access-control class. One that is not (e.g. an injection sink) has no live effect
 * (`LiveEffectByScope`), so no review is ever opened on it, but for a stored script the host saw run (`LiveEffectOn`).
 */
export type FactScope = TaxonomyReviewScope

/**
 * The value an anonymous probe was let in by, where the same request without it and with another value was refused and no
 * recorded answer handed it out (`gated-credential.ts`). `spellings` are seals of that value, never the value.
 */
export type GatedCredential = 'none' | { readonly spellings: readonly [string, ...string[]] }

/** What the host fixed about a review before the reviewer saw it. */
export interface ReviewPremise {
  readonly operation: ReviewedOperation
  readonly gatedCredential: GatedCredential
}

/** The scope a registered terminal contract settles for `label` (`null`: no contract is registered for it). */
function terminalScopeOf(label: string): FactScope | null {
  const contract = resolveTerminalContractKind(label)
  switch (contract) {
    case null:
      return null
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
 * The class whose taxonomy entry declares another defect than the `access_control` contract the kernel settles it under
 * (`mass_assignment`: which fields a permitted write accepts; `csrf`: whether a request proves its own origin), else
 * `null`. Who may call the operation answers neither, so the declaration wins.
 */
function splitClassOf(vulnClass: string | undefined): string | null {
  const entry = lookupVulnTaxonomy(vulnClass)
  return entry?.reviewScope === 'not_access_control' &&
    resolveTerminalContractKind(entry.id) === 'access_control'
    ? entry.id
    : null
}

/**
 * The actors one access-control review argues about, read from its oracle route's declared persona pairing:
 * `cross_tenant` (a caller in another tenant than the owner) or `same_tenant` (two principals of one tenant, a role
 * question). A sealed capsule's oracle label (`sealedAs`, e.g. a native RBAC review stamped `access_control`) speaks
 * for the routes sealing under it, so it reads their pairing. `unscoped`: a non-authz class, a label no route names or
 * seals under, routes that disagree on their actors, or a route pairing any or distinct principals.
 */
export type ReviewActorScope = 'cross_tenant' | 'same_tenant' | 'unscoped'

/**
 * The one question a review argues on its operation:
 *   - `access_control`: who may run it, about the actors the class names;
 *   - `credential_check`: whether the one check the route `id` names (a token's signature, a second factor) can be skipped.
 *     It reads the access-control facts, and still no tenancy or role verdict answers it, nor does another check's;
 *   - `defect`: how the code treats its input or state, under the contract named `id`: its own oracle route or class;
 *   - `unspecified`: no class was stated, or none any registry knows: which fact set answers it is not known.
 */
export type ReviewQuestion =
  | { readonly kind: 'access_control'; readonly actor: ReviewActorScope }
  | { readonly kind: 'credential_check'; readonly id: string }
  | { readonly kind: 'defect'; readonly id: string }
  | { readonly kind: 'unspecified' }

const UNSPECIFIED = Object.freeze({ kind: 'unspecified' }) satisfies ReviewQuestion

/** A question whose fact set is known. */
export type SettledQuestion = Exclude<ReviewQuestion, { readonly kind: 'unspecified' }>

/** The class the defect review of a claim that states no known class is stored under. */
const UNTYPED_DEFECT_CLASS = 'unspecified_input_handling'

const classDefect = (id: string): SettledQuestion => ({ kind: 'defect', id })

/**
 * The class a label names among the several of one AuthZ route when its own taxonomy entry declares another scope than the
 * route's, else `null`: a route that settles an access-control class may also settle a defect (a forged login beside a
 * leaked credential), and who may call the operation does not answer the second.
 */
function aliasedDefectOf(label: string, route: ProveOracleDescriptor | null): string | null {
  const entry = lookupVulnTaxonomy(label)
  return route !== null &&
    route.aliases.includes(label) &&
    !routeSettlesNonAuthz(route) &&
    entry?.reviewScope === 'not_access_control'
    ? entry.id
    : null
}

/** The question a route's own row declares, given the access-control one its persona pairing reads as. */
function routeQuestionOf(
  route: ProveOracleDescriptor,
  accessControl: SettledQuestion,
): SettledQuestion {
  if (routeSettlesNonAuthz(route)) return classDefect(route.canonical)
  return route.spec.provesCredentialCheck === true
    ? { kind: 'credential_check', id: route.canonical }
    : accessControl
}

/**
 * The question a class (`null`: none was stated) asks, first match wins:
 *   1. a class {@link splitClassOf} names, by its own name or as the kernel class of its route, or one
 *      {@link aliasedDefectOf} names;
 *   2. the declarations of the one oracle route the label names or is sealed by ({@link routeQuestionOf});
 *   3. the registered terminal contract of the class;
 *   4. the `reviewScope` its taxonomy entry declares;
 *   5. `access_control` for a label several routes seal under, `unspecified` for one no registry knows.
 */
export function reviewedQuestionOf(vulnClass: string | null): ReviewQuestion {
  if (vulnClass === null) return UNSPECIFIED
  if (vulnClass === UNTYPED_DEFECT_CLASS) return classDefect(vulnClass)
  // A registered class resolves alike however it is spelled (`mass-assignment`).
  const label = vulnTaxonomyKey(vulnClass) ?? vulnClass.trim().toLowerCase()
  const entry = lookupVulnTaxonomy(label)
  const routes = routesOfLabel(label)
  const route = routes.length === 1 ? routes[0]! : null
  const split =
    splitClassOf(label) ?? splitClassOf(route?.kernelVulnClass) ?? aliasedDefectOf(label, route)
  if (split !== null) return classDefect(split)
  const actors = new Set(routesOfLabel(vulnClass).map(routeActorScopeOf))
  const [only = 'unscoped'] = actors
  const accessControl: SettledQuestion = {
    kind: 'access_control',
    actor: actors.size === 1 ? only : 'unscoped',
  }
  if (route !== null) return routeQuestionOf(route, accessControl)
  const terminal = terminalScopeOf(label)
  if (terminal === 'not_access_control') return classDefect(label)
  if (terminal === null && entry?.reviewScope === 'not_access_control') return classDefect(entry.id)
  return terminal === null && entry === null && routes.length === 0 ? UNSPECIFIED : accessControl
}

/** The contract a question's verdict settles and the actors it concerns. */
interface ReviewTerms {
  readonly contract: string
  readonly actor: ReviewActorScope
}

/**
 * Every access-control class is the one contract of who may run the operation (`bola` and `intra_tenant_rbac` are one);
 * each credential check and each defect is its own.
 * An `unspecified` question is a contract of its own: it never joins an access-control group.
 */
export function reviewTermsOf(question: ReviewQuestion): ReviewTerms {
  switch (question.kind) {
    case 'access_control':
      return { contract: 'access_control', actor: question.actor }
    case 'credential_check':
    case 'defect':
      return { contract: question.id, actor: 'unscoped' }
    case 'unspecified':
      return { contract: 'unspecified', actor: 'unscoped' }
    default:
      return assertNever(question, 'ReviewQuestion')
  }
}

const settledScopeOf = ({ kind }: SettledQuestion): FactScope => {
  switch (kind) {
    case 'access_control':
    case 'credential_check':
      return 'access_control'
    case 'defect':
      return 'not_access_control'
    default:
      return assertNever(kind, 'SettledQuestion')
  }
}

/**
 * The question of a class the HOST settled something under: a sealed capsule's oracle, a finding, a reviewed case. Never
 * `unspecified`: a sealed label no registry names keeps the access-control reading (a session, the anonymous veto and
 * the record's owner are asked of it), as does the access-control review of an untyped claim, stored under its own label.
 */
export function settledQuestionOf(vulnClass: string): SettledQuestion {
  const question = reviewedQuestionOf(vulnClass)
  return question.kind === 'unspecified' ? { kind: 'access_control', actor: 'unscoped' } : question
}

const termsOfClass = (vulnClass: string): ReviewTerms => reviewTermsOf(settledQuestionOf(vulnClass))

export const factScopeOf = (vulnClass: string): FactScope =>
  settledScopeOf(settledQuestionOf(vulnClass))
export const reviewedContractOf = (vulnClass: string): string => termsOfClass(vulnClass).contract

function routeActorScopeOf(route: ProveOracleDescriptor): ReviewActorScope {
  const pairing = confirmedPairingOf(route.spec)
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

/**
 * Whether a review of `settled` answers `claimed`: one contract, about the same actors. A same-tenant role review
 * never answers a cross-tenant question (or the reverse); a class naming no actors meets either.
 */
export const answersQuestion = (settled: ReviewQuestion, claimed: ReviewQuestion): boolean =>
  refutesQuestion(settled, claimed) || refutesQuestion(claimed, settled)

/**
 * Whether a kernel refutation of `settled` leaves nothing to argue for `claimed`: one contract, and actors no
 * wider than the ones judged. Directional, unlike {@link answersQuestion}: a refuted cross-tenant read says nothing about
 * a claim that names no actors, while an unscoped refutation covers every actor pairing of its contract.
 */
export function refutesQuestion(settled: ReviewQuestion, claimed: ReviewQuestion): boolean {
  const [refuted, asked] = [reviewTermsOf(settled), reviewTermsOf(claimed)]
  return (
    refuted.contract === asked.contract &&
    (refuted.actor === asked.actor || refuted.actor === 'unscoped')
  )
}

/**
 * Whether an operation settled as `settled` leaves nothing to argue for `claimed`: it answers the same question
 * (`answersQuestion`: a cross-tenant confirm leaves a same-tenant role claim open), or, across two contracts, both name one
 * route, or one is the kernel class the other's route reports. A confirm reports its route's kernel class (`sqli`) while a
 * lead names the route (`query_differential`), and the two need not resolve to one contract by name alone. Within one
 * contract the actors alone decide, and two routes never meet through a kernel class they merely share (one burst held
 * within its limit says nothing about another invariant).
 */
export function settlesReviewOf(settled: string, claimed: string): boolean {
  const [answered, asked] = [settledQuestionOf(settled), settledQuestionOf(claimed)]
  if (reviewTermsOf(answered).contract === reviewTermsOf(asked).contract)
    return answersQuestion(answered, asked)
  const [a, b] = [settled, claimed].map(name => name.trim().toLowerCase())
  const [routeA, routeB] = [resolveOracleRoute(settled), resolveOracleRoute(claimed)]
  if (routeA !== null && routeA === routeB) return true
  return routeA?.kernelVulnClass === b || routeB?.kernelVulnClass === a
}
