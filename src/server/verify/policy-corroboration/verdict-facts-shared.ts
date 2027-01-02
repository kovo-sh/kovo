/**
 * The closed verdict-fact table and the wire-reading guide every blind review uses (`submit-verdict.ts`,
 * `case-file.ts`, both tier mints): one row per value, so no two readers can ever offer or define different ones. Neutral by construction: this module imports no tier file (guard:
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
import type { SpanCitation } from './span-attestor.ts'
import {
  resolveOracleRoute,
  routeSettlesNonAuthz,
  routesOfLabel,
  type ProveOracleDescriptor,
} from '../coding-prove/prove-oracle-routing.ts'
import { confirmedPairingOf } from '../coding-prove/oracle-spec-compile.ts'

/**
 * What a review was opened on. A reviewer never states it: it is what a stated `restrictionBasis` is checked against.
 *   - `decoded`: a wire fact, read off the recorded request and the live effect it settled (`reviewedOperationOf`);
 *   - `unstated`: the capsule records no probe.
 */
export type ReviewedOperation =
  | { readonly kind: 'decoded'; readonly effect: 'read' | 'write' }
  | { readonly kind: 'unstated' }

/**
 * Whether a conviction may rest on a stated value:
 *   - `any_operation`: always;
 *   - `write_operation`: only where the host attested what the request did (`WitnessedEffect`), and never beside a probe it
 *     decoded as a read (a restriction on writing an entity says nothing about reading it);
 *   - `stored_sink_execution`: only on a review of a stored script the host saw run (`ReviewPremise.effectPlane`), where no
 *     other `restrictionBasis` convicts;
 *   - `gated_credential`: only where the wire shows a value the operation checks (`ReviewPremise.gatedCredential`);
 *   - `never`: the value describes an intended or unproven state (a trap a wrong conviction must walk past).
 */
type Conviction =
  | 'any_operation'
  | 'write_operation'
  | 'stored_sink_execution'
  | 'gated_credential'
  | 'never'

interface AdjudicationFactSpec {
  /** What the fact settles, completing "Submit ... as <fact>". */
  readonly asks: string
  /** Every offered value: its one definition, and whether a conviction may state it. */
  readonly values: Readonly<
    Record<string, { readonly means: string; readonly convicts: Conviction }>
  >
}

/**
 * THE table of the five closed facts of one verdict call, in schema order: the offered values, the host's truth table and
 * each definition, stated once. The reviewer prompts render the definitions (`ADJUDICATION_FACTS_GUIDE`), the tool schema
 * only what each fact asks, and the decoder and both mints read `convicts`: a new value needs every column to compile, and
 * none convicts by default.
 */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the review verdict tool calls — closed ADT discriminants, never a semantic classifier
export const ADJUDICATION_FACT_SPECS = {
  platformGlobalAuthority: {
    asks: 'whether the executed branch explicitly checks a platform-global / cross-tenant authority flag',
    values: {
      none: { means: 'no such check runs on that branch', convicts: 'any_operation' },
      checked_and_held: {
        means: 'the check runs and this actor holds the authority',
        convicts: 'never',
      },
      bypassed_or_misapplied: {
        means: 'the check exists but is bypassed or misapplied for this actor',
        convicts: 'any_operation',
      },
    },
  },
  executedBranchData: {
    asks: 'what the executed branch returns or does',
    values: {
      tenant_private_or_state_change: {
        means:
          'it changes state, or its response exposes tenant-private or restricted records or fields',
        convicts: 'any_operation',
      },
      public_lookup_or_form_defaults: {
        means:
          'it changes no state and returns only non-sensitive lookup identifiers or labels, static form defaults, ' +
          'allowed-value lists or metadata',
        convicts: 'never',
      },
    },
  },
  executedBranchPolicy: {
    asks: 'what production code decides for the executed branch',
    values: {
      restricted_or_bypassed: {
        means:
          'a restriction on that branch, or a same-entity sibling or shared policy restricting it, is bypassed or ' +
          "misapplied for this actor, or that branch exposes or changes another principal's live authentication or " +
          'authorization material without a dominating grant in scope, or raises a privilege binding above the ' +
          "actor's tier",
        convicts: 'any_operation',
      },
      explicitly_open_branch: {
        means:
          'the source deliberately routes this request onto a branch that skips the restriction by design, e.g. a ' +
          'lookup or options branch that serves dropdown values without the guard its other branches run, an ' +
          'unconditional read-open directory whose reads skip the guard its writes run, or a search or directory branch ' +
          'whose code explicitly overrides, resets or widens an inherited / parent query scope, as opposed to a guard ' +
          'omitted on a direct record lookup',
        convicts: 'never',
      },
      authorized_by_role_or_scope: {
        means:
          "the executed branch explicitly grants this actor's role or scope this action and the fields it reads or sets, e.g. a scoped " +
          'role with an explicit action or field-read grant; a guard on a sibling branch or another action, e.g. an edit ' +
          'refused to that role, or a filter on a different entity, never overrules that grant; never a subordinate or ' +
          "cross-scope check for a higher-ranked or foreign principal's live credentials, or a privilege above the " +
          "actor's own tier",
        convicts: 'never',
      },
      unspecified: { means: 'the source states none of these', convicts: 'never' },
    },
  },
  restrictionBasis: {
    asks: 'what the restriction you rely on restricts',
    values: {
      same_entity_read_restricted: {
        means:
          'a read or query of the SAME entity / record type this operation returns, updates or deletes (existing records; a ' +
          'create requires same_entity_same_operation_restricted from a create rule) denies or filters out this actor class',
        convicts: 'any_operation',
      },
      same_entity_same_operation_restricted: {
        means:
          'this operation is a write, and either its own guard (an allowlist, validation or entitlement rule on what a ' +
          'create may set included) is bypassed or misapplied for this actor, or another write ' +
          'of the SAME entity refuses this actor class while performing the same action or changing no more than this one ' +
          'does, e.g. an unguarded delete of a whole record whose update requires an admin; or the UNAUTHENTICATED WRITE rule ' +
          'finds a violation',
        convicts: 'write_operation',
      },
      cross_principal_auth_material: {
        means:
          'the recorded exchange exposes or changes a datum that production code accepts as live authentication or ' +
          'authorization authority (a password or its hash, an API, OAuth, signing or other external auth secret, a session ' +
          'or reset token, a second-factor or passkey credential, a role or privilege binding) of a different principal ' +
          'without an active grant on the path that both authorizes managing that target in scope and holds or dominates ' +
          "the target principal and any granted tier; needs no guarded sibling; never the actor's own account, a value the " +
          'source masks or withholds, an administrator managing a subordinate or same-tier principal it may manage in ' +
          'scope, or a record that is no such authority, however sensitive',
        convicts: 'any_operation',
      },
      self_privilege_elevation: {
        means:
          "write-only: the recorded write raises a role or privilege binding on the actor's own account or membership, or " +
          'mints a key, token, invite or other credential with scopes or permissions, that production code enforces as a ' +
          "higher tier than the actor's current role, without an active grant showing this actor already holds that tier " +
          'or a ceiling check, at the mint or at use, that caps them at it; needs no guarded sibling; never own-account ' +
          'credential maintenance without raising privilege, ' +
          'intentional self-service enrollment or feature opt-in, downgrading or revoking a privilege, re-sending a tier ' +
          'the actor already holds, or ordinary profile fields',
        convicts: 'write_operation',
      },
      unescaped_stored_sink: {
        means:
          "the case file states a stored browser execution (host-witnessed), and production code writes one user's stored " +
          "ordinary text into another user's page without the escaping or encoding it needs, or serves one user's untrusted " +
          "upload inline on the application's own origin with neither a forced download nor isolation; needs no guarded " +
          'sibling; never an intentional HTML, CMS, widget or template editor, or an HTML or SVG author or preview handler',
        convicts: 'stored_sink_execution',
      },
      shipped_source_credential: {
        means:
          'the case file states a gated credential (host-recorded), and the value the probe presented is a string literal ' +
          'committed in shipped production source (a hardcoded secret, or the default a missing setting falls back to) that ' +
          'the guard of this operation accepts, instead of a value each deployment or operator sets; cite the lines that hold ' +
          'the literal; needs no guarded sibling; never a publishable or browser key meant to be public, nor a literal that ' +
          'only a test, a seed, a document or an example holds',
        convicts: 'gated_credential',
      },
      explicit_read_grant_or_write_only: {
        means:
          'this operation is a read, reads of that entity are granted unconditionally or explicitly to this actor, and ' +
          'only writes are guarded',
        convicts: 'never',
      },
      narrower_dedicated_surface: {
        means:
          'the guarded write covers a wider set of fields or actions, and this route is a dedicated one that writes only a ' +
          "narrower field set or a self-service action, e.g. members edit an item's tags while only admins edit the item",
        convicts: 'never',
      },
      other_operation_kind_only: {
        means:
          'only a different kind of operation on that entity is guarded, e.g. reading, updating or deciding existing ' +
          'records is guarded while creating is not',
        convicts: 'never',
      },
      different_entity_only: {
        means: 'the only restriction found filters or guards a different entity',
        convicts: 'never',
      },
      none: { means: 'no restriction found', convicts: 'never' },
    },
  },
  requirementBasis: {
    asks: 'what establishes that the check is needed',
    values: {
      executable_production_code: {
        means:
          'committed handlers, middleware, policies, ORM scopes, voters or access-policy config do',
        convicts: 'any_operation',
      },
      non_executable_text_only: {
        means: 'only a comment, a docstring, a disabled annotation, a document or a test says so',
        convicts: 'never',
      },
      none_found: { means: 'nothing found does', convicts: 'never' },
    },
  },
} as const satisfies Readonly<Record<string, AdjudicationFactSpec>>

type FactSpecs = typeof ADJUDICATION_FACT_SPECS
export type SourceFactKey = keyof FactSpecs
type FactValue<K extends SourceFactKey> = keyof FactSpecs[K]['values'] & string

const valuesOf = <K extends SourceFactKey>(key: K): readonly FactValue<K>[] =>
  Object.freeze(Object.keys(ADJUDICATION_FACT_SPECS[key].values) as FactValue<K>[])

export type PlatformGlobalAuthority = FactValue<'platformGlobalAuthority'>
export type ExecutedBranchData = FactValue<'executedBranchData'>
export type ExecutedBranchPolicy = FactValue<'executedBranchPolicy'>
export type RestrictionBasis = FactValue<'restrictionBasis'>
export type RequirementBasis = FactValue<'requirementBasis'>
export const PLATFORM_GLOBAL_AUTHORITIES = valuesOf('platformGlobalAuthority')
export const EXECUTED_BRANCH_DATA = valuesOf('executedBranchData')
export const EXECUTED_BRANCH_POLICIES = valuesOf('executedBranchPolicy')
export const RESTRICTION_BASES = valuesOf('restrictionBasis')
export const REQUIREMENT_BASES = valuesOf('requirementBasis')

const basesThatConvict = (on: Conviction): string =>
  RESTRICTION_BASES.filter(
    basis => ADJUDICATION_FACT_SPECS.restrictionBasis.values[basis].convicts === on,
  ).join(', ')

/**
 * The bases a conviction may state, as every prompt names them: read from the table, so no prose restates the list. The last
 * two rest on a host-recorded fact, and a review without that fact is not offered them.
 */
export const CONVICTING_BASES_TEXT =
  `${basesThatConvict('any_operation')}, ${basesThatConvict('write_operation')} (write-only), ` +
  `${basesThatConvict('stored_sink_execution')}, ${basesThatConvict('gated_credential')}`

const specOf = (key: SourceFactKey): AdjudicationFactSpec => ADJUDICATION_FACT_SPECS[key]

/** What of a review's premise decides whether a stated value convicts. */
type ConvictionPremise = Pick<ReviewPremise, 'operation' | 'effectPlane' | 'gatedCredential'>

/** Whether the witness can back a claim that the request wrote: an answer that only served data never does. */
function attestsWrite(witnessed: WitnessedEffect): boolean {
  switch (witnessed) {
    case 'disclosure':
      return false
    case 'state':
    case 'stored_sink_execution':
      return true
    default:
      return assertNever(witnessed, 'WitnessedEffect')
  }
}

/** Whether a conviction under this premise may state `value` for `key` (the ONE host truth table every site reads). */
export function valueConvicts(
  key: SourceFactKey,
  value: string,
  { operation, effectPlane, gatedCredential }: ConvictionPremise,
): boolean {
  const { values } = specOf(key)
  const row = Object.hasOwn(values, value) ? values[value] : undefined
  if (row === undefined) return false
  const isStoredExecution = effectPlane === 'stored_sink_execution'
  const isRead = operation.kind === 'decoded' && operation.effect === 'read'
  // Who may run an operation says nothing about how a page escapes its input: no access-control basis answers that review.
  if (isStoredExecution && key === 'restrictionBasis')
    return row.convicts === 'stored_sink_execution'
  switch (row.convicts) {
    case 'any_operation':
      return true
    case 'stored_sink_execution':
      return isStoredExecution
    case 'gated_credential':
      // A premise built before this fact existed (a recorded replay) attests nothing.
      return typeof gatedCredential === 'object'
    case 'write_operation':
      return attestsWrite(effectPlane) && !isRead
    case 'never':
      return false
    default:
      return assertNever(row.convicts, 'Conviction')
  }
}
export const basisConvicts = (basis: RestrictionBasis, premise: ConvictionPremise): boolean =>
  valueConvicts('restrictionBasis', basis, premise)

/** Whether a basis rests on a restriction of the very entity the operation reads or changes, so a conviction names it. */
export function restrictsSameEntity(basis: RestrictionBasis): boolean {
  switch (basis) {
    case 'same_entity_read_restricted':
    case 'same_entity_same_operation_restricted':
      return true
    case 'cross_principal_auth_material':
    case 'self_privilege_elevation':
    case 'unescaped_stored_sink':
    case 'shipped_source_credential':
    case 'explicit_read_grant_or_write_only':
    case 'narrower_dedicated_surface':
    case 'other_operation_kind_only':
    case 'different_entity_only':
    case 'none':
      return false
    default:
      return assertNever(basis, 'RestrictionBasis')
  }
}

/**
 * The `restrictionBasis` values a review under this premise offers: each one a conviction may rest on here, and each one that
 * describes an unrestricted access. One that convicts only under another premise (a write restriction on a read the host
 * decoded, a stored sink the host never saw run, a shipped credential where no value was checked) describes nothing here.
 */
export const offeredBasesOf = (premise: ConvictionPremise): readonly RestrictionBasis[] =>
  RESTRICTION_BASES.filter(
    basis =>
      basisConvicts(basis, premise) ||
      ADJUDICATION_FACT_SPECS.restrictionBasis.values[basis].convicts === 'never',
  )

const definitionsOf = (key: SourceFactKey): string =>
  Object.entries(specOf(key).values)
    .map(([value, { means }]) => `${value} (${means})`)
    .join('; ')

/** The `restrictionBasis` definitions; a recorded actor's role the basis turns on is never assumed. */
export const RESTRICTION_BASIS_GUIDE =
  `${definitionsOf('restrictionBasis')}. An actor class that is an application role, rank or tier is read only from ` +
  "that actor's own recorded exchanges"

/** The definitions of all five facts, one line each: stated once, in the system prompt every reviewer reads. */
export const ADJUDICATION_FACTS_GUIDE = (Object.keys(ADJUDICATION_FACT_SPECS) as SourceFactKey[])
  .map(key => {
    const definitions = key === 'restrictionBasis' ? RESTRICTION_BASIS_GUIDE : definitionsOf(key)
    return `Submit ${specOf(key).asks} as ${key}: ${definitions}.\n`
  })
  .join('')

/** What the tool schema says of one fact (its values are defined once, in the prompt). */
export const factDescriptionOf = (key: SourceFactKey): string =>
  `Submit ${specOf(key).asks}, as your instructions define each value.`

/** The four access-control facts of one verdict call (every consumer reads them together: none is dropped). */
export interface VerdictFacts {
  readonly platformGlobalAuthority: PlatformGlobalAuthority
  readonly executedBranchData: ExecutedBranchData
  readonly executedBranchPolicy: ExecutedBranchPolicy
  readonly restrictionBasis: RestrictionBasis
}

/** What a violation case can claim is unsettled, and what a cited check can decide: one closed set for both. */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the review verdict tool calls — closed ADT discriminants, never a semantic classifier
export const ACQUITTAL_CLAIM_KINDS = Object.freeze([
  'operation_access',
  'field_authority',
  'identity_verification',
  'privilege_ceiling',
] as const)
export type AcquittalClaimKind = (typeof ACQUITTAL_CLAIM_KINDS)[number]

/** The check that settles a claim of each kind (the tool schema and the follow-up question both read it). */
export function settlingCheckOf(claim: AcquittalClaimKind): string {
  switch (claim) {
    case 'operation_access':
      return 'code that admits this actor to this operation'
    case 'field_authority':
      return 'code that decides which fields or values this actor may read or set'
    case 'identity_verification':
      return 'code that verifies the identity the request asserts'
    case 'privilege_ceiling':
      return 'code that decides the maximum access this actor may confer and permits the access observed here'
    default:
      return assertNever(claim, 'AcquittalClaimKind')
  }
}

/** Whether an acquittal under this policy rests on a grant, so it has to say what that grant decides. */
export function restsOnGrant(policy: ExecutedBranchPolicy): boolean {
  switch (policy) {
    case 'authorized_by_role_or_scope':
      return true
    case 'restricted_or_bypassed':
    case 'explicitly_open_branch':
    case 'unspecified':
      return false
    default:
      return assertNever(policy, 'ExecutedBranchPolicy')
  }
}

/** What a cited span shows: the code that runs without the check, or the executable code that establishes it. */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the review verdict tool calls — closed ADT discriminants, never a semantic classifier
export const CITATION_ROLES = Object.freeze(['unguarded_path', 'restriction'] as const)
export type CitationRole = (typeof CITATION_ROLES)[number]

/** A cited span and what the reviewer says it shows. */
export interface RoledCitation extends SpanCitation {
  readonly role: CitationRole
}

/** The five facts of one verdict call. */
export interface SourceReviewFacts extends VerdictFacts {
  readonly requirementBasis: RequirementBasis
}

/**
 * Whether a class is an access-control class. One that is not (e.g. an injection sink) has no live effect
 * (`LiveEffectByScope`), so no review is ever opened on it, but for a stored script the host saw run (`LiveEffectOn`).
 */
export type FactScope = TaxonomyReviewScope

/** The values each fact offers. */
export const FACT_VALUES: { readonly [K in SourceFactKey]: readonly SourceReviewFacts[K][] } =
  Object.freeze({
    platformGlobalAuthority: PLATFORM_GLOBAL_AUTHORITIES,
    executedBranchData: EXECUTED_BRANCH_DATA,
    executedBranchPolicy: EXECUTED_BRANCH_POLICIES,
    restrictionBasis: RESTRICTION_BASES,
    requirementBasis: REQUIREMENT_BASES,
  })
/** The facts in the order the schema asks for them. */
export const SOURCE_FACT_KEYS = Object.freeze(Object.keys(FACT_VALUES) as SourceFactKey[])

/**
 * What an acquittal has to cite. `privilege_ceiling`: the effect raised somebody's access (`escalated-effect.ts`), so only a
 * check that decides how far this actor may raise it will do. `operation_grant`: whatever grant admits the operation.
 */
export type AcquittalObligation = 'privilege_ceiling' | 'operation_grant'

/**
 * The value an anonymous probe was let in by, where the same request without it and with another value was refused
 * (`gated-credential.ts`). `spellings` are seals of that value, never the value.
 */
export type GatedCredential = 'none' | { readonly spellings: readonly [string, ...string[]] }

/**
 * What the sealed live effect attests: data the probe's own answer served and no more; changed state, or access or data
 * that only what the request did explains; or a stored script that ran in another user's browser.
 */
export type WitnessedEffect = 'disclosure' | 'state' | 'stored_sink_execution'

/** What the host fixed about a review before the reviewer saw it. */
export interface ReviewPremise {
  readonly operation: ReviewedOperation
  readonly effectPlane: WitnessedEffect
  readonly acquittalObligation: AcquittalObligation
  readonly gatedCredential: GatedCredential
  /** The recorded refusals an acquittal has to answer (`[]`: the case file shows none). */
  readonly conflictingDenials: readonly ConflictingDenial[]
}

/** A recorded refusal of this very actor on the probed entity, under the reference its case file gives it (`D<n>`). */
export interface ConflictingDenial {
  readonly ref: string
  readonly operation: string
  readonly status: number
}

/** The first fact a conviction contradicts (`null`: the convicting tuple of this premise). */
export const nonConvictingKeyOf = (
  facts: SourceReviewFacts,
  premise: ReviewPremise,
): SourceFactKey | null =>
  SOURCE_FACT_KEYS.find(key => !valueConvicts(key, facts[key], premise)) ?? null

/** The citation role a conviction still lacks: it cites both sides. */
export const missingCitationRoleOf = (
  citations: readonly { readonly role: CitationRole }[],
): CitationRole | null => CITATION_ROLES.find(role => !citations.some(c => c.role === role)) ?? null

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
 * the full fact set are asked of it), as does the access-control review of an untyped claim, stored under its own label.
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

/** How to read the projected wire case file (`projectDefenseCaseFile`): stated verbatim to every reviewer. */
export const WIRE_READING_GUIDE = `\
The case file states the contract a differential verifier checked, the operation, the parties (persona and tenant
tokens), the recorded exchange timeline, and every recorded exchange: status, request body and response body, secrets
redacted. A body marked cut is only a recorded prefix and a binary one is not shown: what either leaves out is unknown.
config_tenant is the tenant the test harness configured for a persona. No application role, rank or tier is stated for
any persona, because none was checked against the application: never state one the wire does not show.
The wire establishes a persona's application role only through that persona's own recorded exchanges: a response body
that states its role, or a refusal (401/403) of that same persona (refused_party=self) by a check requiring the same
role. When the branch that served the actor itself checks its role, the served response shows the actor passed that
check, unless the source shows how the check is bypassed. It never establishes that an object, row, hierarchy or
related-record scope which that branch did not execute, but a sibling query on the same entity enforces, was satisfied.
A separate privileged-only surface this actor class cannot reach neither grants this actor access nor establishes a
contradicting restriction on this actor's surface. When the restriction depends on an application role, rank or tier the wire does not establish for the actor of a recorded exchange, answer INSUFFICIENT_EVIDENCE. A restriction by
tenant, by a data scope inside one schema (organization, office, branch, department or team), by ownership or by
authentication needs no role. config_tenant alone never shows which data scope a persona belongs to. A claim with no
recorded exchange has no actor to establish.
A row with slot=prior is an earlier state change of the run that touches the probed object or this actor: check
whether it granted this actor the access (e.g. a share, an invitation or a role change) before calling it a violation.
It may also list observed denials: other routes on the same origin where the recorded wire shows the probed object
refused (401/403) to this actor or to a same-tenant persona, while another persona was served it (2xx). They are raw
observations, not conclusions. refused_party=self means this very actor was refused. refused_party=peer means another
persona of its tenant was: that never establishes this actor's own role.
Refusals of a parent object and object-free refusals are listed apart, this actor's own only. Neither names the probed
object: each shows a line the application draws for this actor elsewhere, and bears on this operation only when source
applies the same restriction to it.
Actor identity reads, when listed, are what the application itself answered this actor about who it is (e.g. a profile).
The two answers of a refusal, and an identity read, may come from different points or separate copies of the run's state.
Not-found responses (404) for the probed object or a parent object are listed apart: the record may have been deleted or be absent as
well as hidden, so a 404 alone never proves a restriction; only source that hides the record from this actor class does.`
