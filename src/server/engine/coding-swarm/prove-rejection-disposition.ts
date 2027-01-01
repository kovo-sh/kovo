/**
 * C98 M2a: the post-verdict disposition of one settled (non-dry-run) prove, a total projection of the shared
 * `classifyProveOutcome` obligation outcome (never a second classifier), keyed by a METHOD-EXACT operation key
 * `(method, pathTemplate, oracle)`. Only `confirmed` / `not_applicable` settle an operation; `policy_sealed` hands the
 * round's sealed claim to the policy review and settles nothing operation-wide; a gap (`no_round`,
 * `host_unarmed` or `kernel_open`: `proveGapKindOf`) and a transport-transient verdict leave it owed. A `GET` verdict never keys the
 * `PATCH` on the same path, and a prove whose `opId` is not `METHOD /path` has no operation key (it settles nothing);
 * a confirmation keys on its receipt's attested probe method + path template + dispatch query, and a rejection on its
 * `decisive.probe` (host-anchored probe only, never a positional fallback); the prove's `--op` names the operation only
 * when the host attests none. The
 * attested method and dispatch are the hop tap's own (`request-dispatch-identity.ts`), so a settlement names the very
 * operation the route ledger sighted (`POST /index.php?action=x`, an override `POST` as `DELETE`).
 * A key keeps its protocol operation (`POST /graphql#gql:query:me`), so a verdict on one multiplexed operation never
 * settles another on the same URL.
 * `kind` is the ONE disposition every consumer renders (the `--prove` header's `[<kind>]`);
 * no second class (e.g. the C96 diagnostic's own setup-gap / enforced tag) is forwarded beside it.
 */
import {
  classifyProveSettlement,
  proofSettlementStateOf,
  proveGapKindOf,
  reachedNoProveRound,
  type ProveGapKind,
  type ProveOutcomeEvidence,
} from '../../core/coverage/prove-outcome-classifier.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import type {
  ProofDecisiveProbe,
  ProofScriptInput,
  ProofScriptOutcome,
  ProofScriptTimelineExchange,
} from '../../core/ports/kovo-scan-runtime.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { EFFECT_POLICY_OPEN, type RejectReasonCode } from '../../core/ports/reject-reason-codes.ts'
import {
  operationPartsOf,
  parseCanonicalOperationKey,
  parseVariantOperationKey,
  type CanonicalOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { foldSecretSegments } from '../../core/redact/redact-path-projection.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isUniversalProveOracle } from '../../verify/coding-prove/kovo-run-grammar.ts'
import type { Tier1Unreachable } from '../../verify/coding-prove/prove-reject-facts-types.ts'
import type { ProveRejectionFacts } from '../../verify/coding-prove/prove-rejection-facts.ts'
import { withOperationSuffix } from '../../protocol/operation-key.ts'
import { isOnExactTemplate } from './exact-template-match.ts'
import { assertNever } from './seam-contracts.ts'

/**
 * `policy_sealed`: the host attests the round's live effect sealed for the policy review (`proofSettlementStateOf`), which
 * decides its claim; an `effect_policy_open` round without that seal stays `kernel_open`.
 */
export type ProveDispositionKind =
  | 'confirmed'
  | 'policy_sealed'
  | 'not_applicable'
  | ProveGapKind
  | 'transient'

/**
 * Whom a settled verdict settles its operation for. `operation`: every persona (a confirmation, or a structural
 * inapplicability of the oracle to the operation). `actor`: the verdict judged ONE actor (an `enforced_control` denial,
 * e.g. a `403`, or a probing role not below the required one): it settles nothing for the other personas, so the route
 * stays open swarm-wide. `persona` is that host-attested actor (`null`: the round attests no single one). `claim`: an
 * `effect_policy_open` round sealed one effect of `persona` on an object of `attestedOwners` (`[]`: the host attests none)
 * for the disposition's own oracle: every other actor, owner and defect class stays owed. `no_round`: no
 * kernel round ran (a preflight refusal, a dry run, a transport outage), so nothing was judged for anyone.
 */
export type ProveDispositionScope =
  | { readonly kind: 'operation' }
  | { readonly kind: 'actor'; readonly persona: string | null }
  | {
      readonly kind: 'claim'
      readonly persona: string | null
      readonly attestedOwners: readonly string[]
    }
  | { readonly kind: 'no_round' }

export interface ProveDisposition {
  readonly kind: ProveDispositionKind
  /** The settled `METHOD /path/template[?dispatch][#protocol-op]`; `null` when the prove named no method-exact one. */
  readonly operation: CanonicalOperationKey | null
  /** The origin the host recorded the decisive probe on; `null` when it attests none. */
  readonly origin: CanonicalOrigin | null
  /**
   * The concrete route the host recorded the rejection's anchored probe on (`probedPathOf`): an actor's denial judged
   * THIS object, not every object of the operation. `null`: no anchored probe or no sound wire route.
   */
  readonly targetPath: string | null
  /** The oracle the verdict settled through (`settledOracleOf`). */
  readonly oracle: string
  /** The machine reason the verdict recorded (`classifyProveSettlement`), `null` when none. */
  readonly reasonCode: string | null
  readonly scope: ProveDispositionScope
  /**
   * Why no Tier 1 claim accepts a `policy_sealed` round's shape (`null`: the host rules none out). Information only: it
   * settles nothing, and the operation stays owed and provable as its `scope` says.
   */
  readonly tier1Reach: Tier1Unreachable | null
}

/** The `METHOD /path/template oracle` label the JSON surfaces print (`null`: no operation); hosts read the fields. */
export const dispositionKeyOf = (
  d: Pick<ProveDisposition, 'operation' | 'oracle'>,
): string | null => (d.operation === null ? null : `${d.operation} ${d.oracle}`)

/** Whether a disposition settles its operation for every persona (`confirmed`, or an operation-wide `not_applicable`). */
export function settlesOperation(d: ProveDisposition): boolean {
  switch (d.kind) {
    case 'confirmed':
      return true
    case 'not_applicable':
      return d.scope.kind === 'operation'
    // one claim's handoff: every other actor, owner and defect class stays owed
    case 'policy_sealed':
    case 'no_round':
    case 'host_unarmed':
    case 'kernel_open':
    case 'transient':
      return false
    default:
      return assertNever(d.kind, 'ProveDispositionKind')
  }
}

/**
 * Every distinct host-attested actor persona the rejecting round's timeline shows refused (status >= 400) on the
 * operation (method- and template-exact), first-refused order.
 */
function refusedActorsOf(
  operation: CanonicalOperationKey | null,
  timeline: readonly ProofScriptTimelineExchange[],
): string[] {
  if (operation === null) return []
  // The timeline's wire route is a pathname: an operation's `?dispatch` query never spells into it.
  const { method, template: path } = operationPartsOf(operation)
  const personas = new Set<string>()
  for (const x of timeline) {
    if (x.status < 400 || x.wireRoute === null || canonicalMethod(x.method) !== method) continue
    if (!isOnExactTemplate(path, normalizePathTemplate(foldSecretSegments(x.wireRoute)))) continue
    personas.add(x.persona)
  }
  return [...personas]
}

/**
 * The kernel's verdict on the PROBING actor's own rank: it says nothing about a lower-ranked persona on the same
 * operation, so it never settles the operation for them.
 */
const ACTOR_RANK_CODE: RejectReasonCode = 'actor_role_not_below_required'

/** The host-anchored decisive probe's actor (`null`: the round anchored none, so its last exchange attests nobody). */
const probingActorOf = (outcome: Pick<ProofScriptOutcome, 'decisive'>): string | null => {
  const probe = outcome.decisive?.probe ?? null
  return probe === null || probe.probeAnchor === 'none' ? null : probe.persona
}

/** The host-anchored decisive probe's sent route, its object ids kept (`null`: none anchored, or no sound route). */
const probedPathOf = (outcome: Pick<ProofScriptOutcome, 'decisive'>): string | null => {
  const probe = outcome.decisive?.probe ?? null
  return probe === null || probe.probeAnchor === 'none' ? null : probe.wireRoute
}

/**
 * The oracle a verdict settled through: a universal (flagless `kovo.prove` / bare `--prove`) proof's verdict `oracle`
 * (the one its set settlement confirmed, else the first candidate, whose rejection it reports; still `universal` for an
 * ambiguous or candidate-less round), else the declared oracle.
 */
export function settledOracleOf(
  declared: string,
  outcome: Partial<Pick<ProofScriptOutcome, 'oracle'>>,
): string {
  const settled = outcome.oracle
  return isUniversalProveOracle(declared) && settled !== undefined && settled !== ''
    ? settled
    : declared
}

/** The reach fact of a sealed round, off its typed witness (`core` erases the witness to its discriminant). */
function tier1ReachIn(
  outcome: Pick<ProveOutcomeEvidence, 'rejectionFacts'>,
): Tier1Unreachable | null {
  const witness = (outcome.rejectionFacts as ProveRejectionFacts | undefined)?.witness
  const fact = witness?.kind === 'typed_fact' ? witness.fact : null
  switch (fact?.kind) {
    case 'policy_effect_sealed':
      return fact.tier1Reach
    case 'role_premise_gap':
      return fact.wireEffectSealed ? fact.tier1Reach : null
    default:
      return null
  }
}

/** The settled verdict's host-attested facts the operation key reads before any `--op` the prove named. */
type AttestedOperation = Pick<
  ProofScriptOutcome,
  'probeMethod' | 'probeDispatch' | 'probeProtocolOp' | 'probeOrigin' | 'pathTemplate' | 'decisive'
> &
  Partial<Pick<ProofScriptOutcome, 'oracle'>>

/** The operation of a rejection's decisive probe; `null` without a host anchor or a sound wire route (fail closed). */
function rejectedOperationOf(probe: ProofDecisiveProbe): CanonicalOperationKey | null {
  switch (probe.probeAnchor) {
    case 'tagged':
    case 'adjudicated':
      return probe.wireRoute === null
        ? null
        : parseCanonicalOperationKey(
            `${probe.probeMethod} ${withOperationSuffix(`${foldSecretSegments(probe.wireRoute)}${probe.dispatch}`, probe.protocolOp)}`,
          )
    case 'none':
      return null
    default:
      return assertNever(probe.probeAnchor, 'ProofDecisiveProbe.probeAnchor')
  }
}

/** `METHOD /path[?query][#op]` as a confirmed receipt's probe attests it (`null`: the receipt cites no method-exact one). */
function receiptSpellingOf(
  outcome: Pick<
    ProofScriptOutcome,
    'probeMethod' | 'probeDispatch' | 'probeProtocolOp' | 'pathTemplate'
  >,
): string | null {
  const { probeMethod: method, pathTemplate: template, probeProtocolOp } = outcome
  if (!method || !template) return null
  // The receipt probe's own dispatch query: the oracle's path template is a pathname (`normalizePathTemplate`).
  const route = `${foldSecretSegments(template)}${outcome.probeDispatch ?? ''}`
  return `${method} ${withOperationSuffix(route, probeProtocolOp)}`
}

/** The operation a confirmed receipt's probe attests; the surface ledger adds the declarable query itself. */
function receiptOperationOf(
  outcome: Parameters<typeof receiptSpellingOf>[0],
): CanonicalOperationKey | null {
  const spelled = receiptSpellingOf(outcome)
  return spelled === null ? null : parseCanonicalOperationKey(spelled)
}

/**
 * A confirmed proof's board subject: the operation its receipt attests, else the `--op` the prove named; `null` when
 * neither is method-exact (the board then dedupes by receipt id alone, never `GET /x` vs `DELETE /x`). It keeps the
 * declarable query, so a confirmed query variant settles its own lead and no sibling's.
 */
export const confirmedSubjectOf = (
  outcome: Parameters<typeof receiptOperationOf>[0],
  op: string | undefined,
): CanonicalOperationKey | null => {
  const receipt = receiptSpellingOf(outcome)
  const attested = receipt === null ? null : parseVariantOperationKey(receipt)
  return attested ?? (op === undefined ? null : parseVariantOperationKey(op))
}

/** The origin the host recorded the decisive probe on (`null`: none attested). */
export const attestedOriginOf = (
  outcome: Pick<ProofScriptOutcome, 'probeOrigin'>,
): CanonicalOrigin | null =>
  outcome.probeOrigin === undefined ? null : toCanonicalOrigin(outcome.probeOrigin)

/** The operation the verdict's own host record attests: the confirmed receipt's probe, else the rejection's decisive one. */
export function attestedOperationOf(outcome: AttestedOperation): CanonicalOperationKey | null {
  const receipt = receiptOperationOf(outcome)
  if (receipt !== null) return receipt
  const probe = outcome.decisive?.probe ?? null
  return probe === null ? null : rejectedOperationOf(probe)
}

/**
 * The settled operation: the one the host attests, else the `opId` the prove named (precedence as `confirmedSubjectOf`):
 * a model-authored `--op` never re-keys a verdict whose probe went elsewhere.
 */
function settledOperationOf(
  input: Pick<ProofScriptInput, 'opId'>,
  outcome: AttestedOperation,
): CanonicalOperationKey | null {
  return (
    attestedOperationOf(outcome) ??
    (input.opId === undefined ? null : parseCanonicalOperationKey(input.opId))
  )
}

/**
 * Disposition of one settled prove. `enforced_control` (the host watched the target refuse this exact actor and
 * operation) renders like `not_applicable` but is `actor`-scoped: it never settles the operation for other personas. A
 * recorded timeline showing no refusal on the operation (a `302` write, an empty `200`) contradicts it: a gap. A
 * verdict no kernel round produced (`reachedNoProveRound`) is `no_round` (or transient), whatever its code says.
 */
export function proveDispositionOf(
  input: Pick<ProofScriptInput, 'oracle' | 'opId'>,
  outcome: ProveOutcomeEvidence &
    Pick<ProofScriptOutcome, 'timeline' | 'attestedOwners'> &
    AttestedOperation,
): ProveDisposition {
  const settlement = classifyProveSettlement(outcome)
  const operation = settledOperationOf(input, outcome)
  // A universal proof keys under the oracle its set settlement confirmed through, never the `universal` placeholder.
  const oracle = settledOracleOf(input.oracle, outcome)
  const noRound = reachedNoProveRound(outcome)
  const timeline = outcome.timeline ?? []
  const refusedActors = refusedActorsOf(operation, timeline)
  const unrefused = timeline.length > 0 && refusedActors.length === 0
  const kind = ((): ProveDispositionKind => {
    if (noRound) return settlement.outcome === 'transient_error' ? 'transient' : 'no_round'
    switch (settlement.outcome) {
      case 'confirmed':
        return 'confirmed'
      case 'not_applicable':
        return 'not_applicable'
      case 'enforced_control':
        return unrefused ? proveGapKindOf(outcome) : 'not_applicable'
      case 'transient_error':
        return 'transient'
      case 'open':
        return proofSettlementStateOf(outcome).kind === 'policy_sealed'
          ? 'policy_sealed'
          : proveGapKindOf(outcome)
      case 'blocked_missing_prereq':
        return proveGapKindOf(outcome)
      default:
        return assertNever(settlement.outcome, 'ObligationOutcome')
    }
  })()
  const scope = ((): ProveDispositionScope => {
    if (noRound) return { kind: 'no_round' }
    if (settlement.outcome === 'enforced_control' && !unrefused) {
      // More than one refused persona names no single judged actor.
      const [only, ...others] = refusedActors
      return { kind: 'actor', persona: others.length === 0 ? (only ?? null) : null }
    }
    if (settlement.reasonCode === EFFECT_POLICY_OPEN) {
      const attestedOwners = outcome.attestedOwners ?? []
      return { kind: 'claim', persona: probingActorOf(outcome), attestedOwners }
    }
    const actorRank = [outcome.reasonCode, outcome.failedStage].includes(ACTOR_RANK_CODE)
    return kind === 'not_applicable' && actorRank
      ? { kind: 'actor', persona: probingActorOf(outcome) }
      : { kind: 'operation' }
  })()
  const origin = attestedOriginOf(outcome)
  const targetPath = probedPathOf(outcome)
  const { reasonCode } = settlement
  const tier1Reach = kind === 'policy_sealed' ? tier1ReachIn(outcome) : null
  return { kind, operation, origin, targetPath, oracle, reasonCode, scope, tier1Reach }
}
