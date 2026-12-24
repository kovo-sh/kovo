/**
 * C98 M2a: the post-verdict disposition of one settled (non-dry-run) prove, a total projection of the shared
 * `classifyProveOutcome` obligation outcome (never a second classifier), keyed by a METHOD-EXACT operation key
 * `(method, pathTemplate, oracle)`. Only `confirmed` / `not_applicable` settle an operation; a gap (`no_round`,
 * `host_unarmed` or `kernel_open`: `proveGapKindOf`) and a transport-transient verdict leave it owed. A `GET` verdict never keys the
 * `PATCH` on the same path, and a prove whose `opId` is not `METHOD /path` has no operation key (it settles nothing);
 * a flagless `kovo.prove(...)` confirmation keys on its receipt's attested probe method + path template + dispatch
 * query, and a flagless rejection on its `decisive.probe` (host-anchored probe only, never a positional fallback). The
 * attested method and dispatch are the hop tap's own (`request-dispatch-identity.ts`), so a settlement names the very
 * operation the route ledger sighted (`POST /index.php?action=x`, an override `POST` as `DELETE`).
 * A key keeps its protocol operation (`POST /graphql#gql:query:me`), so a verdict on one multiplexed operation never
 * settles another on the same URL.
 * `kind` is the ONE disposition every consumer renders (the `--prove` header's `[<kind>]`);
 * no second class (e.g. the C96 diagnostic's own setup-gap / enforced tag) is forwarded beside it.
 */
import {
  classifyProveSettlement,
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
import type { RejectReasonCode } from '../../core/ports/reject-reason-codes.ts'
import { canonicalParamsOf } from '../../core/url/exact-operation.ts'
import { foldHostMarkers } from '../../core/url/host-marker-path.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isUniversalProveOracle } from '../../verify/coding-prove/kovo-run-grammar.ts'
import { matchesTemplate } from '../../core/url/route-shape.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import { dispatchQueryOf } from '../../core/http/request-dispatch-identity.ts'
import { assertNever } from './seam-contracts.ts'

export type ProveDispositionKind = 'confirmed' | 'not_applicable' | ProveGapKind | 'transient'

/**
 * Whom a settled verdict settles its operation for. `operation`: every persona (a confirmation, or a structural
 * inapplicability of the oracle to the operation). `actor`: the verdict judged ONE actor (an `enforced_control` denial,
 * e.g. a `403`, or a probing role not below the required one): it settles nothing for the other personas, so the route
 * stays open swarm-wide. `persona` is that host-attested actor (`null`: the round attests no single one). `no_round`: no
 * kernel round ran (a preflight refusal, a dry run, a transport outage), so nothing was judged for anyone.
 */
export type ProveDispositionScope =
  | { readonly kind: 'operation' }
  | { readonly kind: 'actor'; readonly persona: string | null }
  | { readonly kind: 'no_round' }

export interface ProveDisposition {
  readonly kind: ProveDispositionKind
  /** `METHOD /path/template oracle`; `null` when the prove named no method-exact operation. */
  readonly operationKey: string | null
  /** The machine reason the verdict recorded (`classifyProveSettlement`), `null` when none. */
  readonly reasonCode: string | null
  readonly scope: ProveDispositionScope
}

/** Whether a disposition settles its operation for every persona (`confirmed`, or an operation-wide `not_applicable`). */
export function settlesOperation(d: ProveDisposition): boolean {
  switch (d.kind) {
    case 'confirmed':
      return true
    case 'not_applicable':
      return d.scope.kind === 'operation'
    case 'no_round':
    case 'host_unarmed':
    case 'kernel_open':
    case 'transient':
      return false
    default:
      return assertNever(d.kind, 'ProveDispositionKind')
  }
}

/** `METHOD /template` of an operation key (`null`: the key is not that shape). */
function routeOfKey(operationKey: string): { method: string; template: string } | null {
  const [method, template] = operationKey.split(' ', 2)
  return method === undefined || template === undefined ? null : { method, template }
}

/**
 * The single host-attested actor persona the rejecting round's timeline shows refused (status >= 400) on the operation
 * (method-exact, template-matched); `null` when none or more than one distinct persona was refused (fail closed).
 */
function refusedActorOf(
  operationKey: string | null,
  timeline: readonly ProofScriptTimelineExchange[],
): string | null {
  const route = operationKey === null ? null : routeOfKey(operationKey)
  if (route === null) return null
  // The timeline's wire route is a pathname: an operation's `?dispatch` query never spells into it.
  const path = splitOperationSuffix(route.template).path.split('?', 1)[0]!
  const personas = new Set<string>()
  for (const x of timeline) {
    if (x.status < 400 || x.wireRoute === null || canonicalMethod(x.method) !== route.method)
      continue
    const wire = normalizePathTemplate(x.wireRoute)
    if (wire !== path && !matchesTemplate(wire, path) && !matchesTemplate(path, wire)) continue
    personas.add(x.persona)
  }
  const [only] = personas
  return personas.size === 1 && only !== undefined ? only : null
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

/**
 * `/template[?dispatch][#protocol-op]` of one path under a canonical method. A protocol op or dispatch query carrying a
 * host marker is dropped, as the hop tap drops it.
 */
export function operationTemplateOf(method: string, path: string): string {
  const { path: transport, opId } = splitOperationSuffix(path)
  const template = normalizePathTemplate(foldHostMarkers(transport))
  const query = transport.includes('?')
    ? dispatchQueryOf(
        method,
        new URL(transport.slice(transport.indexOf('?')), `http://host${template}`),
      )
    : ''
  const route = `${template}${foldHostMarkers(query) === query ? query : ''}`
  return withOperationSuffix(route, foldHostMarkers(opId) === opId ? opId : '')
}

/**
 * THE operation identity every prover and explorer surface keys on (prove dispositions, board confirmations, lead
 * anchors, source routes): `METHOD /template[?dispatch][#protocol-op]` of an exact `METHOD /path` text, else `null`
 * (fail closed). Operations multiplexed on one URL stay distinct; any other query or fragment is dropped.
 */
export function operationRouteOf(raw: string): string | null {
  const text = raw.trim()
  const space = text.indexOf(' ')
  if (space <= 0) return null
  const method = canonicalMethod(text.slice(0, space))
  const path = text.slice(space + 1).trim()
  if (!path.startsWith('/') || path.includes(' ')) return null
  return `${method} ${operationTemplateOf(method, path)}`
}

/** {@link operationRouteOf} of a route a worker spelled from source: its parameters (`{id}`, `<int:id>`) read `:id`. */
export function namedOperationOf(raw: string): string | null {
  const route = operationRouteOf(raw)
  if (route === null) return null
  // The suffix comes off first: `{id}#next-action:x` is a parameter segment carrying an operation.
  const { path, opId } = splitOperationSuffix(route)
  return withOperationSuffix(canonicalParamsOf(path), opId)
}

/** `<operation> oracle`, the settlement key of one operation under one oracle. */
function operationKeyFrom(op: string, oracle: string): string | null {
  const route = operationRouteOf(op)
  return route === null ? null : `${route} ${oracle}`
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

/** The settled verdict's host-attested facts the operation key reads when the prove named no `--op`. */
type AttestedOperation = Pick<
  ProofScriptOutcome,
  'probeMethod' | 'probeDispatch' | 'probeProtocolOp' | 'pathTemplate' | 'decisive'
> &
  Partial<Pick<ProofScriptOutcome, 'oracle'>>

/** The key of a rejection's decisive probe; `null` without a host anchor or a sound wire route (fail closed). */
function rejectedProbeKeyOf(probe: ProofDecisiveProbe, oracle: string): string | null {
  switch (probe.probeAnchor) {
    case 'tagged':
    case 'adjudicated':
      return probe.wireRoute === null
        ? null
        : operationKeyFrom(
            `${probe.probeMethod} ${withOperationSuffix(`${probe.wireRoute}${probe.dispatch}`, probe.protocolOp)}`,
            oracle,
          )
    case 'none':
      return null
    default:
      return assertNever(probe.probeAnchor, 'ProofDecisiveProbe.probeAnchor')
  }
}

/** The operation a confirmed receipt's probe attests (`null`: the receipt cites no method-exact one). */
function receiptOperationOf(
  outcome: Pick<
    ProofScriptOutcome,
    'probeMethod' | 'probeDispatch' | 'probeProtocolOp' | 'pathTemplate'
  >,
): string | null {
  const { probeMethod: method, pathTemplate: template, probeProtocolOp } = outcome
  if (!method || !template) return null
  // The receipt probe's own dispatch query: the oracle's path template is a pathname (`normalizePathTemplate`).
  const route = `${template}${outcome.probeDispatch ?? ''}`
  return operationRouteOf(`${method} ${withOperationSuffix(route, probeProtocolOp)}`)
}

/**
 * A confirmed proof's board subject: the operation its receipt attests, else the `--op` the prove named; `null` when
 * neither is method-exact (the board then dedupes by receipt id alone, never `GET /x` vs `DELETE /x`).
 */
export const confirmedSubjectOf = (
  outcome: Parameters<typeof receiptOperationOf>[0],
  op: string | undefined,
): string | null => receiptOperationOf(outcome) ?? (op === undefined ? null : operationRouteOf(op))

/** The key the verdict's own host record attests: the confirmed receipt's probe, else the rejection's decisive one. */
function attestedKeyOf(outcome: AttestedOperation, oracle: string): string | null {
  const receipt = receiptOperationOf(outcome)
  if (receipt !== null) return `${receipt} ${oracle}`
  const probe = outcome.decisive?.probe ?? null
  return probe === null ? null : rejectedProbeKeyOf(probe, oracle)
}

/**
 * The operation key: the `opId` the prove named, else (a flagless `kovo.prove(...)` script names none) the attested one
 * (`attestedKeyOf`). A named `METHOD /path` without its protocol op takes the op the host attests on that same route. A
 * universal proof keys under the oracle its set settlement confirmed through (the verdict's `oracle`), never the
 * `universal` placeholder.
 */
function operationKeyOf(
  input: Pick<ProofScriptInput, 'oracle' | 'opId'>,
  outcome: AttestedOperation,
): string | null {
  const oracle = settledOracleOf(input.oracle, outcome)
  const op = input.opId?.trim()
  const attested = attestedKeyOf(outcome, oracle)
  if (op === undefined) return attested
  const named = operationKeyFrom(op, oracle)
  if (named === null || attested === null) return named
  const { path: route, opId } = splitOperationSuffix(attested)
  return opId !== '' && `${route} ${oracle}` === named ? attested : named
}

/**
 * Disposition of one settled prove. `enforced_control` (the host watched the target refuse this exact actor and
 * operation) renders like `not_applicable` but is `actor`-scoped: it never settles the operation for other personas. A
 * verdict no kernel round produced (`reachedNoProveRound`) is `no_round` (or transient), whatever its code says.
 */
export function proveDispositionOf(
  input: Pick<ProofScriptInput, 'oracle' | 'opId'>,
  outcome: ProveOutcomeEvidence & Pick<ProofScriptOutcome, 'timeline'> & AttestedOperation,
): ProveDisposition {
  const settlement = classifyProveSettlement(outcome)
  const operationKey = operationKeyOf(input, outcome)
  const noRound = reachedNoProveRound(outcome)
  const kind = ((): ProveDispositionKind => {
    if (noRound) return settlement.outcome === 'transient_error' ? 'transient' : 'no_round'
    switch (settlement.outcome) {
      case 'confirmed':
        return 'confirmed'
      case 'not_applicable':
      case 'enforced_control':
        return 'not_applicable'
      case 'transient_error':
        return 'transient'
      case 'blocked_missing_prereq':
      case 'open':
        return proveGapKindOf(outcome)
      default:
        return assertNever(settlement.outcome, 'ObligationOutcome')
    }
  })()
  const scope = ((): ProveDispositionScope => {
    if (noRound) return { kind: 'no_round' }
    if (settlement.outcome === 'enforced_control')
      return { kind: 'actor', persona: refusedActorOf(operationKey, outcome.timeline ?? []) }
    const actorRank = [outcome.reasonCode, outcome.failedStage].includes(ACTOR_RANK_CODE)
    return kind === 'not_applicable' && actorRank
      ? { kind: 'actor', persona: probingActorOf(outcome) }
      : { kind: 'operation' }
  })()
  return { kind, operationKey, reasonCode: settlement.reasonCode, scope }
}
