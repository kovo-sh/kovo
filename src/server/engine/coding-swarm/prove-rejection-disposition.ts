/**
 * C98 M2a: the post-verdict disposition of one settled (non-dry-run) prove, a total projection of the shared
 * `classifyProveOutcome` obligation outcome (never a second classifier), keyed by a METHOD-EXACT operation key
 * `(method, pathTemplate, oracle)`. Only `confirmed` / `not_applicable` settle an operation; a setup gap (open,
 * script error, missing prerequisite) and a transport-transient verdict leave it owed. A `GET` verdict never keys the
 * `PATCH` on the same path, and a prove whose `opId` is not `METHOD /path` has no operation key (it settles nothing);
 * a flagless `kovo.prove(...)` confirmation keys on its receipt's attested probe method + path template, and a flagless
 * rejection on its `decisive.probe` (host-anchored probe only, never a positional fallback).
 * `kind` is the ONE disposition every consumer renders (the `--prove` header's `[<kind>]`);
 * no second class (e.g. the C96 diagnostic's own setup-gap / enforced tag) is forwarded beside it.
 */
import {
  classifyProveSettlement,
  type ProveOutcomeEvidence,
} from '../../core/coverage/prove-outcome-classifier.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import type {
  ProofDecisiveProbe,
  ProofScriptInput,
  ProofScriptOutcome,
  ProofScriptTimelineExchange,
} from '../../core/ports/kovo-scan-runtime.ts'
import { foldHostMarkers } from '../../core/url/host-marker-path.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isUniversalProveOracle } from '../../verify/coding-prove/kovo-run-grammar.ts'
import { matchesTemplate } from '../../core/url/route-shape.ts'
import { assertNever } from './seam-contracts.ts'

export type ProveDispositionKind = 'confirmed' | 'not_applicable' | 'setup_gap' | 'transient'

/**
 * Whom a settled verdict settles its operation for. `operation`: every persona (a confirmation, or a structural
 * inapplicability of the oracle to the operation). `actor`: the host watched the target refuse ONE actor (an
 * `enforced_control` denial, e.g. a `403`): it settles nothing for the other personas, so the route stays open
 * swarm-wide. `persona` is the refused exchange's host-attested actor (`null`: the rejecting round's timeline attests no
 * single refused persona on the operation).
 */
export type ProveDispositionScope =
  | { readonly kind: 'operation' }
  | { readonly kind: 'actor'; readonly persona: string | null }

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
    case 'setup_gap':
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
  const personas = new Set<string>()
  for (const x of timeline) {
    if (x.status < 400 || x.wireRoute === null || canonicalMethod(x.method) !== route.method)
      continue
    const wire = normalizePathTemplate(x.wireRoute)
    if (
      wire !== route.template &&
      !matchesTemplate(wire, route.template) &&
      !matchesTemplate(route.template, wire)
    )
      continue
    personas.add(x.persona)
  }
  const [only] = personas
  return personas.size === 1 && only !== undefined ? only : null
}

/** `METHOD /template oracle` from an operation of the exact `METHOD /path` shape, else `null` (fail closed). */
function operationKeyFrom(op: string, oracle: string): string | null {
  const space = op.indexOf(' ')
  if (space <= 0) return null
  const method = canonicalMethod(op.slice(0, space))
  const path = op.slice(space + 1).trim()
  if (!path.startsWith('/') || path.includes(' ')) return null
  return `${method} ${normalizePathTemplate(foldHostMarkers(path))} ${oracle}`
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
  'probeMethod' | 'pathTemplate' | 'decisive'
> &
  Partial<Pick<ProofScriptOutcome, 'oracle'>>

/** The key of a rejection's decisive probe; `null` without a host anchor or a sound wire route (fail closed). */
function rejectedProbeKeyOf(probe: ProofDecisiveProbe, oracle: string): string | null {
  switch (probe.probeAnchor) {
    case 'tagged':
    case 'adjudicated':
      return probe.wireRoute === null
        ? null
        : operationKeyFrom(`${probe.probeMethod} ${probe.wireRoute}`, oracle)
    case 'none':
      return null
    default:
      return assertNever(probe.probeAnchor, 'ProofDecisiveProbe.probeAnchor')
  }
}

/**
 * The operation key: the `opId` the prove named, else (a flagless `kovo.prove(...)` script names none) the confirmed
 * receipt's host-attested `<probe METHOD> <path template>`, else the rejection's own decisive probe. A universal proof keys under the oracle its set settlement
 * confirmed through (the verdict's `oracle`), never the `universal` placeholder.
 */
function operationKeyOf(
  input: Pick<ProofScriptInput, 'oracle' | 'opId'>,
  outcome: AttestedOperation,
): string | null {
  const oracle = settledOracleOf(input.oracle, outcome)
  const op = input.opId?.trim()
  if (op !== undefined) return operationKeyFrom(op, oracle)
  const { probeMethod: method, pathTemplate: template } = outcome
  if (method && template) return operationKeyFrom(`${method} ${template}`, oracle)
  const probe = outcome.decisive?.probe ?? null
  return probe === null ? null : rejectedProbeKeyOf(probe, oracle)
}

/**
 * Disposition of one settled prove. `enforced_control` (the host watched the target refuse this exact actor and
 * operation) renders like `not_applicable` but is `actor`-scoped: it never settles the operation for other personas.
 */
export function proveDispositionOf(
  input: Pick<ProofScriptInput, 'oracle' | 'opId'>,
  outcome: ProveOutcomeEvidence & Pick<ProofScriptOutcome, 'timeline'> & AttestedOperation,
): ProveDisposition {
  const settlement = classifyProveSettlement(outcome)
  const operationKey = operationKeyOf(input, outcome)
  const kind = ((): ProveDispositionKind => {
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
        return 'setup_gap'
      default:
        return assertNever(settlement.outcome, 'ObligationOutcome')
    }
  })()
  const scope: ProveDispositionScope =
    settlement.outcome === 'enforced_control'
      ? { kind: 'actor', persona: refusedActorOf(operationKey, outcome.timeline ?? []) }
      : { kind: 'operation' }
  return { kind, operationKey, reasonCode: settlement.reasonCode, scope }
}
