/**
 * The step readings `assessAuthorizationImpact` (`oracle-invariants-8.ts`) judges by: actor relations, every JSON reading
 * of a step's body, the self-read veto, substantive-data and publicness readings. Moved verbatim out of that file.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isSubstantiveMetaKey, jsonSubstantiveness } from '../fact-graph/predicates.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../support/bounded-json-walk.ts'
import {
  decodeStepBodyJson,
  isAnonymousActor,
  probeOwnsServedRecord,
  stepBodyAmbiguous,
  stepServesRecord,
} from '../../proof-kernel/publicness.ts'
import { evaluateOriginParity } from '../support/origin-and-body-primitives.ts'
import {
  jsonValueSubstantive,
  type PrivilegeOrder,
  sharedAttestedTiers,
  type SubstantiveJsonVocabulary,
  type SubstantivePolarity,
} from './oracle-invariants-role-premise.ts'
import { sameImpactPrincipal, sameImpactTarget } from './impact-step-binding.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import {
  actorsShareTenant,
  actorTenants,
  assessPublicness,
  comparePrivilege,
  isReadMethod,
  isUnknownDerivedPrincipal,
} from './oracle-invariants-1.ts'
import { foldedReadback } from './impact-step-custody.ts'

export type Actor = ImpactStep['actor']

/** Both actors share a tenant, or neither carries any tenant membership. */
export function shareTenantOrBothUntenanted(a: Actor, b: Actor): boolean {
  return actorsShareTenant(a, b) || (actorTenants(a).size === 0 && actorTenants(b).size === 0)
}

/** All three actors share one common tenant membership, or none carries any tenant membership. */
function shareCommonTenantOrAllUntenanted(a: Actor, b: Actor, c: Actor): boolean {
  const [ta, tb, tc] = [actorTenants(a), actorTenants(b), actorTenants(c)]
  if (ta.size === 0 && tb.size === 0 && tc.size === 0) return true
  if (ta.size === 0 || tb.size === 0 || tc.size === 0) return false
  return [...ta].some(t => tb.has(t) && tc.has(t))
}

/** Named, non-anonymous principal required on host-attested custom-ladder comparisons. */
export function isNamedNonAnonymousActor(actor: Actor): boolean {
  return Boolean(actor.handle?.trim()) && !isAnonymousActor(actor)
}

/** ORACLE-SHAPE-10: `comparePrivilege`, failing closed as incomparable on any ladder the transcript contradicts. */
export function ladderSafePrivilegeOrder(
  contradicted: ReadonlySet<string>,
  a: Actor,
  b: Actor,
): PrivilegeOrder {
  const la = a.attestedTier?.ladder
  const lb = b.attestedTier?.ladder
  if ((la && contradicted.has(la)) || (lb && contradicted.has(lb))) return 'incomparable'
  return comparePrivilege(a, b)
}

const SUBSTANTIVE_JSON: SubstantiveJsonVocabulary = Object.freeze({
  jsonSubstantiveness,
  isSubstantiveMetaKey,
  maxDepth: KERNEL_JSON_WALK_MAX_DEPTH,
  maxNodes: KERNEL_JSON_WALK_MAX_NODES,
})

/** Ensure self-read and publicness checks inspect wire JSON even when only `step.body` was populated. */
function stepWithDecodedJson(step: ImpactStep): ImpactStep {
  if (step.json !== undefined) return step
  const raw = decodeStepBodyJson(step)
  return raw?.decoded.ok ? { ...step, json: raw.decoded.value } : step
}

/** Self-read readings: `step.json` (else the decoded body) plus EVERY reading of a raw body repeating a key or cut. */
export function selfReadJsonReadings(step: ImpactStep): readonly unknown[] {
  const given = step.json !== undefined ? [step.json] : []
  const raw = decodeStepBodyJson(step)
  if (!raw) return given
  if (raw.decoded.ok) return step.json !== undefined ? given : [raw.decoded.value]
  const wj = parseWireJsonText(raw.trimmed)
  if (wj.kind === 'duplicate_key') return [...given, wj.firstWins, wj.lastWins]
  return wj.kind === 'unique' && step.json === undefined ? [wj.value] : given
}

/** One copy per reading of a `json`-less step whose body has no single reading (veto inputs see every reading). */
export function ambiguousReadingSteps(step: ImpactStep): readonly ImpactStep[] {
  if (step.json !== undefined || !stepBodyAmbiguous(step)) return [step]
  const readings = selfReadJsonReadings(step)
  return readings.length > 0 ? readings.map(json => ({ ...step, json })) : [step]
}

/** Self-read veto over every reading (replacing `step` in `steps` so reference exclusion holds); ANY own reading vetoes. */
export function probeSelfRead(step: ImpactStep, steps: readonly ImpactStep[]): boolean {
  const readings = selfReadJsonReadings(step)
  if (readings.length === 0) return probeOwnsServedRecord(step, steps)
  return readings.some(json => {
    const read: ImpactStep = { ...step, json }
    return probeOwnsServedRecord(
      read,
      steps.map(s => (s === step ? read : s)),
    )
  })
}

/** The step serves a record with substantive (non-denial, non-metadata, non-empty) JSON or body content. */
export function stepServesSubstantiveData(
  step: ImpactStep,
  polarity: SubstantivePolarity = 'probe',
): boolean {
  if (!stepServesRecord(step)) return false
  if (polarity === 'probe' && foldedReadback(step)) return false
  // A cut or repeated-key (two readings) body dominates any `json` fold: it may serve data (control), proves none (probe).
  if (stepBodyAmbiguous(step)) return polarity === 'control'
  if (step.json !== undefined) return jsonValueSubstantive(step.json, SUBSTANTIVE_JSON, polarity)
  const raw = decodeStepBodyJson(step)
  if (!raw) return false
  if (raw.decoded.ok) return jsonValueSubstantive(raw.decoded.value, SUBSTANTIVE_JSON, polarity)
  return (
    raw.decoded.reason === 'json_malformed' && jsonSubstantiveness(raw.trimmed) === 'substantive'
  )
}

/**
 * ORACLE-SHAPE-10: a custom ladder's tier is host-attested, so the gate must also be observed open above the denial: a
 * distinct, named, same-tenant actor strictly outranking both the denial and the probe is served the same target.
 */
export function attestedGateServedAbove(
  control: ImpactStep,
  probe: ImpactStep,
  denial: ImpactStep,
  order: (a: Actor, b: Actor) => PrivilegeOrder,
): boolean {
  return (
    stepServesSubstantiveData(control) &&
    isReadMethod(control.method) &&
    isNamedNonAnonymousActor(control.actor) &&
    isNamedNonAnonymousActor(probe.actor) &&
    isNamedNonAnonymousActor(denial.actor) &&
    !sameImpactPrincipal(control, probe) &&
    !sameImpactPrincipal(control, denial) &&
    !isUnknownDerivedPrincipal(control.actor) &&
    sameImpactTarget(control, probe) &&
    shareCommonTenantOrAllUntenanted(control.actor, probe.actor, denial.actor) &&
    sharedAttestedTiers(control.actor, probe.actor) !== null &&
    order(control.actor, probe.actor) === 'above' &&
    order(control.actor, denial.actor) === 'above'
  )
}

/** An unauthenticated, untenanted control cannot stand in as a peer denial for an identified (named or tenanted) probe. */
export function anonymousControlForIdentifiedProbe(control: Actor, probe: Actor): boolean {
  return (
    isAnonymousActor(control) &&
    actorTenants(control).size === 0 &&
    (!isAnonymousActor(probe) || actorTenants(probe).size > 0)
  )
}

/** Publicness: an unauthenticated caller was served substantive data on the probe's target or overlapping read operation. */
export function anonymousServedSameTarget(
  allSteps: readonly ImpactStep[],
  probe: ImpactStep,
): boolean {
  const anonSteps = allSteps.filter(
    step =>
      isAnonymousActor(step.actor) &&
      (!step.origin || !probe.origin || evaluateOriginParity(step, probe).ok) &&
      stepServesSubstantiveData(step, 'control'),
  )
  if (anonSteps.length === 0) return false
  if (anonSteps.some(step => sameImpactTarget(step, probe))) return true
  const withJson = anonSteps.flatMap(step => {
    if (step.json !== undefined && step.json !== null) return [step]
    const decoded = stepWithDecodedJson(step)
    if (decoded.json !== undefined && decoded.json !== null) return [decoded]
    const read = ambiguousReadingSteps(step).filter(s => s.json !== undefined && s.json !== null)
    return read.length > 0 ? read : [{ ...step, json: step.body ?? '' }]
  })
  const anonOnly = anonSteps.includes(probe) ? withJson : [probe, ...withJson]
  return assessPublicness({ steps: anonOnly, probe }).public
}
