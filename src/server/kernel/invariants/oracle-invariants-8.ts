import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../../oracle-spec.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isSubstantiveMetaKey, jsonSubstantiveness } from '../fact-graph/predicates.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../support/bounded-json-walk.ts'
import { stepHostOrder } from '../support/host-order.ts'
import { orderDomains } from './impact-step-custody.ts'
import { flattenJson, swapsQueryObjectId } from '../../proof-kernel/reflection.ts'
import {
  crossTenantReadBindsVictimRecord,
  decodeStepBodyJson,
  evaluateMustBeNonPublicStage,
  isAnonymousActor,
  isOwnerBoundIdentityLocal,
  isTenantWideValue,
  probeOwnsServedRecord,
  responseScopedToOwnTenant,
  stepBodyAmbiguous,
  stepServesRecord,
} from '../../proof-kernel/publicness.ts'
import { evaluateOriginParity } from '../../v8-oracle-families.ts'
import { probeView } from './readback-record-binding.ts'
import {
  contradictedAttestedLadders,
  denialRoleDifferential,
  jsonValueSubstantive,
  type PrivilegeOrder,
  sharedAttestedTiers,
  type SubstantiveJsonVocabulary,
  type SubstantivePolarity,
} from './oracle-invariants-role-premise.ts'
import {
  readsCreatedObject,
  sameImpactPrincipal,
  sameImpactTarget,
  sameReadTarget,
} from './impact-step-binding.ts'
import type { ImpactAssessment, ImpactStep } from '../ir/oracle-invariants-types.ts'
import {
  isSuccess,
  isDenied,
  isPeerDenialControl,
  comparePrivilege,
  normalizeRole,
  roleRank,
  stepMayMutate,
  isReadMethod,
  actorTenants,
  sameRoute,
  isUnknownDerivedPrincipal,
  actorsShareTenant,
  stepMayReadState,
  stepReadsState,
  actorsAreCrossTenant,
  isProtectedField,
  isPriceField,
  normalizeFieldLeaf,
  isVolatileMetadataField,
  isMutatingMethod,
  assessPublicness,
  matchRegisteredCanary,
} from './oracle-invariants-1.ts'
import {
  type AuthorizationAssessment,
  foldedReadback,
  isBogusIdSelectivity404,
  type PersistenceProof,
  rootOwnId,
  isObjectScopedRequest,
  hasOracle,
  findVictimDisclosedFingerprints,
  credentialPatternEvidence,
  hasForeignTenantOrOwnerDisclosure,
  SAME_TENANT_SECRET_FIELD_RE,
  PRIVATE_DATA_RE,
} from './oracle-invariants-2.ts'
import { controlTargetsClaimObject, resourceIdsInJson } from './oracle-invariants-3.ts'
import {
  type ImpactInput,
  findPersistence,
  premiseBindsStep,
  assessMassAssignmentImpact,
} from './oracle-invariants-4.ts'
import {
  selectPrimaryReadProbe,
  relatedRoute,
  assessReadDisclosure,
  assessCsrfImpact,
} from './oracle-invariants-5.ts'
import { assessBusinessLogicImpact } from './oracle-invariants-6.ts'
import {
  PUBLIC_ROUTE_RE,
  assessMarkupImpact,
  assessInjectionImpact,
} from './oracle-invariants-7.ts'

type Actor = ImpactStep['actor']

/** Both actors share a tenant, or neither carries any tenant membership. */
function shareTenantOrBothUntenanted(a: Actor, b: Actor): boolean {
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
function isNamedNonAnonymousActor(actor: Actor): boolean {
  return Boolean(actor.handle?.trim()) && !isAnonymousActor(actor)
}

/** ORACLE-SHAPE-10: `comparePrivilege`, failing closed as incomparable on any ladder the transcript contradicts. */
function ladderSafePrivilegeOrder(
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
function selfReadJsonReadings(step: ImpactStep): readonly unknown[] {
  const given = step.json !== undefined ? [step.json] : []
  const raw = decodeStepBodyJson(step)
  if (!raw) return given
  if (raw.decoded.ok) return step.json !== undefined ? given : [raw.decoded.value]
  const wj = parseWireJsonText(raw.trimmed)
  if (wj.kind === 'duplicate_key') return [...given, wj.firstWins, wj.lastWins]
  return wj.kind === 'unique' && step.json === undefined ? [wj.value] : given
}

/** One copy per reading of a `json`-less step whose body has no single reading (veto inputs see every reading). */
function ambiguousReadingSteps(step: ImpactStep): readonly ImpactStep[] {
  if (step.json !== undefined || !stepBodyAmbiguous(step)) return [step]
  const readings = selfReadJsonReadings(step)
  return readings.length > 0 ? readings.map(json => ({ ...step, json })) : [step]
}

/** Self-read veto over every reading (replacing `step` in `steps` so reference exclusion holds); ANY own reading vetoes. */
function probeSelfRead(step: ImpactStep, steps: readonly ImpactStep[]): boolean {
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
function stepServesSubstantiveData(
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
function attestedGateServedAbove(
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
function anonymousControlForIdentifiedProbe(control: Actor, probe: Actor): boolean {
  return (
    isAnonymousActor(control) &&
    actorTenants(control).size === 0 &&
    (!isAnonymousActor(probe) || actorTenants(probe).size > 0)
  )
}

/** Publicness: an unauthenticated caller was served substantive data on the probe's target or overlapping read operation. */
function anonymousServedSameTarget(allSteps: readonly ImpactStep[], probe: ImpactStep): boolean {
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

export function assessAuthorizationImpact(input: ImpactInput): AuthorizationAssessment {
  const { steps, canaryMarkers: hostCanaries = null } = input
  const probes = steps.filter(step => step.arm === 'probe')
  const controls = steps.filter(step => step.arm === 'control')
  const probeSuccesses = probes.filter(step => isSuccess(step.status))
  const deniedControls = controls.filter(step => isDenied(step.status))
  // FIX-POST-SPLIT-QA-MONOLITH-CALLERS (QA-14E6205D7): causal order is host order (sealed rank + host spans), never
  // array index; an equal rank or an overlapping / straddling span is 'concurrent' and orders nothing (fail closed).
  const tx = input.allTranscriptSteps
  const allSteps = tx?.length ? [...steps, ...tx] : steps
  const hostOrder = stepHostOrder(orderDomains(tx?.length ? tx : steps, steps), tx)
  const before = (a: ImpactStep, b: ImpactStep): boolean => hostOrder(a, b) === 'before'
  const contradictedLadders = contradictedAttestedLadders(allSteps)
  const privilegeOrder = (a: Actor, b: Actor): PrivilegeOrder =>
    ladderSafePrivilegeOrder(contradictedLadders, a, b)
  // A boundary control is a *sibling* arm that was denied before every probe ran; a post-mutation
  // 404 readback is persistence evidence and must not be re-read as a boundary denial.
  const precedesProbes = (control: ImpactStep): boolean => probes.every(p => before(control, p))
  const requiredRole = normalizeRole(input.requiredRole)
  const requiredRank = roleRank(requiredRole)
  // c60-dcb4c49ebf: a write verb not provably a read takes the write path (persistence required), as before the
  // three-valued effect: an `unknown`-effect POST never falls through to the read-disclosure path.
  const mutatingProbe =
    probeSuccesses.find(step => isMutatingMethod(step.method) && stepMayMutate(step)) ?? null
  const primaryReadProbe = selectPrimaryReadProbe(
    probeSuccesses.filter(step => isReadMethod(step.method)),
    controls,
  )
  const probe = mutatingProbe ?? primaryReadProbe ?? probeSuccesses[0] ?? probes[0]
  // A denial proves *this actor* is unentitled only when the denied control is a peer of the probe
  // (same tenant, or both unknown). A cross-tenant control that is denied shows tenant isolation,
  // which is the app working, not a boundary the probe crossed.
  const probeTenants = probe ? actorTenants(probe.actor) : new Set<string>()
  const declaredResourceTenant = input.resourceTenant?.toLowerCase() ?? null
  // A claim-declared resource tenant is untrusted: the mirror direction only counts when an actor
  // in that tenant actually read the same resource successfully (a control on the same object).
  const mirrorCorroborated =
    declaredResourceTenant !== null &&
    probe !== undefined &&
    steps.some(
      step =>
        actorTenants(step.actor).has(declaredResourceTenant) &&
        isReadMethod(step.method) &&
        isSuccess(step.status) &&
        sameRoute(step, probe),
    )
  // Reject unauthenticated login-wall controls (anonymous or 401, C60-87266B) and lower-role peers (normal RBAC).
  const peerDenial = (
    control: ImpactStep,
    targetProbe: ImpactStep | undefined = probe,
  ): boolean => {
    const controlTenants = actorTenants(control.actor)
    const unauthenticated = isAnonymousActor(control.actor) && controlTenants.size === 0
    const targetTenants = targetProbe ? actorTenants(targetProbe.actor) : probeTenants
    const targetAuthenticated =
      targetProbe !== undefined && (!isAnonymousActor(targetProbe.actor) || targetTenants.size > 0)
    if (
      (unauthenticated && targetAuthenticated) ||
      !isPeerDenialControl(control) ||
      isUnknownDerivedPrincipal(control.actor) ||
      (targetProbe !== undefined && isUnknownDerivedPrincipal(targetProbe.actor))
    )
      return false
    // ORACLE-SHAPE-10: a lower-privilege denial is normal RBAC; an attested rank off the target's ladder is no peer.
    const order = targetProbe ? privilegeOrder(control.actor, targetProbe.actor) : 'incomparable'
    if (order === 'below') return false
    if (order === 'incomparable' && (control.actor.attestedTier || targetProbe?.actor.attestedTier))
      return false
    if (!controlTenants.size || !targetTenants.size)
      return controlTenants.size === targetTenants.size
    return (
      (targetProbe !== undefined && actorsShareTenant(control.actor, targetProbe.actor)) ||
      (mirrorCorroborated &&
        declaredResourceTenant !== null &&
        controlTenants.has(declaredResourceTenant) &&
        !targetTenants.has(declaredResourceTenant))
    )
  }
  const boundaryControlDenied = deniedControls.some(
    control =>
      precedesProbes(control) &&
      probeSuccesses.some(
        success =>
          peerDenial(control, success) &&
          !probeSelfRead(success, steps) &&
          sameRoute(control, success) &&
          !(
            control.actor.handle &&
            control.actor.handle === success.actor.handle &&
            swapsQueryObjectId(control.pathAndQuery, success.pathAndQuery)
          ) &&
          !isBogusIdSelectivity404(control, success, steps),
      ),
  )

  const base = {
    probeRole: probe?.actor.role ?? null,
    requiredRole,
    roleDifferential: false,
    crossTenant: false,
    boundaryControlDenied,
    persisted: false,
    changedFields: [] as string[],
    disclosureFields: [] as string[],
  }
  const no = (reason: string): AuthorizationAssessment => ({
    required: true,
    satisfied: false,
    reason,
    evidence: base,
  })
  if (!probe) return no('Authorization claim has no probe step to assess.')
  const originGap = controls
    .map(control => evaluateOriginParity(control, probe))
    .find(res => !res.ok) // D2=B: a cross-origin control is never a differential for this probe
  if (originGap && !originGap.ok) return no(`${originGap.rejectedBy}: ${originGap.reason}`)
  const probeRank = roleRank(probe.actor.role)
  const resourceTenant = input.resourceTenant?.toLowerCase() ?? null
  const isCrossTenantVictimRead = (control: ImpactStep): boolean =>
    stepReadsState(control) &&
    isSuccess(control.status) &&
    control.json !== undefined &&
    (mutatingProbe ? controlTargetsClaimObject : relatedRoute)(control, probe) &&
    actorsAreCrossTenant(control.actor, probe.actor) &&
    !(mutatingProbe && responseScopedToOwnTenant({ ...control, actor: probe.actor }, steps))
  const crossTenantControlRead = controls.some(isCrossTenantVictimRead)
  // c60-dcb4c49ebf: veto polarity (a same-tenant serve of an `unknown`-effect control still vetoes).
  const sameTenantControlServed = (control: ImpactStep): boolean =>
    stepMayReadState(control) &&
    isSuccess(control.status) &&
    relatedRoute(control, probe) &&
    actorsShareTenant(control.actor, probe.actor)
  const sameTenantControlRead = controls.some(
    c => sameTenantControlServed(c) && c.json !== undefined,
  )
  // QA-05ED S6a: a same-tenant control whose body has no single reading may or may not be that read: both filters hold.
  const sameTenantControlUnread = controls.some(
    c => sameTenantControlServed(c) && c.json === undefined && stepBodyAmbiguous(c),
  )
  // Publicness is a veto: a `json`-less step whose body repeats a key or was cut is read under every reading.
  const publicnessSteps = steps.flatMap(s => (s === probe ? [s] : ambiguousReadingSteps(s)))
  // A claim-declared `resourceTenant` is model-supplied; it only counts when a signed control arm
  // corroborates the boundary (a denial on the same route, or a read served to the other tenant).
  const crossTenant =
    crossTenantControlRead ||
    Boolean(
      resourceTenant &&
      probeTenants.size > 0 &&
      !probeTenants.has(resourceTenant) &&
      boundaryControlDenied,
    )
  const vertical = input.impactClass === 'bfla'

  let roleDifferential = false
  let escalationReason = ''
  let prePersistence: PersistenceProof | null = null
  if (requiredRank !== null && probeRank !== null && !probe.actor.attestedTier) {
    roleDifferential = probeRank < requiredRank
    escalationReason = roleDifferential
      ? `probe role ${probe.actor.role} is below the required ${requiredRole}`
      : `probe role ${probe.actor.role} already satisfies the required ${requiredRole}`
  } else if (requiredRank === null) {
    // Required role comes only from a same-tenant denial of the probe's exact request that strictly precedes the probe
    // in host order (BH85 / R3-05; cross-tenant denials are tenant boundaries). Without tenant metadata, a strictly
    // lower probe role is the only reading.
    // Audit 15 (A3): the denial arm binds existentially over EVERY qualifying denial, never the first in citation order,
    // so the verdict is permutation-free. A denial at or under the probe's rank (or one ordering nothing) proves no gate
    // above the probe, but neither does it prove one below it: it is no veto, so citing it never hides another denial.
    const sameTenantDenials = probeSelfRead(probe, steps)
      ? []
      : deniedControls.filter(
          control =>
            ![control, probe].some(step => isUnknownDerivedPrincipal(step.actor)) &&
            isPeerDenialControl(control) &&
            !sameImpactPrincipal(control, probe) &&
            !anonymousControlForIdentifiedProbe(control.actor, probe.actor) &&
            before(control, probe) &&
            sameImpactTarget(control, probe) &&
            !isBogusIdSelectivity404(control, probe, steps) &&
            shareTenantOrBothUntenanted(control.actor, probe.actor),
        )
    const denials = sameTenantDenials.map(d =>
      denialRoleDifferential(probe.actor, d.actor, privilegeOrder, () =>
        controls.some(c => attestedGateServedAbove(c, probe, d, privilegeOrder)),
      ),
    )
    const denial =
      denials.find(d => d?.roleDifferential === true) ?? denials.find(d => d !== null) ?? null
    if (denial) ({ roleDifferential, escalationReason } = denial)
    // Host-derived self-promotion BFLA (R2-H-6): when worker-supplied requiredRole is absent,
    // derive roleDifferential strictly from a host-recorded before/after GET readback diff showing
    // a protected role field escalated strictly above both beforeRole and probeRank.
    if (!roleDifferential && vertical && mutatingProbe && probeRank !== null) {
      prePersistence = findPersistence(input, mutatingProbe)
      if (
        prePersistence.persisted &&
        prePersistence.before?.json !== undefined &&
        prePersistence.after?.json !== undefined &&
        prePersistence.delta
      ) {
        const { beforeFields, afterFields } = prePersistence
        for (const field of prePersistence.delta.changed) {
          if (!isProtectedField(field) || !/(?:^|_)roles?$/.test(normalizeFieldLeaf(field)))
            continue
          const beforeRole = beforeFields.get(field)
          const afterRole = afterFields.get(field)
          const beforeRank = roleRank(beforeRole)
          const afterRank = roleRank(afterRole)
          if (
            beforeRank !== null &&
            afterRank !== null &&
            afterRank > beforeRank &&
            afterRank > probeRank
          ) {
            roleDifferential = true
            escalationReason = `host-recorded readback diff shows protected role field ${field} escalated from ${beforeRole} to ${afterRole} (above probe role ${probe.actor.role})`
            break
          }
        }
      }
    }
  }
  base.roleDifferential = roleDifferential
  base.crossTenant = crossTenant

  if (mutatingProbe) {
    if (vertical && !roleDifferential && !crossTenant) {
      return no(
        `Mutating probe ${mutatingProbe.id} succeeded, but there is no privilege/ownership differential: ${escalationReason || 'the actor is in the resource tenant and no required role is exceeded'}. A same-tenant content write by ${probe.actor.role ?? 'an authenticated actor'} is in policy.`,
      )
    }
    // A cross-tenant write needs a peer-entitlement control (or a read served to the resource tenant), not an
    // anonymous 401: that only proves the login gate.
    if (crossTenant && !vertical && !crossTenantControlRead) {
      const authenticatedPeerDenial = deniedControls.some(
        control =>
          before(control, mutatingProbe) &&
          sameImpactTarget(control, mutatingProbe) &&
          control.actor.handle !== null &&
          isPeerDenialControl(control) &&
          (roleRank(control.actor.role) === null ||
            roleRank(mutatingProbe.actor.role) === null ||
            roleRank(control.actor.role)! <= roleRank(mutatingProbe.actor.role)!),
      )
      if (!authenticatedPeerDenial) {
        return no(
          `Cross-tenant write ${mutatingProbe.id} is backed only by an anonymous/lower-evidence control; an unauthenticated 401 is not a tenant boundary. Add a denied control from an authenticated non-privileged actor in the same tenant as the probe, or a control read served to the resource tenant.`,
        )
      }
    }
    const persistence = prePersistence ?? findPersistence(input, mutatingProbe)
    base.persisted = persistence.persisted
    base.changedFields = persistence.delta
      ? [...persistence.delta.changed, ...persistence.delta.added, ...persistence.delta.removed]
      : []
    if (!persistence.persisted) {
      return no(
        `Mutating probe ${mutatingProbe.id} succeeded without persisted impact: ${persistence.reason}.`,
      )
    }
    // QA-A0D3863D2: one reader's delta; a fresh create has no same-object baseline to flip a protected field, and on a
    // session-scoped/collection write or fresh create a delta read only by the probe's own tenant proves only its own
    // view changed, never a cross-tenant crossing (same-tenant readbacks must also bind the victim's object, not self).
    const probeReadView = (r: ImpactStep) => probeView(steps, mutatingProbe, r)
    // c60-36ccd3e148: the baseline record carries the probe's own handle/tenant and no other recorded persona identity
    // (host persona values, never field names), whoever the reader is: the probe's own record, not principal_b's.
    const ids = (a: Actor) => [a.handle?.toLowerCase() ?? '', ...actorTenants(a)].filter(Boolean)
    const mine = new Set(ids(mutatingProbe.actor))
    const personas = new Set(allSteps.flatMap(s => ids(s.actor)))
    // c60-9cadf70954 (pmr-bb43d312fe7f): a keyed field binds the record; a scalar list item (a share list) only grants.
    const leafValues = (b: ImpactStep, scope: 'keyed' | 'protected' | 'all'): string[] =>
      [...flattenJson(probeReadView(b)).entries()]
        .filter(([k]) => scope === 'all' || !k.endsWith(']'))
        .filter(([k]) => scope !== 'protected' || isProtectedField(k))
        .map(([, v]) => v.trim().toLowerCase())
    // recall-62d47746f7 / p0-2807e73a30: list items stand in for the record's identity only when no keyed field names
    // a persona and no protected keyed owner-identity field carries an opaque (non-persona, non-literal) value: a list
    // naming only the probe beside an opaque owner is a grant on a foreign record, a lone list naming only the probe is
    // the probe's own. A protected non-identity leaf (`visibility`, `role`, `price_cents`) is no owner (r305 review).
    const literal = (v: string) => v === '' || v === 'null' || v === 'true' || v === 'false'
    const ownerIdentityLeaf = (k: string, v: string): boolean =>
      !k.endsWith(']') &&
      isProtectedField(k) &&
      isOwnerBoundIdentityLocal(k.split('.').pop() ?? '', v, undefined, null)
    const ownTenantBaseline = (b: ImpactStep): boolean => {
      const asProbe: ImpactStep = { ...b, actor: mutatingProbe.actor, json: probeReadView(b) }
      const keyedWho = leafValues(b, 'keyed').filter(v => personas.has(v))
      const opaqueOwner = [...flattenJson(probeReadView(b)).entries()].some(([k, raw]) => {
        const v = raw.trim().toLowerCase()
        return ownerIdentityLeaf(k, v) && !literal(v) && !personas.has(v)
      })
      const who =
        keyedWho.length > 0 || opaqueOwner
          ? keyedWho
          : leafValues(b, 'all').filter(v => personas.has(v))
      return (
        responseScopedToOwnTenant(asProbe, steps, resourceTenant) ||
        probeOwnsServedRecord(asProbe, steps) ||
        (who.length > 0 && who.every(v => mine.has(v)))
      )
    }
    // c60-9cadf70954: a removal readback (2xx -> 404/410, or a 200 collection without the row) shows only that a record
    // its reader could see is gone. It binds an owner only by host provenance: created in-run by another principal or,
    // cross-tenant, a tenant-attributed host canary or a protected keyed field naming a foreign persona / tenant with no
    // protected probe value and every other protected keyed leaf a persona, never beside a keyed probe identity. Opaque
    // owners fail closed: an opaque `account_id` / `org_id` may be the probe's own (pmr-e8058747abff). Only a typed
    // price leaf (`isPriceField`: `amount_cents`) is never an owner (recall-14804836f9). c60-5f8a77e32f: a peer
    // handle in an unprotected field (`updated_by`, `share.with`) is a mention, not ownership. p0-0898b97ffd: same-tenant,
    // only in-run creation binds.
    const removedRecordOwnedByPeer = (b: ImpactStep | null, cross: boolean): boolean => {
      if (!b) return false
      const keyed = new Set(leafValues(b, 'keyed'))
      const owners = new Set(leafValues(b, 'protected'))
      const peer = (a: Actor): boolean =>
        isNamedNonAnonymousActor(a) &&
        !isUnknownDerivedPrincipal(a) &&
        a.handle!.trim().toLowerCase() !== mutatingProbe.actor.handle?.trim().toLowerCase() &&
        (!cross || actorsAreCrossTenant(a, mutatingProbe.actor))
      const named = cross
        ? allSteps
            .map(s => s.actor)
            .filter(a => peer(a) && owners.has(a.handle!.trim().toLowerCase()))
        : []
      const foreignTenant =
        cross &&
        allSteps.some(s => [...actorTenants(s.actor)].some(t => owners.has(t) && !mine.has(t)))
      const canary =
        cross &&
        [...flattenJson(probeReadView(b)).values()].some(v => {
          const t = matchRegisteredCanary(v, hostCanaries)?.tenant?.trim().toLowerCase()
          return Boolean(t) && !mine.has(t!)
        })
      // A collection readback never addresses the row; the removed row is the probe target's record, so bind its path.
      const creators = allSteps
        .filter(
          c =>
            peer(c.actor) &&
            [b, mutatingProbe].some(r => readsCreatedObject(allSteps, c, r, resourceIdsInJson)),
        )
        .map(c => c.actor)
      const created = creators.length > 0
      // recall-06ed16e978: same-tenant, the tenant label the probe shares with the in-run creator names every persona of
      // that tenant, not the probe; the probe's own handle is never excused.
      const excused = cross ? named : creators
      const probeNamed = [...mine].some(
        v => keyed.has(v) && !excused.some(a => actorTenants(a).has(v)),
      )
      const label =
        (named.length > 0 || foreignTenant) &&
        [...owners].every(v => !mine.has(v)) &&
        [...flattenJson(probeReadView(b))].every(
          ([k, raw]) =>
            k.endsWith(']') ||
            !isProtectedField(k) ||
            isPriceField(k) ||
            personas.has(raw.trim().toLowerCase()),
        )
      return !probeNamed && (label || canary || created)
    }
    const victimReadMatchesObserved = (b: ImpactStep, a: ImpactStep): boolean => {
      if (
        resourceTenant &&
        probeTenants.size > 0 &&
        !probeTenants.has(resourceTenant) &&
        boundaryControlDenied
      )
        return true
      const bView = probeReadView(b)
      const aView = isSuccess(a.status) ? probeReadView(a) : bView
      const bIds = resourceIdsInJson(bView)
      return controls.filter(isCrossTenantVictimRead).some(vc => {
        const vcView = probeReadView(vc)
        const [vcRoot, bRoot] = [rootOwnId(vcView), rootOwnId(bView)]
        if (vcRoot !== null && bRoot !== null && vcRoot !== bRoot) return false
        const vcIds = resourceIdsInJson(vcView)
        if (vcIds.size > 0 && bIds.size > 0) return [...bIds].some(id => vcIds.has(id))
        if (!sameReadTarget(vc, b)) return true
        const order = hostOrder(vc, mutatingProbe)
        if (order === 'concurrent') return false // a control straddling the write reads neither side of it
        const [vf, rf] = [flattenJson(vcView), flattenJson(order === 'before' ? bView : aView)]
        const common = [...vf.entries()].filter(([k]) => !isVolatileMetadataField(k) && rf.has(k))
        return common.length > 0 && common.every(([k, v]) => rf.get(k) === v)
      })
    }
    // c60-36ccd3e148: either reader proves a crossing only on an object the probe does not own (an owner deleting its
    // own shared record, read back by another tenant's reader, is in policy).
    // c60-a33c940763: a 200 collection readback whose row is gone is the same removal as a 2xx -> 404 item read.
    const removalRead =
      (persistence.after !== null && !isSuccess(persistence.after.status)) ||
      Boolean(persistence.delta?.deleted)
    const crossTenantObserved = Boolean(
      crossTenant &&
      persistence.after &&
      persistence.before &&
      !ownTenantBaseline(persistence.before) &&
      (!removalRead || removedRecordOwnedByPeer(persistence.before, true)) &&
      (actorsAreCrossTenant(persistence.after.actor, mutatingProbe.actor) ||
        (!persistence.fresh &&
          (isObjectScopedRequest(mutatingProbe) || isObjectScopedRequest(persistence.after)) &&
          victimReadMatchesObserved(persistence.before, persistence.after))),
    )
    base.crossTenant = crossTenantObserved
    if (vertical && !roleDifferential && !crossTenantObserved) {
      return no(
        `Mutating probe ${mutatingProbe.id} succeeded, but there is no privilege/ownership differential: ${escalationReason || 'the actor is in the resource tenant and no required role is exceeded'}. A same-tenant content write by ${probe.actor.role ?? 'an authenticated actor'} is in policy.`,
      )
    }
    // c60-36ccd3e148 (pmr-70c4821d87d1): a 2xx -> 404/410 diff moves a protected field only on a peer-owned record.
    const protectedChanged =
      persistence.fresh || (removalRead && !removedRecordOwnedByPeer(persistence.before, false))
        ? []
        : base.changedFields.filter(isProtectedField)
    // Cross-tenant writes may persist any field; same-tenant escalation must move a protected field (a declared oracle
    // event never substitutes for a differential). Function-level escalation (lower role mutates an operation a
    // host-verified role premise restricts; never URL wording) makes the function the asset; any other content write
    // still needs a protected field (K=6 FP).
    const functionLevelEscalation =
      requiredRank !== null &&
      roleDifferential &&
      probes.some(
        s => isMutatingMethod(s.method) && isSuccess(s.status) && premiseBindsStep(input, s),
      )
    const oracleDeclared = hasOracle(input.oracleEvents, [
      'privilege_escalation',
      'mass_assignment',
      'invariant_violation',
      'cross_tenant_write',
      'state_delta',
    ])
    if (!crossTenantObserved && protectedChanged.length === 0 && !functionLevelEscalation) {
      return no(
        `The persisted change (${base.changedFields.slice(0, 6).join(', ') || 'none'}) is not a protected field and no impact-oracle event is declared; a state echo is not impact.`,
      )
    }
    if (
      boundaryControlDenied &&
      !crossTenantObserved &&
      protectedChanged.length === 0 &&
      !functionLevelEscalation
    ) {
      return no(
        'The control arm was correctly denied and the probe mutated state, but the change is neither cross-tenant nor a protected field; a self-service write is not escalation.',
      )
    }
    // FIX-POST-SPLIT-QA-MONOLITH-CALLERS (R3-05 lateral sweep): a same-tenant protected-field write proves a crossing
    // only against a host-ordered differential (role or peer denial strictly before the probe); else fail closed.
    if (!crossTenantObserved && !roleDifferential && !boundaryControlDenied)
      return no(
        `Same-tenant write ${mutatingProbe.id} moved ${protectedChanged.join(', ') || 'a field'}, but no role or peer denial strictly precedes it in host order; a write with no differential is not a crossing.`,
      )
    return {
      required: true,
      satisfied: true,
      reason: `${vertical || functionLevelEscalation ? 'Vertical' : 'Object-level'} impact: ${escalationReason || (crossTenantObserved ? 'cross-tenant resource access' : 'persisted protected-field change')}; ${persistence.reason}${protectedChanged.length ? `; protected fields: ${protectedChanged.slice(0, 6).join(', ')}` : ''}${functionLevelEscalation ? '; role-gated function surface mutated by a lower role' : ''}${oracleDeclared ? `; oracle ${input.oracleEvents!.join(',')}` : ''}.`,
      evidence: base,
    }
  }

  if (!probeSuccesses.length) {
    return no(
      'The probe actor was not served the resource, so no authorization differential exists.',
    )
  }
  if (requiredRank !== null && probeRank !== null && !roleDifferential && !crossTenant) {
    return no(
      `No vertical differential: the probe actor (${probe.actor.role}) already satisfies the declared required role (${requiredRole}); a read by a higher role is in policy.`,
    )
  }
  const probeIsFunctionSurface = premiseBindsStep(input, probe)
  const probeIsObjectScoped = isObjectScopedRequest(probe)
  // A read-only vertical differential + denied control confirms only on a host-verified role-restricted operation
  // (BFLA) where the probe is served a substantive non-self record and no unauthenticated caller reads the same target.
  if (roleDifferential && anonymousServedSameTarget(allSteps, probe)) {
    return no(
      'Read claim dismissed (publicness): an unauthenticated caller was served substantive data on the same target, so the surface is publicly readable.',
    )
  }
  if (
    roleDifferential &&
    boundaryControlDenied &&
    vertical &&
    probeIsFunctionSurface &&
    stepServesSubstantiveData(probe) &&
    !probeSelfRead(probe, steps)
  ) {
    return {
      required: true,
      satisfied: true,
      reason: `Vertical read differential: ${escalationReason}; the sibling control on the same privileged route was denied while the probe was served data.`,
      evidence: base,
    }
  }
  if (crossTenant) {
    // Self-declared public routes (`/public`, `/share`, `/embed`) need owner-scoped private data, not a cross-tenant 200.
    const publicRoute = steps.some(step => PUBLIC_ROUTE_RE.test(step.route ?? ''))
    if (publicRoute) {
      const disclosure = assessReadDisclosure({
        steps,
        probe,
        allowSameTenantOrgFields: roleDifferential || crossTenant || boundaryControlDenied,
      })
      base.disclosureFields = disclosure.fields
      if (!disclosure.satisfied) {
        return no(
          `Cross-tenant claim dismissed: the route declares itself public and ${disclosure.reason}`,
        )
      }
    }
    // Evidence-based publicness: a non-owner/anon caller served the owner's *same* payload reads a public
    // (catalog) object; a real crossing differs or binds owner-scoped data.
    const publicness = assessPublicness({
      steps: publicnessSteps,
      probe,
      canaryMarkers: hostCanaries,
    })
    if (publicness.public && !roleDifferential) {
      return no(`Cross-tenant claim dismissed (publicness): ${publicness.reason}.`)
    }
    // A cross-tenant read backed ONLY by a parent listing (no same-route owner reference or denied control) must
    // expose an owner-scoped principal id, tenant canary or secret fingerprint, or any public item passes.
    const sameRouteControlRead = controls.some(
      control =>
        stepReadsState(control) &&
        isSuccess(control.status) &&
        control.json !== undefined &&
        sameRoute(control, probe) &&
        actorsAreCrossTenant(control.actor, probe.actor),
    )
    if (!sameRouteControlRead && !boundaryControlDenied && !roleDifferential) {
      const probeFlat =
        probe.json !== undefined && probe.json !== null && typeof probe.json === 'object'
          ? flattenJson(probe.json)
          : null
      // R2-H-12 / H-17: only a structured, non-header, non-CSRF/session victim-held secret satisfies this guard (never
      // cookies or bare secretMatches).
      const victimSecrets = findVictimDisclosedFingerprints({
        probe,
        controls,
        victimSecretFingerprints: input.victimSecretFingerprints,
        crossTenantOnly: true,
      })
      const hasSecretMatch = victimSecrets.length > 0
      const tenantWide = isTenantWideValue(probe, steps, resourceTenant),
        hasPrincipalOrCanary =
          hasSecretMatch ||
          (probeFlat
            ? [...probeFlat.entries()].some(([path, value]) => {
                if (!value || value === 'null') return false
                const leaf = (
                  path
                    .replace(/\[\d+\]/g, '')
                    .split('.')
                    .pop() ?? ''
                ).toLowerCase()
                // RT-authz #7: a tenant-wide value (topology tenant, request echo, peer/anon-served) is no owner principal.
                return (
                  !tenantWide(value) &&
                  isOwnerBoundIdentityLocal(
                    leaf,
                    value,
                    undefined,
                    input.canaryMarkers,
                    matchRegisteredCanary,
                  )
                )
              })
            : false)
      if (!hasPrincipalOrCanary) {
        return no(
          'Cross-tenant claim dismissed (publicness): no same-route owner reference or denied control establishes non-publicness on this route, and the response exposes no owner-scoped principal identifier, tenant canary, or victim-held body secret.',
        )
      }
    }
    // RT-authz #2/#4: victim content only, never a 2xx denial/echo envelope or the probe's own sibling.
    const bind =
      responseScopedToOwnTenant(probe, steps, resourceTenant) || probeOwnsServedRecord(probe, steps)
        ? {
            bound: false,
            reason: "the served record is scoped to the probe actor's own tenant/owner",
          }
        : crossTenantReadBindsVictimRecord(probe, {
            steps,
            objectScoped: probeIsObjectScoped,
            canaryMarkers: hostCanaries,
            matchCanary: matchRegisteredCanary,
          })
    if (!bind.bound) return no(`Cross-tenant claim dismissed (victim binding): ${bind.reason}.`)
    return {
      required: true,
      satisfied: true,
      reason: `Cross-tenant read: the probe actor (tenant ${probe.actor.tenant ?? 'unknown'}) received a record served to a control actor in another tenant; the tenant boundary is the disclosure.`,
      evidence: base,
    }
  }
  // H-17 / R2-H-12: filter credential fingerprints by structured `(kind, fieldPath)` excluding
  // `headers.*` and rotating CSRF/session cookie fields, and require a match to a victim-held
  // secret value across an authorization boundary (never an inverted "absent from control" check).
  const disclosedVictimSecrets = findVictimDisclosedFingerprints({
    probe,
    controls,
    victimSecretFingerprints: input.victimSecretFingerprints,
    crossTenantOnly: false,
  })
  const hasSecretBoundary = crossTenant || roleDifferential || boundaryControlDenied
  if (disclosedVictimSecrets.length > 0 && hasSecretBoundary) {
    return {
      required: true,
      satisfied: true,
      reason: `Victim-held credential value(s) disclosed across authorization boundary: ${disclosedVictimSecrets.length} structured body secret fingerprint(s) match a victim-held secret.`,
      evidence: base,
    }
  }
  // A credential-bearing response is disclosure only when the caller was outside the route's entitlement: a denied
  // same-route sibling arm or a role differential (for `disclosure` with a matched credential pattern absent from every
  // control, a same-route anonymous denial also suffices). Patterns are re-tested against recorded bodies, so a
  // declared-but-absent value or a public constant a control also returns never confirms.
  const hasDeniedSameRouteControl = deniedControls.some(
    control =>
      precedesProbes(control) &&
      sameImpactTarget(control, probe) &&
      !isBogusIdSelectivity404(control, probe, steps),
  )
  const patternEvidence = credentialPatternEvidence(input.credentialPatterns, probe, controls)
  if (
    patternEvidence.length > 0 &&
    probe.actor.handle !== null &&
    (boundaryControlDenied ||
      roleDifferential ||
      (input.impactClass === 'disclosure' && hasDeniedSameRouteControl))
  ) {
    const pub = evaluateMustBeNonPublicStage({
      spec: DEFAULT_ORACLE_SPEC_REGISTRY.get(
        input.impactClass === 'disclosure'
          ? 'impact:disclosure'
          : input.impactClass === 'bfla'
            ? 'impact:bfla'
            : 'impact:authorization',
      )!,
      steps,
      probe,
      canaryMarkers: hostCanaries,
      matchCanary: matchRegisteredCanary,
      roleDifferential,
    })
    if (!pub.passed) return no(pub.reason)
    return {
      required: true,
      satisfied: true,
      reason: `Credential-shaped value disclosed: the probe response matches ${patternEvidence.length} declared credential shape(s) absent from every control, under a ${boundaryControlDenied || hasDeniedSameRouteControl ? 'denied sibling control' : 'role differential'}.`,
      evidence: { ...base, credentialPatternMatched: true },
    }
  }
  // ORACLE-SHAPE-10: a premise waives the bare-collection gate only for a vertical role differential with substantive data;
  // a peer, unranked denial, or metadata-only/empty response on a premised surface still needs foreign-tenant/owner data.
  if (
    !probeIsObjectScoped &&
    !(vertical && probeIsFunctionSurface && roleDifferential && stepServesSubstantiveData(probe))
  ) {
    const foreignCollectionData = hasForeignTenantOrOwnerDisclosure(
      steps,
      probe,
      resourceTenant,
      input.canaryMarkers,
    )
    if (!foreignCollectionData) {
      return no(
        `Bare collection GET (${probe.route ?? probe.pathAndQuery ?? '/'}) lacks impact evidence: without an object identifier, ${vertical ? 'read-only BFLA' : 'object-level authorization (CWE-639)'} requires explicit cross-tenant or foreign-owner data disclosure; an inverted role denial while a caller reads its own collection is not an access-control crossing.`,
      )
    }
  }
  const disclosure = assessReadDisclosure({
    steps,
    probe,
    allowSameTenantOrgFields: roleDifferential || crossTenant || boundaryControlDenied,
    canaryMarkers: input.canaryMarkers,
  })
  base.disclosureFields = disclosure.fields
  // Impact first: a read with no disclosure has nothing for the publicness veto (owner-mirrored = public) to veto.
  if (!disclosure.satisfied)
    return no(`Read-only proof lacks impact evidence: ${disclosure.reason}`)
  const publicness = assessPublicness({
    steps: publicnessSteps,
    probe,
    canaryMarkers: hostCanaries,
  })
  if (publicness.public && !roleDifferential)
    return no(`Read claim dismissed (publicness): ${publicness.reason}.`)
  if (disclosure.satisfied && !roleDifferential && !crossTenant && !boundaryControlDenied) {
    // Same-tenant read of an org-shared resource: members of the same tenant legitimately share
    // tenant-scoped business records (including amounts, titles, descriptions, and creator/tenant
    // metadata). Without a role differential, cross-tenant crossing, or denied boundary control,
    // only an explicit credential/secret field proves disclosure. When neither actor carries tenant
    // metadata (single-tenant user-vs-user apps), retain the broader private-data check.
    const sameTenantOrgRead =
      sameTenantControlRead || responseScopedToOwnTenant(probe, steps, resourceTenant)
    const privateFields = disclosure.fields.filter(path => {
      const leaf = path.split('.').pop() ?? ''
      const secret = SAME_TENANT_SECRET_FIELD_RE.test(leaf),
        priv = PRIVATE_DATA_RE.test(leaf)
      return sameTenantOrgRead ? secret : sameTenantControlUnread ? secret && priv : priv
    })
    if (privateFields.length === 0) {
      return no(
        sameTenantOrgRead
          ? `Same-tenant read of org-shared resource (${disclosure.fields.slice(0, 6).join(', ')}) without a role/tenant differential or denied boundary control: members of the same tenant legitimately share tenant-scoped records.`
          : `Same-tenant read of owner-scoped field(s) (${disclosure.fields.slice(0, 6).join(', ')}) without a role/tenant differential: tenant content is readable by every member, so no private data was disclosed.`,
      )
    }
    base.disclosureFields = privateFields
  }
  return {
    required: true,
    satisfied: true,
    reason: `${escalationReason || (crossTenant ? 'cross-tenant read' : 'object-level read')}; ${disclosure.reason}`,
    evidence: base,
  }
}

// --- Dispatcher ---

export function assessImpactEvidence(input: ImpactInput): ImpactAssessment {
  switch (input.impactClass) {
    case 'csrf':
      return assessCsrfImpact(input)
    case 'mass_assignment':
      return assessMassAssignmentImpact(input)
    case 'bfla':
    case 'authorization':
    case 'disclosure':
      return assessAuthorizationImpact(input)
    case 'business_logic':
      return assessBusinessLogicImpact(input)
    case 'markup':
      return assessMarkupImpact(input)
    case 'injection':
      return assessInjectionImpact(input)
    default:
      return { required: false, satisfied: true, reason: 'Not an authorization/impact claim.' }
  }
}
