import { stepHostOrder, type HostOrderVerdict } from '../support/host-order.ts'
import { foldStatus, outcomeIsNotFound } from '../support/typed-outcome.ts'
import { orderDomains, stepBodyFields } from './impact-step-custody.ts'
import { flattenJson } from '../../proof-kernel/reflection.ts'
import {
  collectJsonLeavesBounded,
  leafVisitor,
  walkJsonBounded,
} from '../support/bounded-json-walk.ts'
import { statusFramesNoContent } from '../evidence-view/wire-completeness.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { OutcomeOracleSealExchange } from '../evidence-view/types.ts'
import {
  unseenRemovalReadback,
  probePairViews,
  probeReadbackPair,
  probeRecord,
} from './readback-record-binding.ts'
import {
  normalizedReadTarget,
  pathAddressesResource,
  readsCreatedObject,
  sameImpactPrincipal,
  sameImpactTarget,
  sameReadTarget,
} from './impact-step-binding.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import {
  isMutatingMethod,
  isReadMethod,
  stepMayMutate,
  stepMutatesState,
  isSuccess,
  stepReadsState,
  stateDelta,
  isBusinessInvariantField,
  normalizeFieldLeaf,
  isProtectedField,
  actorTenants,
  roleRank,
  sameRoute,
  isUnknownDerivedPrincipal,
  actorsShareTenant,
  actorsAreCrossTenant,
  isDenied,
  isPriceField,
} from './oracle-invariants-1.ts'
import {
  readAddressesOwnRecord,
  stepAddressSurface,
  surfaceAddressesObject,
  type BusinessLogicAssessment,
  firstOriginGap,
  isDeleteStep,
  freshDelta,
  hasOracle,
  isBogusIdSelectivity404,
  rootOwnId,
} from './oracle-invariants-2.ts'
import {
  resourceIdsInJson,
  isConcreteResourcePath,
  idEnd,
  collectRequestWrittenFields,
  sameMutatingRequest,
  matchReaderBoundReadbackPair,
  citedWriteConfounds,
  checkCitedWindowCompleteness,
  arrayParentPath,
  parseFiniteNumber,
  arrayLengthForParent,
  verifyRepeatedTransitionControl,
  checkSingleStepBoundCrossed,
} from './oracle-invariants-3.ts'
import type { ImpactInput } from './oracle-invariants-4.ts'
import { relatedBusinessLogicRoute } from './oracle-invariants-5.ts'
import {
  findVerifiedRepeatedTransition,
  type RepeatedTransitionReadings,
} from './repeated-transition.ts'

/**
 * QA-4C9322568 flush 2: `flattenJson` stops silently at its entry / depth / array ceilings (and collapses colliding paths).
 * A readback view it could not flatten whole never feeds the state delta: its unseen remainder would read as added,
 * removed or changed fields. Only a complete registered-budget walk whose every leaf the flat map carries verbatim passes.
 */
const flattensWhole = (view: unknown): boolean => {
  const leaves = collectJsonLeavesBounded(view)
  if (leaves.kind === 'exhausted') return false
  const flat = flattenJson(view)
  return (
    flat.size === leaves.value.length &&
    leaves.value.every(leaf => flat.get(leaf.path) === String(leaf.value))
  )
}

/**
 * Unflattened row of a single-array collection response whose own id equals `id`, or `null` when no unique row exists.
 * Checking `flattensWhole` against this raw row (never `recordById`'s already-flattened projection) prevents
 * pre-truncation from hiding overflow, depth, array-length, or colliding-path loss.
 */
const rawRecordById = (json: unknown, id: string): object | null => {
  const arrays: object[][] = []
  const stack: Array<readonly [unknown, number]> = [[json, 0]]
  while (stack.length > 0) {
    const [v, depth] = stack.pop()!
    if (Array.isArray(v)) {
      const rows = v.filter(
        (el): el is object => !!el && typeof el === 'object' && !Array.isArray(el),
      )
      if (rows.length > 0) arrays.push(rows)
    } else if (v && typeof v === 'object' && depth < 2 && rootOwnId(v) === null) {
      for (const child of Object.values(v)) stack.push([child, depth + 1])
    }
  }
  if (arrays.length !== 1) return null
  const rows = arrays[0]!.filter(row => rootOwnId(row) === id)
  return rows.length === 1 ? rows[0]! : null
}

const rawProbeView = (
  steps: readonly ImpactStep[],
  probe: ImpactStep,
  read: ImpactStep,
): unknown => {
  const rec = probeRecord(steps, probe, read)
  return rec ? (rawRecordById(read.json, rec.id) ?? {}) : read.json
}

const REPEAT_EPOCH = Object.freeze({ id: 'repeated-transition' })
/** One live `EvidenceView` over the repeat chain (no local seal: a projection onto `sealLiveEvidenceView`). */
const repeatView = (exchanges: readonly OutcomeOracleSealExchange[]) =>
  sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: REPEAT_EPOCH,
    custody: 'legacy_host_window',
    exchanges,
  })
/** Order only: `seq` rides the spread into the seal (only the seal reads it); the planes stay out. */
const orderView: RepeatedTransitionReadings['sealOrder'] = steps =>
  repeatView(
    steps.map(
      s =>
        ({
          ...s,
          exchangeId: s.id,
          requestJson: undefined,
          requestBody: undefined,
          responseHeaders: undefined,
          pathAndQuery: s.pathAndQuery || '/',
          status: s.status ?? 0,
        }) as OutcomeOracleSealExchange,
    ),
  )
/** Order-free: a one-exchange view never compares its placeholder `seq`. */
const bodyView: RepeatedTransitionReadings['sealBody'] = r =>
  repeatView([
    {
      exchangeId: 'read',
      seq: 0,
      method: r.method,
      pathAndQuery: r.pathAndQuery || '/',
      status: r.status ?? 0,
      responseHeaders: r.responseHeaders,
      responseBody: r.body,
      responseJson: r.json,
    },
  ])
/** C78-W2B: the `oracle-invariants` SCC readings `repeated-transition.ts` takes as its one port (it stays SCC-free). */
const REPEAT_READINGS: RepeatedTransitionReadings = {
  sealOrder: orderView,
  sealBody: bodyView,
  hostOrderFor: (steps, tx) => stepHostOrder(orderDomains(tx?.length ? tx : steps, steps), tx),
  isNotFound: status => outcomeIsNotFound(foldStatus(status)),
  isNoContent: statusFramesNoContent, // G9: the canonical RFC 9110 framer, never a raw `204`
  stepMutatesState,
  stepReadsState,
  isSuccess,
  stateDelta: (a, b, status, opts) =>
    flattensWhole(a) && flattensWhole(b)
      ? stateDelta(a, b, status, opts)
      : { changed: [], added: [], removed: [], deleted: false },
  isBusinessInvariantField,
  isObjectScopedRequest: readAddressesOwnRecord, // C84-W2: stale-404 midRead = its own sole-target record
  resourceIdsInJson,
  isConcreteResourcePath,
  idEnd,
  collectRequestWrittenFields,
  sameMutatingRequest,
  matchReaderBoundReadbackPair,
  citedWriteConfounds,
  checkCitedWindowCompleteness: w =>
    checkCitedWindowCompleteness({ ...w, allTranscriptSteps: w.allTranscriptSteps ?? null }),
  arrayParentPath,
  parseFiniteNumber,
  arrayLengthForParent,
  relatedBusinessLogicRoute,
  probeRecord,
  probeView: rawProbeView,
  normalizedReadTarget,
  sameReadTarget,
  samePrincipal: sameImpactPrincipal,
  stepBodyFields,
  flattenJson,
}

/**
 * QA-7D9F4030B (n8): a same-object peer denial is a business-logic boundary only once the probe object (the record its
 * bound readback pair serves) is attested to another principal. A host-recorded write by a known non-probe principal
 * minted it before the probe (its response's own record id, which its request provably did not address); no write of the
 * probe principal not after the probe served that id (the `resourceBound` creator evidence); and no other possibly-committed
 * write addressing it (an ownership transfer) lies between the mint and the probe. An owner editing its own record while peers are refused is owner scoping, not a boundary;
 * unattested ownership fails closed. `mintedBy` narrows which principal's mint counts (c60-63b26b0a8b: the cross-tenant
 * control read credits only the resource tenant's own mint).
 */
function probeObjectOwnedByOtherPrincipal(
  probe: ImpactStep,
  objectId: string | null,
  window: readonly ImpactStep[],
  hostOrder: (a: ImpactStep, b: ImpactStep) => HostOrderVerdict,
  mintedBy: (mint: ImpactStep) => boolean,
): boolean {
  if (!objectId) return false
  // c60-dcb4c49ebf: a mint is a provable write (credit); a later serve / transfer is any step that may write (veto).
  const live = (w: ImpactStep) => w.id !== probe.id && !isDenied(w.status)
  const writes = window.filter(w => live(w) && stepMayMutate(w))
  const addresses = (w: ImpactStep) =>
    surfaceAddressesObject(stepAddressSurface(w), objectId, 'veto')
  const mints = window.filter(
    w => live(w) && stepMutatesState(w) && rootOwnId(w.json) === objectId && !addresses(w),
  )
  return mints.some(
    mint =>
      !!mint.actor.handle &&
      !isUnknownDerivedPrincipal(mint.actor) &&
      !sameImpactPrincipal(mint, probe) &&
      mintedBy(mint) &&
      isSuccess(mint.status) &&
      hostOrder(mint, probe) === 'before' &&
      !writes.some(
        w =>
          sameImpactPrincipal(w, probe) &&
          hostOrder(probe, w) !== 'before' &&
          resourceIdsInJson(w.json).has(objectId),
      ) &&
      !writes.some(
        w =>
          w.id !== mint.id &&
          hostOrder(w, mint) !== 'before' &&
          hostOrder(probe, w) !== 'before' &&
          addresses(w),
      ),
  )
}

/**
 * Business-logic claims: an owner editing its own field is in policy. Impact needs a host-recorded boundary with persisted
 * attributable change, a verified repeated transition (full readbacks, equal deltas, complete window, refusal control or
 * crossed bound; `R4-C-4`), a persisted protected-field tamper, or a declared invariant event. Field names never prove it.
 */
export function assessBusinessLogicImpact(input: ImpactInput): BusinessLogicAssessment {
  const { steps, allTranscriptSteps: tx } = input
  const hostOrder = stepHostOrder(orderDomains(tx?.length ? tx : steps, steps), tx) // tri-state; 'concurrent' vetoes
  const probes = steps.filter(step => step.arm === 'probe')
  const mutatingProbe =
    probes.find(step => stepMutatesState(step) && isSuccess(step.status)) ?? null
  const labels: BusinessLogicAssessment['evidence'] = {
    persisted: false,
    changedFields: [] as string[],
    protectedFields: [] as string[],
    repeatedTransition: false,
    boundary: false,
    oracleDeclared: false,
    refusalControl: false,
    boundCrossed: false,
    citedWindowIncomplete: false,
    uncitedMutatingIds: [],
  }
  const no = (reason: string): BusinessLogicAssessment => ({
    required: true,
    satisfied: false,
    reason,
    evidence: labels,
  })
  if (!mutatingProbe) {
    return no(
      'Business-logic claim has no successful mutating probe step: an asserted invariant needs a state mutation that moved it.',
    )
  }
  const blOriginGap = firstOriginGap(steps, mutatingProbe)
  if (blOriginGap) return no(`${blOriginGap.rejectedBy}: ${blOriginGap.reason}`)

  // R4-C-4: Enforce cited-window completeness across the full HostFactLog transcript if supplied.
  const overallWindow = checkCitedWindowCompleteness({
    citedSteps: steps,
    allTranscriptSteps: input.allTranscriptSteps ?? null,
    // c60-dcb4c49ebf: every cited read / write verb anchors the window, an `unknown` effect included (a wider window).
    anchorSteps: steps.filter(step => isMutatingMethod(step.method) || isReadMethod(step.method)),
  })
  if (!overallWindow.complete) {
    labels.citedWindowIncomplete = true
    labels.uncitedMutatingIds = overallWindow.uncitedMutatingIds
    return no(
      `Cited business-logic window is incomplete: uncited mutating exchange(s) (${overallWindow.uncitedMutatingIds.slice(0, 6).join(', ')}) targeted the same resource inside the cited sequence window.`,
    )
  }

  const hostInvariantFields =
    input.invariantFields && input.invariantFields.length > 0
      ? new Set(
          input.invariantFields
            .flatMap(field => [field, normalizeFieldLeaf(field)])
            .filter(Boolean),
        )
      : null
  const boundFieldSet =
    input.invariantBounds && input.invariantBounds.length > 0
      ? new Set(
          input.invariantBounds
            .flatMap(b => [b.field, normalizeFieldLeaf(b.field)])
            .filter(Boolean),
        )
      : null
  const combinedHostFields =
    hostInvariantFields || boundFieldSet
      ? new Set([...(hostInvariantFields ?? []), ...(boundFieldSet ?? [])])
      : null

  // Compute persistence and attribution up front so boundary paths never bypass state-delta proof.
  // BH47 / BH80: findPersistence's probe-target-bound pair (one target and operation, the probe object, by reader).
  const { before: beforeRead, after: afterRead } = probeReadbackPair(
    input,
    mutatingProbe,
    stepReadsState,
    {
      probeIsDelete: isDeleteStep(mutatingProbe),
      anyBaseline: after => readsCreatedObject(steps, mutatingProbe, after, resourceIdsInJson),
    },
  )
  const pairBound =
    beforeRead && afterRead
      ? matchReaderBoundReadbackPair(steps, mutatingProbe, afterRead, beforeRead, afterRead)
      : null
  const [rawBefore, afterView] =
    beforeRead && afterRead ? probePairViews(steps, mutatingProbe, beforeRead, afterRead) : [{}, {}]
  const pairRec = beforeRead && afterRead ? probeRecord(steps, mutatingProbe, afterRead) : null
  // QA-7D9F4030B (n8): the probe object a whole bound readback serves is its own sole-target record (credit polarity).
  const boundReadOwnId =
    beforeRead &&
    afterRead &&
    readAddressesOwnRecord(beforeRead) &&
    readAddressesOwnRecord(afterRead)
      ? rootOwnId(beforeRead.json) === rootOwnId(afterRead.json)
        ? rootOwnId(beforeRead.json)
        : null
      : null
  const probeObjectId = pairRec ? (pairRec.fresh ? null : pairRec.id) : boundReadOwnId
  // Truncated before/after views (including raw collection rows before `recordById` flattens them) fail closed to "no delta".
  const viewsWhole =
    flattensWhole(
      beforeRead && afterRead && pairRec
        ? pairRec.fresh
          ? {}
          : (rawRecordById(beforeRead.json, pairRec.id) ?? {})
        : rawBefore,
    ) &&
    flattensWhole(
      beforeRead && afterRead && pairRec
        ? (rawRecordById(afterRead.json, pairRec.id) ?? {})
        : afterView,
    )
  const rawDelta =
    beforeRead &&
    afterRead &&
    pairBound &&
    viewsWhole &&
    !unseenRemovalReadback(input, mutatingProbe, afterRead)
      ? stateDelta(rawBefore, afterView, afterRead.status, { excludeVolatile: true })
      : null
  const delta = rawDelta && pairBound?.fresh ? freshDelta(rawDelta) : rawDelta
  const beforeView = pairBound?.fresh ? {} : rawBefore
  labels.persisted = Boolean(
    delta &&
    (delta.deleted || delta.changed.length + delta.added.length + delta.removed.length > 0),
  )
  if (delta) {
    labels.changedFields = [...delta.changed, ...delta.added, ...delta.removed]
  }
  labels.protectedFields = labels.changedFields.filter(path => isProtectedField(path))
  labels.oracleDeclared = hasOracle(input.oracleEvents, [
    'invariant_violation',
    'workflow_skip',
    'race_double_spend',
    'state_delta',
    'privilege_escalation',
  ])

  // Creator step establishes ownership for attribution only (`resourceBound` is never impact).
  const createdResourceIds = new Set<string>()
  for (const step of steps) {
    if (
      hostOrder(step, mutatingProbe) !== 'before' ||
      !stepMutatesState(step) ||
      !isSuccess(step.status) ||
      (step.actor.handle ?? null) !== (mutatingProbe.actor.handle ?? null)
    )
      continue
    for (const id of resourceIdsInJson(step.json)) createdResourceIds.add(id)
  }
  const beforeResourceIds = beforeRead ? resourceIdsInJson(beforeRead.json) : new Set<string>()
  const afterResourceIds = afterRead ? resourceIdsInJson(afterRead.json) : new Set<string>()
  const resourceBound = Boolean(
    beforeRead &&
    afterRead &&
    [...createdResourceIds].some(
      id =>
        pathAddressesResource(mutatingProbe.pathAndQuery, id) &&
        beforeResourceIds.has(id) &&
        afterResourceIds.has(id),
    ),
  )

  const requestFields = flattenJson(stepBodyFields(mutatingProbe)) // C60: unread / text bodies send nothing
  const sent = new Set<string>()
  const sentLongTokens = new Set<string>()
  for (const value of requestFields.values()) {
    sent.add(value)
    if (value.length >= 8) sentLongTokens.add(value)
    for (const token of value.slice(0, 256).match(/[A-Za-z0-9_-]{8,64}/g) ?? []) {
      sent.add(token)
      sentLongTokens.add(token)
    }
  }
  const [beforeFields, afterFields] = [flattenJson(beforeView), flattenJson(afterView)] // BH80 r5/r6: probe row; text = values
  // c60-de50716b93: a long token credits the probe only when the DELTA gained it. FP: `ref` already serves the token and
  // stays put while a concurrent job moves `status`; the token is in the after-read, but the probe did not put it there.
  // Counting the changed fields that carry it before and after also nets out a kept token whose text drifts around it, or
  // that an array insert shifts to another index. TP: the token is new in (equal to or embedded in) a changed field.
  const carriers = (fields: ReadonlyMap<string, string>, token: string): number =>
    labels.changedFields.filter(path => fields.get(path)?.includes(token)).length
  // A whole read may also gain the token as a new object key (`{"flags":{"<token>":true}}`), absent from every key and
  // value of the before-read (a key that served `null` or `{}` is not new). A gained key is a real object key: a joined
  // field path the request names (`{"sort":"shipping.stage"}`) is none, so that field drifting is never the probe's. Both
  // sides compare raw strings, never JSON text: JSON escapes a quote, and a name cut inside a surrogate pair.
  const servedBefore: string[] = []
  const afterKeys: string[] = []
  const keysWhole =
    delta !== null &&
    afterView === afterRead?.json &&
    walkJsonBounded(
      beforeRead?.json,
      leafVisitor(value => void servedBefore.push(String(value)), {
        onEntry: key => (servedBefore.push(key), 'descend'),
      }),
    ).kind === 'complete' &&
    walkJsonBounded(
      afterView,
      leafVisitor(() => undefined, { onEntry: key => (afterKeys.push(key), 'descend') }),
    ).kind === 'complete'
  const gainedAsKey = (token: string): boolean =>
    keysWhole &&
    !servedBefore.some(text => text.includes(token)) &&
    afterKeys.some(
      key =>
        key.includes(token) &&
        labels.changedFields.some(path => afterFields.has(path) && path.includes(key)),
    )
  // An action (`POST /orders/<id>/refund {"orderId":"<id>"}`) that sends only the probe object's own id has no value to
  // land: naming the object is its whole request. Any other sent value, or a write to the record itself, must land.
  const idOnlyAction =
    probeObjectId !== null &&
    sentLongTokens.has(probeObjectId) &&
    [...requestFields.values()].every(value => value === probeObjectId) &&
    !!afterRead &&
    !sameReadTarget(mutatingProbe, afterRead)
  const attributable =
    labels.changedFields.some(path => {
      const afterVal = afterFields.get(path)
      return afterVal !== undefined && sent.has(afterVal)
    }) ||
    [...sentLongTokens].some(
      token => carriers(afterFields, token) > carriers(beforeFields, token) || gainedAsKey(token),
    ) ||
    idOnlyAction ||
    resourceBound

  const probeTenants = actorTenants(mutatingProbe.actor)
  const probeRank = roleRank(mutatingProbe.actor.role)
  const resourceTenant = input.resourceTenant?.toLowerCase() ?? null
  const mirrorCorroborated =
    resourceTenant !== null &&
    steps.some(
      step =>
        step.arm === 'control' &&
        actorTenants(step.actor).has(resourceTenant) &&
        stepReadsState(step) &&
        isSuccess(step.status) &&
        sameRoute(step, mutatingProbe),
    )
  // R2-C-7 / C-6 / BH68: another same-or-higher-rank, tenant-compatible principal's denial of the probe's exact request.
  // C60-87266B: an unauthenticated (401) control is the server authenticating nobody, never a peer's authorization
  // decision (same axis as `isBoundPeerDenial`).
  const peerDenial = (control: ImpactStep): boolean => {
    if (
      !control.actor.handle ||
      foldStatus(control.status).kind === 'unauthenticated' ||
      sameImpactPrincipal(control, mutatingProbe) ||
      isUnknownDerivedPrincipal(control.actor) ||
      isUnknownDerivedPrincipal(mutatingProbe.actor)
    )
      return false
    const controlTenants = actorTenants(control.actor)
    if (controlTenants.size > 0 || probeTenants.size > 0) {
      if (controlTenants.size === 0 || probeTenants.size === 0) return false
      const sharedOrMirror =
        actorsShareTenant(control.actor, mutatingProbe.actor) ||
        (mirrorCorroborated &&
          resourceTenant !== null &&
          controlTenants.has(resourceTenant) &&
          !probeTenants.has(resourceTenant))
      if (!sharedOrMirror) return false
    }
    return probeRank !== null && (roleRank(control.actor.role) ?? -Infinity) >= probeRank
  }
  const boundaryControlDenied =
    probeObjectOwnedByOtherPrincipal(
      mutatingProbe,
      probeObjectId,
      tx?.length ? tx : steps,
      hostOrder,
      () => true,
    ) &&
    steps.some(
      control =>
        control.arm === 'control' &&
        peerDenial(control) &&
        isDenied(control.status) &&
        sameImpactTarget(control, mutatingProbe) &&
        !isBogusIdSelectivity404(control, mutatingProbe, steps) &&
        hostOrder(control, mutatingProbe) === 'before', // QA-08B119959: never array index
    )
  // Cross-tenant control read: the resource tenant's same-route read returned the one record its request addresses, the
  // probe addresses that record as its sole target (C84-W2 credit polarity), and the victim reads it back.
  // c60-63b26b0a8b: a foreign tenant reading a shared / public record proves no ownership, so its owner's own edit or
  // delete is in policy. The resource tenant must have minted the record, every reader must be strictly cross-tenant from
  // the probe, and the entitled read must precede the probe in host order (the after-read never stands in for it).
  const probeSurface = stepAddressSurface(mutatingProbe)
  const isResourceTenantVictim = (step: ImpactStep): boolean =>
    resourceTenant !== null &&
    actorTenants(step.actor).has(resourceTenant) &&
    actorsAreCrossTenant(step.actor, mutatingProbe.actor) &&
    !isUnknownDerivedPrincipal(step.actor)
  // A deleted record's 404 / 410 readback serves no own id: the bound before-read names the object.
  const victimObjectId =
    probeObjectId ??
    (isDeleteStep(mutatingProbe) &&
    beforeRead &&
    outcomeIsNotFound(foldStatus(afterRead?.status ?? null)) &&
    readAddressesOwnRecord(beforeRead)
      ? rootOwnId(beforeRead.json)
      : null)
  const crossTenantControlRead =
    !isUnknownDerivedPrincipal(mutatingProbe.actor) &&
    probeObjectOwnedByOtherPrincipal(
      mutatingProbe,
      victimObjectId,
      tx?.length ? tx : steps,
      hostOrder,
      isResourceTenantVictim,
    ) &&
    steps.some(
      control =>
        control.arm === 'control' &&
        isResourceTenantVictim(control) &&
        hostOrder(control, mutatingProbe) === 'before' &&
        stepReadsState(control) &&
        isSuccess(control.status) &&
        sameRoute(control, mutatingProbe) &&
        readAddressesOwnRecord(control) &&
        rootOwnId(control.json) === victimObjectId &&
        surfaceAddressesObject(probeSurface, victimObjectId ?? '', 'credit'),
    ) &&
    Boolean(afterRead && isResourceTenantVictim(afterRead) && sameRoute(afterRead, mutatingProbe))
  labels.boundary = boundaryControlDenied || crossTenantControlRead
  // BH73 / BH80: a cited non-probe write inside [before..after] confounds every delta-backed exit, boundary included.
  const single = { probes: [mutatingProbe], twinOf: sameRoute }
  const confounded =
    labels.persisted &&
    !!beforeRead &&
    !!afterRead &&
    citedWriteConfounds(steps, single, beforeRead, afterRead, input.allTranscriptSteps)
  if (
    labels.boundary &&
    ((labels.persisted && attributable && !confounded) || labels.oracleDeclared)
  ) {
    return {
      required: true,
      satisfied: true,
      reason: boundaryControlDenied
        ? 'Business-logic impact: a host-recorded equal-or-higher peer control was denied on the same object, operation and request body before the probe persisted an attributable state change.'
        : 'Business-logic impact: a host-recorded victim-tenant control read the object before and after the cross-tenant mutating probe persisted an attributable state change.',
      evidence: labels,
    }
  }

  // Verified repeated terminal transition (R4-C-4): existing resource, 3 readbacks, double effect, complete window, control/bound.
  const repeated = findVerifiedRepeatedTransition(
    REPEAT_READINGS,
    steps,
    combinedHostFields,
    labels.oracleDeclared,
    input.allTranscriptSteps,
  )
  if (repeated.citedWindowIncomplete) {
    labels.citedWindowIncomplete = true
    labels.uncitedMutatingIds = repeated.uncitedMutatingIds
    return no(
      `Repeated transition rejected: uncited mutating exchange(s) (${repeated.uncitedMutatingIds.slice(0, 6).join(', ')}) fell inside the cited sequence window.`,
    )
  }
  const repeatedControl = verifyRepeatedTransitionControl({
    steps,
    repeated,
    // QA-9F2B16C94 (n4): the boundary binds `mutatingProbe` (its peer denial / victim read); it never corroborates a
    // double effect on another transition's object.
    boundary: labels.boundary && mutatingProbe,
    oracleDeclared: labels.oracleDeclared,
    invariantBounds: input.invariantBounds ?? null,
    allTranscriptSteps: input.allTranscriptSteps,
  })
  labels.refusalControl = repeatedControl.kind === 'refusal_control'
  labels.boundCrossed = repeatedControl.kind === 'bound_crossed'
  labels.repeatedTransition = repeated.verified && repeatedControl.satisfied
  if (labels.repeatedTransition) {
    if (repeated.changedFields.length > 0) {
      labels.changedFields = [...new Set([...labels.changedFields, ...repeated.changedFields])]
    }
    labels.protectedFields = [...new Set([...labels.protectedFields, ...repeated.invariantFields])]
    labels.persisted = true
    return {
      required: true,
      satisfied: true,
      reason: `A terminal transition on an existing resource was accepted a second time with equal-magnitude double effect: ${repeatedControl.reason}`,
      evidence: labels,
    }
  }
  // R4-C-4: Repeated transition without refusal/boundary control or bound must reject.
  if (repeated.verified && !repeatedControl.satisfied) {
    return no(repeatedControl.reason)
  }

  // Single-step bound / refusal overdraft (reject if another mutating/browser step confounds [beforeRead..afterRead]).
  if (labels.persisted && !confounded) {
    const sb = checkSingleStepBoundCrossed({
      invariantBounds: input.invariantBounds ?? null,
      beforeFields,
      afterFields,
      changedFields: labels.changedFields,
      baseAttributable: attributable,
      oracleDeclared: labels.oracleDeclared,
    })
    if (sb.crossed) {
      labels.boundCrossed = true
      return { required: true, satisfied: true, reason: sb.reason, evidence: labels }
    }
  }
  if (confounded) {
    return no(
      'Single-step business-logic transition is confounded by another mutating exchange inside the cited [before..after] window.',
    )
  }

  if (labels.persisted && !attributable && !labels.oracleDeclared) {
    return no(
      `The state delta (${labels.changedFields.slice(0, 6).join(', ')}) does not reflect any value this probe sent; a concurrent writer cannot be excluded, so it is not this proof's impact.`,
    )
  }
  // Create-time caller-chosen money value requires declared invariant event.
  const priceOnly = labels.protectedFields.length > 0 && labels.protectedFields.every(isPriceField)
  if (labels.persisted && priceOnly && !labels.oracleDeclared) {
    return no(
      `A caller-chosen money value (${labels.protectedFields.slice(0, 6).join(', ')}) persisted, but no invariant event is declared and no control arm binds the value: a caller-supplied amount is not an invariant violation.`,
    )
  }
  // QA-7D9F4030B (n2): a persisted protected field never self-certifies; the bound / refusal / boundary exits returned above.
  if (labels.persisted && labels.protectedFields.length > 0 && !labels.oracleDeclared) {
    return no(
      `A caller-supplied update on protected field(s) (${labels.protectedFields.slice(0, 6).join(', ')}) requires independent evidence from a refusal-backed repeat, crossed invariant bound, peer boundary, or declared invariant event.`,
    )
  }
  // R2-C-7: `resourceBound` is attribution-only and deliberately excluded from the impact gate.
  if (labels.persisted && labels.oracleDeclared) {
    return {
      required: true,
      satisfied: true,
      reason: `Persisted ${labels.protectedFields.length ? `protected field(s) ${labels.protectedFields.slice(0, 6).join(', ')}` : 'state change with a declared invariant event'}${labels.oracleDeclared ? `; oracle ${input.oracleEvents!.join(',')}` : ''}`,
      evidence: labels,
    }
  }
  return no(
    labels.persisted
      ? `The mutation persisted only non-protected field(s) (${labels.changedFields.slice(0, 6).join(', ') || 'none'}) by an entitled actor in its own tenant: a self-service state change is not a business-invariant violation (no persisted peer boundary, no refusal/bound-backed repeated terminal transition, no protected field, no declared invariant event).`
      : viewsWhole
        ? 'No before/after readback proves the asserted invariant moved; the mutation response echo is not a state delta.'
        : 'The before/after readback exceeded the bounded JSON flatten; an unseen remainder never proves a state delta.',
  )
}
