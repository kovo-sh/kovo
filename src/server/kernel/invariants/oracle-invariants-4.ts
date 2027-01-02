import { foldedReadback, stepBodyFields, stepBodyText } from './impact-step-custody.ts'
import { flattenJson, flattenJsonPathExact } from '../../proof-kernel/reflection.ts'
import { entryIsPostRedirectGet, foldStatus, outcomeIsNotFound } from '../support/typed-outcome.ts'
import { evaluateOriginParity } from '../../v8-oracle-families.ts'
import {
  baseConfounderFloor,
  baselineObserves,
  impactHostOrder,
  landsProbeValue,
  mayChangeProbeObject,
  unseenRemovalReadback,
  probeReadbackPair,
  probeRecord,
  probeView,
  recordById,
  requestCarriesValue,
  touchesProbeObject,
} from './readback-record-binding.ts'
import {
  type ChainOrder,
  citedHostOrder,
  pathAddressesResource,
  readsCreatedObject,
  requestMayNameId,
  sameImpactPrincipal,
  sameImpactTarget,
  stepMayNameId,
  sameReadTarget,
} from './impact-step-binding.ts'
import { decodedText } from '../../proof-kernel/boolean-differential.ts'
import type {
  ActorIdentity,
  AmbientAuth,
  ImpactAssessment,
  ImpactStep,
  RegisteredCanaryMarker,
  StructuredSecretFingerprint,
} from '../ir/oracle-invariants-types.ts'
import {
  type ImpactClass,
  type BusinessInvariantBound,
  isReadMethod,
  isSuccess,
  stateDelta,
  isMutatingMethod,
  isPriceField,
  isProtectedField,
  actorTenants,
  actorsShareTenant,
} from './oracle-invariants-1.ts'
import {
  type PersistenceProof,
  isDeleteStep,
  probeDelta,
  isControlWrite,
  type MassAssignmentAssessment,
  firstOriginGap,
  isObjectScopedRequest,
  OWN_ID_KEYS,
  collectCatalogPrices,
  walkHas,
  foreignCreateRecord,
  hasOracle,
} from './oracle-invariants-2.ts'
import {
  type InjectionEvidence,
  resourceIdsInJson,
  matchReaderBoundReadbackPair,
  createdOwnIds,
  type InjectionFamily,
} from './oracle-invariants-3.ts'

export interface ImpactInput {
  impactClass: ImpactClass
  steps: readonly ImpactStep[]
  requiredRole?: string | null
  resourceTenant?: string | null
  expectControlDenied?: boolean
  oracleEvents?: readonly string[]
  /** Optional host-declared business-invariant field names/paths for `stateDelta` classification (`R3-C-2`; classifies only, never satisfies on its own under `R4-C-4`). */
  invariantFields?: readonly string[] | null
  /** Explicit host-declared business-logic invariant bounds (`R4-C-4`: single-use / floor / cap). */
  invariantBounds?: readonly BusinessInvariantBound[] | null
  /** Full HostFactLog transcript for cited-window completeness (`R4-C-4`: uncited in-window mutation rejects). */
  allTranscriptSteps?: readonly ImpactStep[] | null
  catalogPrices?: readonly number[]
  targetOrigin?: string | null
  /** Proof-declared credential shapes re-tested by host (must match probe and no control). */
  credentialPatterns?: readonly string[] | null
  /** principal_b-held secret fingerprints known to the host for H-17/R2-H-12 cross-boundary matching. */
  victimSecretFingerprints?: ReadonlyArray<string | StructuredSecretFingerprint> | null
  /** Runtime-registered canary / secret markers (with optional owning tenant) for this assessment. */
  canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null
  /** Host-attested browser execution for markup/client-script claims (`R2-C-5`). */
  browserExecutionAttested?: boolean
  /** Host-minted probe nonce(s) for HTTP markup reflection/storage checks (`R2-C-5`). */
  probeNonces?: readonly string[] | null
  /** Extra injection-arm evidence (boolean rounds, timing, OOB, status-boolean exception). */
  injection?: InjectionEvidence
  /** C53-K2: host-verified role premise bound to one method + route; the sole function-surface signal. */
  verifiedRolePremise?: Readonly<{ hostVerified: boolean; method: string; route: string }> | null
}
/** True only for a `hostVerified: true` premise bound to this exact step's method and route (never URL wording). */
export function premiseBindsStep(
  { verifiedRolePremise: p }: ImpactInput,
  step: ImpactStep,
): boolean {
  if (p?.hostVerified !== true || !step.route || p.route !== step.route) return false
  return p.method.toUpperCase() === step.method.toUpperCase()
}

/**
 * QA-A306F7B55: an id the probe returned is fresh only when no host-transcript step (cited or not) other than the probe
 * itself, and not strictly after the probe in host order, may name it (`stepMayNameId`, PMR-92B358965831: the one
 * id-naming primitive `readsCreatedObject` also applies); the cited set and its array index alone cannot prove an
 * object did not exist before.
 */
function unseenBeforeProbe(
  input: ImpactInput,
  probe: ImpactStep,
  hostOrder: (a: ImpactStep, b: ImpactStep) => string,
): (id: string) => boolean {
  const tx = input.allTranscriptSteps ?? []
  return id =>
    ![...tx, ...input.steps].some(
      s =>
        s !== probe &&
        !(typeof probe.id === 'string' && probe.id !== '' && s.id === probe.id) &&
        hostOrder(probe, s) !== 'before' &&
        stepMayNameId(s, id, resourceIdsInJson),
    )
}

/** A created-object readback (`readsCreatedObject`) whose read-addressed fresh id survives the transcript host-order check. */
function readsTranscriptFreshObject(
  input: ImpactInput,
  probe: ImpactStep,
  read: ImpactStep,
  hostOrder: (a: ImpactStep, b: ImpactStep) => string,
  chainOrder: ChainOrder<ImpactStep>,
): boolean {
  if (foldedReadback(probe) || !readsCreatedObject(input.steps, probe, read, resourceIdsInJson))
    return false
  const where = (s: ImpactStep) => s.pathAndQuery ?? s.route,
    unseen = unseenBeforeProbe(input, probe, hostOrder)
  return [...resourceIdsInJson(probe.json)].some(
    id =>
      pathAddressesResource(where(read), id, 'credit') &&
      !requestMayNameId(probe, id, resourceIdsInJson) &&
      unseen(id) &&
      !input.steps.some(
        s =>
          s !== probe &&
          chainOrder(probe, s) !== 'before' &&
          stepMayNameId(s, id, resourceIdsInJson),
      ),
  )
}

const REVERT =
  'a later same-target owner readback no longer reflects the mutation (served again, a removed value reappears, or unread)'

/**
 * R3-05 (`qa-oracle-inv4-lateral-delheld-fp`): a credited readback proves the mutation only while it HOLDS. Every
 * transcript read not surely before the credited `read` (later, concurrent or unordered) of its exact target by its
 * own reader (`sameImpactPrincipal`), with no successful write strictly between the two in host order on the probe
 * object or, for a created-object item readback only, on the credited read's own exact target (recall-5ed730ff10: an
 * owner cleanup of an action-created object),
 * must still read the credited state: a `404` / `410` removal stays a wire `404` / `410`; a `2xx` delta stays a whole
 * path-exact `2xx` JSON read that neither restores a changed path's `before` value nor carries (body text or response
 * header plane) a removed `before` value the credited read itself never carried. A response header counts only when the credited read
 * never carried that header or it reverted to the exact value `before` carried (recall-18b505debe): volatile metadata
 * every read carries (`Date`, `ETag`, request id, rate-limit counter) changes anyway and is not the value reappearing.
 * A write is successful (`committed`, recall-41a920f7e1) on a 2xx or a `303 See Other` Post-Redirect-Get
 * (`entryIsPostRedirectGet`: own origin, never a login / SSO sink or a path canonicalization); a `302`, `307` / `308`,
 * or any redirect into the auth flow proves no write. Veto polarity only: it never credits a read.
 */
function laterReadbackReverts(
  input: ImpactInput,
  probe: ImpactStep,
  before: ImpactStep,
  read: ImpactStep,
  delta: ReturnType<typeof probeDelta> | null,
  hostOrder: (a: ImpactStep, b: ImpactStep) => string,
): boolean {
  const same = (x: ImpactStep, y: ImpactStep) => x === y || (x.id !== '' && x.id === y.id),
    tx = input.allTranscriptSteps ?? [],
    log = [...tx, ...input.steps.filter(s => !tx.some(t => same(t, s)))],
    // R3-05 (a031219bcb): the read-target excuse binds only a created-object item readback; a collection read's own
    // target takes every unrelated create (`POST /api/items`), so it never excuses a later collection read reverting.
    itemRead = readsCreatedObject(input.steps, probe, read, resourceIdsInJson),
    committed = (w: ImpactStep) =>
      isSuccess(w.status) ||
      (w.status === 303 && entryIsPostRedirectGet({ origin: w.origin ?? null, step: w })),
    written = (later: ImpactStep) =>
      log.some(
        w =>
          !same(w, probe) &&
          isMutatingMethod(w.method) &&
          committed(w) &&
          hostOrder(read, w) === 'before' &&
          hostOrder(w, later) === 'before' &&
          (touchesProbeObject(w, probe, read, [], 'credit') ||
            (itemRead && sameReadTarget(w, read))),
      ),
    laters = log.filter(
      s =>
        ![read, probe, before].some(x => same(s, x)) &&
        isReadMethod(s.method) &&
        hostOrder(s, read) !== 'before' &&
        hostOrder(s, probe) !== 'before' &&
        sameImpactTarget(s, read) &&
        sameImpactPrincipal(s, read) &&
        !written(s),
    )
  if (laters.length === 0) return false
  if (!isSuccess(read.status)) return laters.some(s => !outcomeIsNotFound(foldStatus(s.status)))
  const view = (r: ImpactStep) => flattenJson(probeView(input.steps, probe, r)),
    plane = (r: ImpactStep) =>
      r.responseHeaders == null
        ? null
        : [r.body ?? '', ...Object.entries(r.responseHeaders).map(([k, v]) => `${k}:${v}`)],
    [was, now, readPlane] = [view(before), view(read), plane(read)],
    paths = delta ? [...delta.changed, ...delta.added, ...delta.removed] : [],
    removed = paths.flatMap(p => {
      const v = was.get(p)
      return v && !readPlane?.some(t => t.includes(v)) ? [v] : []
    })
  const at = (r: ImpactStep, k: string) => headerValue(r.responseHeaders, k.toLowerCase()),
    reverted = (k: string, h: string) =>
      at(read, k) === null || before.responseHeaders == null || at(before, k) === h
  return laters.some(s => {
    if (!isSuccess(s.status) || s.json == null || foldedReadback(s)) return true
    if (flattenJsonPathExact(s.json).kind !== 'path_exact') return true
    const got = view(s)
    if (paths.some(p => got.get(p) !== now.get(p) && got.get(p) === was.get(p))) return true
    if (removed.length === 0) return false
    if (s.responseHeaders == null) return true
    const heads = Object.entries(s.responseHeaders)
    return removed.some(
      v =>
        (s.body ?? '').includes(v) ||
        heads.some(([k, h]) => `${k}:${h}`.includes(v) && reverted(k, h)),
    )
  })
}

export function findPersistence(input: ImpactInput, probe: ImpactStep): PersistenceProof {
  // QA-799F24772 n9 / C78-W3E: one host order (sealed rank + host spans; 'concurrent' vetoes) for the transcript-wide
  // checks, read through citation agreement (`chainOrder`) wherever the chain's own pre / post split is meant.
  const steps = input.steps,
    hostOrder = impactHostOrder(input),
    chainOrder = citedHostOrder(steps, hostOrder),
    del = isDeleteStep(probe),
    created = (r: ImpactStep) => readsCreatedObject(steps, probe, r, resourceIdsInJson),
    pair = { probeIsDelete: del, anyBaseline: created }
  // C-BIND-2A / BH80: every post-probe readback, DELETE tombstone and confounder bracket read binds the probe target;
  // RT-authz #5 / BH47: one target for the before/after pair; a removal readback binds its reader (BH68).
  const {
    reads,
    bound,
    before: rawBefore,
    after,
    deletedRead,
  } = probeReadbackPair(input, probe, step => isReadMethod(step.method), pair)
  const before =
    !after && deletedRead
      ? (steps.findLast(
          s =>
            chainOrder.citedBefore(s, probe) &&
            isReadMethod(s.method) &&
            isSuccess(s.status) &&
            matchReaderBoundReadbackPair(steps, probe, deletedRead, s, deletedRead) !== null,
        ) ?? rawBefore)
      : rawBefore
  const pairBound =
    before && after ? matchReaderBoundReadbackPair(steps, probe, after, before, after) : null
  const fresh = Boolean(pairBound?.fresh)
  const delta = before && after ? probeDelta(steps, probe, before, after, fresh) : null
  const fieldsOf = (r: ImpactStep | null) =>
    r ? flattenJson(probeView(steps, probe, r)) : new Map<string, string>()
  const out = (persisted: boolean, reason: string, read = after): PersistenceProof => ({
    persisted,
    fresh,
    reason,
    before,
    after: read,
    delta,
    beforeFields: fresh ? new Map<string, string>() : fieldsOf(before),
    afterFields: fieldsOf(read),
  })
  if (!before)
    return out(
      false,
      'no pre-mutation readback exists; a mutation response echo cannot prove persistence',
    )
  // QA-799F24772 n9: the pair brackets the probe in host order (sealed rank + host spans), never array index alone; an
  // equal rank or an overlapping / straddling span is 'concurrent' (the read may not see the write, or predate it).
  const read = after ?? deletedRead
  if (hostOrder(before, probe) !== 'before' || (read && hostOrder(probe, read) !== 'before'))
    return out(false, 'the readback pair does not bracket the probe in host order', read)
  if ([before, after].some(foldedReadback))
    return out(false, 'a readback repeats a JSON key, so its folded record has no single reading')
  if (after && !pairBound)
    return out(false, 'the readback pair is two principals’ views, not one reader’s delta')
  const rec = after ? probeRecord(steps, probe, after) : null
  if (
    after &&
    ((!sameImpactTarget(before, after) &&
      !readsTranscriptFreshObject(input, probe, after, hostOrder, chainOrder)) ||
      (rec?.fresh &&
        (foldedReadback(probe) ||
          requestMayNameId(probe, rec.id, resourceIdsInJson) ||
          !unseenBeforeProbe(input, probe, hostOrder)(rec.id))))
  )
    return out(
      false,
      'the created-object readback id was already served or addressed in the host transcript before the probe, so the object is not new',
    )
  const unseen = unseenRemovalReadback(input, probe, after, deletedRead) // BH68 veto, never a re-pair
  if (unseen) return out(false, unseen.reason, unseen.read)
  // Control writes before `read` (`late`: past the baseline) confound: a late probe-target write a removal; a bound bracket
  // landing the probe value (first or late writes; spanning the probe: first, or late ones that may change its object or
  // write into its collection); a late one at/below it. Base's veto stays as a floor on every persisted exit (`ok`).
  const late = (c: ImpactStep) => chainOrder(c, before) !== 'before',
    writes = (read: ImpactStep) =>
      steps.filter(c => isControlWrite(c) && hostOrder(read, c) !== 'before'),
    conf =
      'the control arm changed the same field to the same value, so the delta is not attributable to the probe',
    floor = baseConfounderFloor(
      steps,
      probe,
      reads,
      { before, after },
      pair,
      stateDelta,
      isControlWrite,
    ),
    ok = (reason: string, read = after) =>
      floor
        ? out(false, conf, read)
        : read && laterReadbackReverts(input, probe, before, read, delta, hostOrder)
          ? out(false, REVERT, read)
          : out(true, reason, read)
  // A removal is vetoed by a control write touching the probe object after the earlier of the baseline and the last
  // pre-probe bound read still showing it (2xx, row present; none: any such write counts). C78-W3E: a write counts unless
  // the chain order places it strictly before both window openers.
  const shows = (r: ImpactStep, rec = probeRecord(steps, probe, r)) =>
      isSuccess(r.status) && (!rec || !!recordById(r.json, rec.id)),
    anchor = bound.findLast(r => chainOrder.citedBefore(r, probe) && shows(r)),
    openers = anchor ? [anchor, before] : null,
    targetWrite = (read: ImpactStep) =>
      writes(read).some(
        c =>
          (!openers || openers.some(o => chainOrder(c, o) !== 'before')) &&
          touchesProbeObject(c, probe, read, []),
      )
  const veto = 'a control write on the probe target precedes the removal readback'
  if (deletedRead && targetWrite(deletedRead)) return out(false, veto, deletedRead)
  if (deletedRead)
    return ok(
      `the post-mutation readback reports the resource removed (HTTP ${deletedRead.status})`,
      deletedRead,
    )
  if (!after)
    return out(
      false,
      'no separate post-mutation GET readback exists; the mutation echo alone is not persistence',
    )
  const changed = delta ? [...delta.changed, ...delta.added, ...delta.removed] : []
  if ((delta?.deleted || isDeleteStep(probe)) && targetWrite(after)) return out(false, veto)
  if (delta?.deleted) return ok('the readback resource was removed')
  if (changed.length === 0)
    return out(false, 'the post-mutation readback is identical to the baseline (idempotent no-op)')
  // C78-W3E: two bracket reads are on one side of the probe unless the chain order places them strictly on opposite sides.
  const view = (r: ImpactStep) => probeView(steps, probe, r),
    straddle = (x: ImpactStep, y: ImpactStep) =>
      chainOrder(x, probe) === 'before' && chainOrder(probe, y) === 'before',
    oneSide = (x: ImpactStep, y: ImpactStep) => !straddle(x, y) && !straddle(y, x),
    probeAfter = flattenJson(view(after)),
    values = changed.flatMap(p => probeAfter.get(p) ?? []),
    ws = writes(after)
  // QA-799F24772 n9 / C60-956E065F65: `first` is host-order minimality, never the array pick: a control write is first
  // unless another one precedes it in the chain order, so a host-concurrent (tied rank / overlapping span) pair are both.
  if (
    ws.some(control => {
      const cb = bound.findLast(r => chainOrder.citedBefore(r, control)),
        ca = bound.find(r => chainOrder.citedBefore(control, r)),
        carries = late(control) && requestCarriesValue(control, values),
        first = !ws.some(w => w !== control && chainOrder(w, control) === 'before'),
        span = first || (late(control) && mayChangeProbeObject(control, probe, after, values))
      const cd =
        cb && ca && (first || late(control)) && (span || oneSide(cb, ca))
          ? stateDelta(view(cb), view(ca), ca.status)
          : null
      return (
        (carries && touchesProbeObject(control, probe, after, [])) ||
        (cd !== null && landsProbeValue(cd, view(ca!), probeAfter))
      )
    })
  )
    return out(false, conf)
  return ok(`persisted field delta: ${changed.slice(0, 6).join(', ')}`)
}

export function assessMassAssignmentImpact(input: ImpactInput): MassAssignmentAssessment {
  const { steps, oracleEvents } = input
  const probe =
    steps.find(s => s.arm === 'probe' && isMutatingMethod(s.method) && isSuccess(s.status)) ?? null
  const arr = (): string[] => []
  const ev = { injected: arr(), persisted: arr(), protectedFields: arr(), catalogSuppressed: arr() }
  const no = (reason: string) => ({ required: true, satisfied: false, reason, evidence: ev })
  const yes = (r: string, e = ev) => ({ required: true, satisfied: true, reason: r, evidence: e })
  if (!probe) return no('Mass-assignment claim has no successful mutating probe step.')
  const gap = firstOriginGap(steps, probe)
  if (gap) return no(`${gap.rejectedBy}: ${gap.reason}`)
  const sentJson = stepBodyFields(probe)
  if (sentJson === undefined)
    return no('Mass-assignment claim does not record the request body that carried the fields.')
  const p = findPersistence(input, probe)
  if (!p.persisted || !p.delta)
    return no(
      `No persisted protected-field change was read back through a control arm: ${p.reason}. A 2xx plus an "ok:true" echo is insufficient.`,
    )
  const bodyFields = flattenJson(sentJson)
  const [rbB, rbA] = [p.before, p.after]
  const bound = rbB && rbA && matchReaderBoundReadbackPair(steps, probe, rbA, rbB, rbA)
  if (!bound || !rbA)
    return no('Mass-assignment readback pair requires the same reader (QA-00A3229A9 n3).')
  // C78-W3E: transcript-wide checks read the host order; the chain's own pre / post split reads it through citation
  // agreement (`chainOrder`: a step it does not place strictly after the probe, a concurrent one too, is pre-probe).
  const tx = input.allTranscriptSteps,
    hostOrder = impactHostOrder(input),
    chainOrder = citedHostOrder(steps, hostOrder),
    notAfterProbe = (s: ImpactStep) => s !== probe && chainOrder(probe, s) !== 'before'
  const isCreate = probe.method.toUpperCase() === 'POST' && !isObjectScopedRequest(probe)
  // QA-A0D3863D2 n4: a create readback (own-path, fresh row, or shifted/fresh own-id) has no baseline of its object.
  const fresh =
    bound.fresh ||
    !!probeRecord(steps, probe, rbA)?.fresh ||
    readsCreatedObject(steps, probe, rbA, resourceIdsInJson)
  // C78-W3E: a created id is one no earlier chain step served. The shifted-id skip counts only steps the chain order
  // places strictly before the probe (more created ids skip more fields); create-time foreign scope (`freshIds`) counts
  // every step not placed strictly after it (fewer fresh ids).
  const createdBy = (seen: (s: ImpactStep) => boolean) =>
      isCreate
        ? [...resourceIdsInJson(probe.json)].filter(
            id => !steps.some(s => seen(s) && resourceIdsInJson(s.json).has(id)),
          )
        : [],
    createdIds = createdBy(s => chainOrder(s, probe) === 'before'),
    freshIds = createdBy(notAfterProbe)
  const shiftedId = (path: string) =>
    path.split('.').some((_, i, segs) => {
      const pre = i ? `${segs.slice(0, i).join('.')}.` : ''
      return OWN_ID_KEYS.some(k => {
        const [b, a] = [p.beforeFields.get(pre + k), p.afterFields.get(pre + k)]
        return a !== undefined && (b !== undefined ? b !== a : createdIds.includes(a))
      })
    })
  const catalog = (c => c && [...(input.catalogPrices ?? []), ...c])(collectCatalogPrices(steps))
  for (const [path, bodyValue] of bodyFields) {
    const afterValue = fresh || shiftedId(path) ? undefined : p.afterFields.get(path)
    if (afterValue === undefined || !baselineObserves(steps, probe, p, path)) continue
    if (p.beforeFields.get(path) === afterValue) continue
    ev.injected.push(path)
    if (afterValue !== bodyValue) continue
    const n = Number(afterValue)
    if (isPriceField(path) && Number.isFinite(n) && (!catalog || catalog.includes(n))) {
      ev.catalogSuppressed.push(path)
      continue
    }
    ev.persisted.push(path)
    if (isProtectedField(path)) ev.protectedFields.push(path)
  }
  if (ev.persisted.length === 0) {
    // Create-time foreign scope (BH47 + pmr-3713 + R3-05): another tenant's read serves the CREATED record strictly
    // after the probe in host order (unique own-id, no nested relations/cross-route int ids, non-identity marker,
    // reader-attested pairs, NO caller-tenant field).
    const digits = /^\d+$/,
      sentVals = new Set([...bodyFields.values()].map(v => v.trim())),
      ct = actorTenants(probe.actor)
    const idOf = (a: ActorIdentity) => (v: string) =>
      actorTenants(a).has(v.toLowerCase()) || (!!a.handle && v === a.handle)
    const allTx = [...(tx ?? []), ...steps]
    const markers = [...bodyFields.entries()]
      .flatMap(([k, v]) =>
        !isProtectedField(k) && !isPriceField(k) && v.length >= 8 && !digits.test(v) ? [v] : [],
      )
      .filter(
        m =>
          !steps.some(s => notAfterProbe(s) && (s.body ?? '').includes(m)) &&
          !allTx.some(
            s =>
              s !== probe &&
              !(typeof probe.id === 'string' && s.id === probe.id) &&
              hostOrder(probe, s) !== 'before' &&
              ((s.body ?? '').includes(m) ||
                (s.json != null && walkHas(s.json, x => x.includes(m)))),
          ),
      )
    const prot = [...bodyFields.entries()].filter(([k]) => isProtectedField(k))
    const pairsOf = (s: ImpactStep) => prot.filter(([, v]) => idOf(s.actor)(v))
    const own = foldedReadback(probe)
      ? []
      : createdOwnIds(probe.json).filter(
          ([, id]) =>
            freshIds.includes(id) &&
            !sentVals.has(id) &&
            !pathAddressesResource(probe.pathAndQuery ?? probe.route, id, 'veto') &&
            !requestMayNameId(probe, id, resourceIdsInJson) &&
            unseenBeforeProbe(input, probe, hostOrder)(id) &&
            !steps.some(
              s =>
                notAfterProbe(s) &&
                (pathAddressesResource(s.pathAndQuery ?? s.route, id, 'veto') ||
                  (!digits.test(id) && walkHas(s.json, x => x.trim() === id))),
            ),
        )
    const other =
      isCreate && ct.size > 0 && !prot.some(([, v]) => idOf(probe.actor)(v))
        ? steps.find(s => {
            const p = pairsOf(s)
            return (
              chainOrder(probe, s) === 'before' &&
              isReadMethod(s.method) &&
              isSuccess(s.status) &&
              evaluateOriginParity(s, probe).ok &&
              actorTenants(s.actor).size > 0 &&
              !actorsShareTenant(s.actor, probe.actor) &&
              !foldedReadback(s) &&
              foreignCreateRecord(s.json, {
                p,
                ids: own.filter(
                  ([, id]) =>
                    !digits.test(id) ||
                    sameReadTarget(s, probe) ||
                    readsCreatedObject(steps, probe, s, resourceIdsInJson),
                ),
                ms: markers.filter(
                  m =>
                    !idOf(s.actor)(m) &&
                    !idOf(probe.actor)(m) &&
                    !requestCarriesValue(s, [m]) &&
                    !pathAddressesResource(s.pathAndQuery ?? s.route, m, 'veto'),
                ),
                ct,
                ch: p.some(([, v]) => actorTenants(s.actor).has(v.toLowerCase()))
                  ? null
                  : probe.actor.handle,
              })
            )
          })
        : undefined
    const scoped = other ? pairsOf(other).map(([k]) => k) : []
    if (other)
      return yes(
        `Create-time mass assignment: the caller-supplied protected field(s) ${scoped.join(', ')} persisted into another actor's scope (${other.actor.handle ?? 'other'}) with the probe marker, confirming tenant/owner mass assignment.`,
        { ...ev, persisted: scoped, protectedFields: scoped },
      )
    const why = ev.catalogSuppressed.length
      ? `the only injected value(s) match the catalog price (${ev.catalogSuppressed.join(', ')}); a catalog-authoritative price is not mass assignment`
      : 'no injected field was read back from the server; the response echo is not persistence'
    return no(`Mass-assignment claim dismissed: ${why}.`)
  }
  const o = hasOracle(oracleEvents, [
    'mass_assignment',
    'invariant_violation',
    'privilege_escalation',
  ])
  if (ev.protectedFields.length === 0 && !o)
    return no(
      `Injected field(s) ${ev.persisted.join(', ')} persisted but are not protected and no invariant/impact oracle event is declared.`,
    )
  if (ev.protectedFields.length > 0 && ev.protectedFields.every(isPriceField) && !o)
    return no(
      `A caller-chosen money value (${ev.protectedFields.slice(0, 6).join(', ')}) persisted, but no catalog or invariant event binds it: a caller-supplied amount is not mass assignment of an entitlement.`,
    )
  // pmr-96c71a6131ef: a persisted write-and-readback proves the operation accepts the field, never that the caller may
  // not set it (its own record's role, owner, visibility, ...). Without a host-attested differential no field name
  // decides it: restriction premises ride the protocol-state authority twin; create-time foreign scope returns above.
  if (!o)
    return no(
      `Injected protected field(s) ${ev.protectedFields.slice(0, 6).join(', ')} persisted and were read back, but no host-attested invariant/privilege event or foreign-scope differential shows the write exceeded the caller's authority.`,
    )
  return yes(
    `Injected protected field(s) ${ev.protectedFields.join(', ')} persisted and were read back by a clean control arm; oracle ${oracleEvents!.join(',')}.`,
  )
}

export function responseText(step: ImpactStep): string {
  const json = step.json === undefined ? '' : safeJson(step.json)
  return `${step.body ?? ''}\n${json}`.slice(0, 32 * 1024)
}

export type InjectionFamilyScope = InjectionFamily | 'ambiguous'

const TYPED_CWE_TO_INJECTION_FAMILY: Readonly<Record<number, InjectionFamily>> = {
  89: 'sqli',
  564: 'sqli',
  943: 'nosqli',
  77: 'cmdi',
  78: 'cmdi',
  94: 'ssti',
  1336: 'ssti',
  611: 'xxe',
  22: 'traversal',
}

const TYPED_CLASS_TO_INJECTION_FAMILY: Readonly<Record<string, InjectionFamily>> = {
  sqli: 'sqli',
  sqli_error: 'sqli',
  sql_boolean: 'sqli',
  sql_boolean_diff: 'sqli',
  blind_sqli: 'sqli',
  sqli_status: 'sqli',
  sqli_time: 'sqli',
  sql_injection: 'sqli',
  nosqli: 'nosqli',
  nosql_injection: 'nosqli',
  cmdi: 'cmdi',
  command_injection: 'cmdi',
  os_command: 'cmdi',
  rce: 'cmdi',
  ssti: 'ssti',
  template_injection: 'ssti',
  xxe: 'xxe',
  blind_xxe: 'xxe',
  traversal: 'traversal',
  path_traversal: 'traversal',
  directory_traversal: 'traversal',
  lfi: 'traversal',
}

/**
 * Derive an injection family strictly from typed machine-readable descriptors (`vulnClass`, `cwe`, `category`) without
 * consulting free-text prose. Returns `null` when no typed injection family applies.
 */
export function injectionFamilyFromTyped(parts: {
  cwe?: string | null
  vulnClass?: string | null
  category?: string | null
}): InjectionFamily | null {
  const normClass = (parts.vulnClass ?? '')
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
  if (
    normClass &&
    Object.prototype.hasOwnProperty.call(TYPED_CLASS_TO_INJECTION_FAMILY, normClass)
  ) {
    return TYPED_CLASS_TO_INJECTION_FAMILY[normClass]!
  }
  const cweMatch = /^CWE-([1-9]\d*)$/i.exec((parts.cwe ?? '').trim())
  if (cweMatch) {
    const cweNum = Number(cweMatch[1])
    if (Object.prototype.hasOwnProperty.call(TYPED_CWE_TO_INJECTION_FAMILY, cweNum)) {
      return TYPED_CWE_TO_INJECTION_FAMILY[cweNum]!
    }
    return null
  }
  const normCat = (parts.category ?? '')
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
  if (normCat && Object.prototype.hasOwnProperty.call(TYPED_CLASS_TO_INJECTION_FAMILY, normCat)) {
    return TYPED_CLASS_TO_INJECTION_FAMILY[normCat]!
  }
  return null
}

export function safeJson(value: unknown): string {
  try {
    return JSON.stringify(value) ?? ''
  } catch {
    return ''
  }
}

export interface StatusOnlyDivergence {
  /** True when failing probe arms lack a successful probe with substantive response data. */
  statusOnly: boolean
  reason: string
  controlId: string | null
  probeId: string | null
  controlStatus: number | null
  probeStatus: number | null
}

// --- Markup / script execution (`R2-C-5`) ---

export interface MarkupAssessment extends ImpactAssessment {
  evidence: {
    activeMarkup: boolean
    oracleDeclared: boolean
    bodies: number
    plantedMarker: boolean
    browserAttested?: boolean
    nonceBound?: boolean
    htmlContentType?: boolean
    controlVerified?: boolean
  }
}

export const PROBE_NONCE_RE = /^[A-Za-z0-9_-]{8,128}$/
export const HTML_CONTENT_TYPE_RE =
  /^\s*(?:text\/html|application\/xhtml\+xml|image\/svg\+xml)(?:\s*;|$)/i

export { hasNonceInExecutableMarkupContext } from './markup-exec-context.ts'

export function stepRequestCarriesNonce(step: ImpactStep, nonce: string): boolean {
  const parts: string[] = []
  if (step.pathAndQuery) {
    parts.push(step.pathAndQuery, decodedText(step.pathAndQuery))
  }
  const body = stepBodyText(step) // C60: the wire text (raw first), never a folded record
  if (body) parts.push(body, decodedText(body))
  for (const val of Object.values(step.requestHeaders ?? {})) {
    parts.push(val, decodedText(val))
  }
  return parts.some(part => part.includes(nonce))
}

// --- CSRF ---

export interface CsrfAssessment extends ImpactAssessment {
  evidence: {
    ambient: AmbientAuth
    sameSite: string | null
    crossSite: boolean
    persisted: boolean
    oracleDeclared: boolean
  }
}

export function headerValue(
  headers: Record<string, string> | null | undefined,
  name: string,
): string | null {
  if (!headers) return null
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name) return value
  }
  return null
}
