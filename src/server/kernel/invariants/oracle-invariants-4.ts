import { stepBodyFields, stepBodyText } from './impact-step-custody.ts'
import { decodeHtmlAndNumericEntities, flattenJson } from '../../proof-kernel/reflection.ts'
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
  isExecutableScriptOpenTag,
  jsCodeCarriesNonce,
  scriptUrlCarriesNonce,
} from './markup-exec-context.ts'
import {
  type ChainOrder,
  citedHostOrder,
  pathAddressesResource,
  readsCreatedObject,
  requestMayNameId,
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
  foldedReadback,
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
  /** Victim-held secret fingerprints known to the host for H-17/R2-H-12 cross-boundary matching. */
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
      pathAddressesResource(where(read), id) &&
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
      floor ? out(false, conf, read) : out(true, reason, read)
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
            !pathAddressesResource(probe.pathAndQuery ?? probe.route, id) &&
            !requestMayNameId(probe, id, resourceIdsInJson) &&
            unseenBeforeProbe(input, probe, hostOrder)(id) &&
            !steps.some(
              s =>
                notAfterProbe(s) &&
                (pathAddressesResource(s.pathAndQuery ?? s.route, id) ||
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
                    !pathAddressesResource(s.pathAndQuery ?? s.route, m),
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

type HtmlStartTag = { name: string; attrs: Array<[string, string]>; body: string }
const HTML_SPACE = ' \t\n\r\f'
const RAW_TEXT_TAGS = [
  'script',
  'textarea',
  'title',
  'style',
  'noscript',
  'xmp',
  'iframe',
  'noembed',
  'noframes',
]
const SVG_HTML_INTEGRATION = ' foreignobject desc '
const MATH_HTML_INTEGRATION = ' mi mo mn ms mtext annotation-xml '
const FOREIGN_BREAKOUT_TAGS =
  ' b big blockquote body br center code dd div dl dt em embed font h1 h2 h3 h4 h5 h6 head hr i img li listing menu meta nobr ol p pre ruby s small span strong strike sub sup table tt u ul var '
const isHtmlTagDelim = (ch: string | undefined): boolean =>
  ch !== undefined && (HTML_SPACE.includes(ch) || ch === '/' || ch === '>')

function asciiLower(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    out += c >= 65 && c <= 90 ? String.fromCharCode(c + 32) : s[i]!
  }
  return out
}

function trimHtmlSpace(s: string): string {
  let start = 0,
    end = s.length
  while (start < end && HTML_SPACE.includes(s[start]!)) start++
  while (end > start && HTML_SPACE.includes(s[end - 1]!)) end--
  return s.slice(start, end)
}

function skipHtmlComment(html: string, lt: number): number {
  if (html[lt + 4] === '>') return lt + 5
  if (html[lt + 4] === '-' && html[lt + 5] === '>') return lt + 6
  const a = html.indexOf('-->', lt + 4),
    b = html.indexOf('--!>', lt + 4)
  if (a < 0 && b < 0) return -1
  return b >= 0 && (a < 0 || b < a) ? b + 4 : a + 3
}

function parseTagAttrs(
  html: string,
  from: number,
): { attrs: Array<[string, string]>; end: number; selfClosing: boolean } | null {
  const n = html.length,
    attrs: Array<[string, string]> = []
  let i = from
  for (;;) {
    let sawSlash = false
    while (i < n && (HTML_SPACE.includes(html[i]!) || html[i] === '/')) {
      sawSlash = html[i] === '/'
      i++
    }
    if (i >= n) return null
    if (html[i] === '>') return { attrs, end: i + 1, selfClosing: sawSlash }
    const attrStart = i++
    while (i < n && !HTML_SPACE.includes(html[i]!) && !'/>='.includes(html[i]!)) i++
    const attrName = asciiLower(html.slice(attrStart, i))
    let j = i,
      value = ''
    while (j < n && HTML_SPACE.includes(html[j]!)) j++
    if (html[j] === '=') {
      for (j++; j < n && HTML_SPACE.includes(html[j]!);) j++
      const quote = html[j]
      if (quote === '"' || quote === "'") {
        const close = html.indexOf(quote, j + 1)
        if (close < 0) return null
        ;[value, i] = [html.slice(j + 1, close), close + 1]
      } else {
        for (i = j; i < n && !HTML_SPACE.includes(html[i]!) && html[i] !== '>';) i++
        value = html.slice(j, i)
      }
    }
    if (!attrs.some(([k]) => k === attrName)) attrs.push([attrName, value])
  }
}

/** WHATWG HTML5 script-data end scan (13.2.5.17–31): tracks `<!--` escaped and `<script` double-escaped states. */
function scanScriptBodyEnd(html: string, from: number): number {
  let state: 0 | 1 | 2 = 0
  for (let i = from, n = html.length; i < n; i++) {
    if (html[i] === '<') {
      if (state === 0 && html.startsWith('<!--', i)) {
        for (i += 4; html[i] === '-';) i++
        if (html[i] !== '>') {
          state = 1
          i--
        }
      } else if (
        html[i + 1] === '/' &&
        asciiLower(html.slice(i + 2, i + 8)) === 'script' &&
        isHtmlTagDelim(html[i + 8])
      ) {
        if (state !== 2) return i
        state = 1
        i += 7
      } else if (
        state === 1 &&
        asciiLower(html.slice(i + 1, i + 7)) === 'script' &&
        isHtmlTagDelim(html[i + 7])
      ) {
        state = 2
        i += 6
      }
    } else if (state !== 0 && html[i] === '-' && html.startsWith('-->', i)) {
      state = 0
      i += 2
    }
  }
  return html.length
}

/** SVG foreign-content `<script>` body scan (HTML Data state): strips `<!-- ... -->` comments, keeps CDATA text, requires closing `</script>`. */
function scanSvgScriptBody(html: string, from: number): { body: string; end: number } | null {
  let body = ''
  for (let i = from, n = html.length; i < n;) {
    const lt = html.indexOf('<', i)
    if (lt < 0) return null
    body += html.slice(i, lt)
    if (html.startsWith('<!--', lt)) {
      const after = skipHtmlComment(html, lt)
      if (after < 0) return null
      i = after
      continue
    }
    if (html.startsWith('<![CDATA[', lt)) {
      const end = html.indexOf(']]>', lt + 9)
      if (end < 0) return null
      body += html.slice(lt + 9, end)
      i = end + 3
      continue
    }
    if (
      html[lt + 1] === '/' &&
      asciiLower(html.slice(lt + 2, lt + 8)) === 'script' &&
      isHtmlTagDelim(html[lt + 8])
    ) {
      const endTag = parseTagAttrs(html, lt + 8)
      return endTag ? { body, end: endTag.end } : null
    }
    body += '<'
    i = lt + 1
  }
  return null
}

/**
 * Quote- and state-aware HTML5 start-tag scanner (n14 / R3-05): comments (`<!-- ... -->`/`--!>`), CDATA, `<plaintext>`,
 * inert `<template>` subtrees, foreign `<svg>`/`<math>` script semantics, unclosed `<script>` fail-closed, end-tag
 * attributes, first-wins duplicate attrs, ASCII-only case folding, and raw-text bodies (`RAW_TEXT_TAGS`).
 */
function scanHtmlStartTags(html: string): HtmlStartTag[] {
  const tags: HtmlStartTag[] = [],
    nsStack: Array<{ tag: string; ns: 'svg' | 'math' | 'html' }> = [],
    n = html.length
  const isSpace = (at: number): boolean => at < n && HTML_SPACE.includes(html[at]!)
  const currentNs = (): 'svg' | 'math' | 'html' => nsStack[nsStack.length - 1]?.ns ?? 'html'
  for (let pos = 0, templateDepth = 0; pos < n;) {
    const lt = html.indexOf('<', pos)
    if (lt < 0) break
    if (html.startsWith('<!--', lt)) {
      const after = skipHtmlComment(html, lt)
      if (after < 0) break
      pos = after
      continue
    }
    if (html.startsWith('<![CDATA[', lt)) {
      const end = html.indexOf(']]>', lt + 9)
      if (end < 0) break
      pos = end + 3
      continue
    }
    const endTag = html[lt + 1] === '/',
      nameStart = endTag ? lt + 2 : lt + 1,
      ch = html[nameStart]
    if (!ch || !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'))) {
      const next = html[lt + 1] ?? ''
      if (next === '!' || next === '?' || next === '/') {
        const gt = html.indexOf('>', lt)
        if (gt < 0) break
        pos = gt + 1
      } else pos = lt + 1
      continue
    }
    let i = nameStart
    while (i < n && !isSpace(i) && html[i] !== '/' && html[i] !== '>') i++
    const name = asciiLower(html.slice(nameStart, i))
    const parsed = parseTagAttrs(html, i)
    if (!parsed) return tags
    pos = parsed.end
    if (endTag) {
      if (name === 'template' && templateDepth > 0) {
        templateDepth--
        for (let k = nsStack.length - 1; k >= 0; k--) {
          if (nsStack[k]!.tag === 'template') {
            nsStack.length = k
            break
          }
        }
      } else {
        for (let k = nsStack.length - 1; k >= 0; k--) {
          if (nsStack[k]!.tag === 'template') break
          if (nsStack[k]!.tag === name) {
            nsStack.length = k
            break
          }
        }
      }
      continue
    }
    if (name === 'plaintext') break
    let ns = currentNs()
    if (ns !== 'html' && FOREIGN_BREAKOUT_TAGS.includes(` ${name} `)) {
      while (nsStack.length > 0 && nsStack[nsStack.length - 1]!.ns !== 'html') nsStack.pop()
      ns = currentNs()
    }
    let body = ''
    if (name === 'script') {
      if (ns === 'math') {
        continue
      }
      if (ns === 'svg') {
        if (!parsed.selfClosing) {
          const svgScript = scanSvgScriptBody(html, pos)
          if (!svgScript) return tags
          body = svgScript.body
          pos = svgScript.end
        }
      } else {
        const close = scanScriptBodyEnd(html, pos)
        if (close >= n) return tags
        const closeEnd = parseTagAttrs(html, close + 8)
        if (!closeEnd) return tags
        body = html.slice(pos, close)
        pos = closeEnd.end
      }
    } else if (RAW_TEXT_TAGS.includes(name)) {
      let close = html.indexOf('</', pos)
      while (
        close >= 0 &&
        !(
          asciiLower(html.slice(close + 2, close + 2 + name.length)) === name &&
          isHtmlTagDelim(html[close + 2 + name.length])
        )
      )
        close = html.indexOf('</', close + 2)
      body = html.slice(pos, close < 0 ? n : close)
      pos = close < 0 ? n : close
    } else if (!parsed.selfClosing) {
      if (name === 'svg' || name === 'math') nsStack.push({ tag: name, ns: name })
      else if (ns === 'svg' && SVG_HTML_INTEGRATION.includes(` ${name} `))
        nsStack.push({ tag: name, ns: 'html' })
      else if (ns === 'math' && MATH_HTML_INTEGRATION.includes(` ${name} `))
        nsStack.push({ tag: name, ns: 'html' })
    }
    if (name === 'template') {
      templateDepth++
      nsStack.push({ tag: 'template', ns: 'html' })
    } else if (templateDepth === 0) tags.push({ name, attrs: parsed.attrs, body })
  }
  return tags
}

function iframeSandboxBlocksScripts(attrs: ReadonlyArray<readonly [string, string]>): boolean {
  const sb = attrs.find(([k]) => k === 'sandbox')
  if (!sb) return false
  const dec = asciiLower(decodeHtmlAndNumericEntities(sb[1]))
  for (let i = 0, tok = ''; i <= dec.length; i++) {
    if (dec[i] === undefined || HTML_SPACE.includes(dec[i]!)) {
      if (tok === 'allow-scripts') return false
      tok = ''
    } else tok += dec[i]
  }
  return true
}

function isExecutableInlineScript(tag: HtmlStartTag): boolean {
  if (tag.name !== 'script' || tag.attrs.some(([k]) => k === 'src')) return false
  const typeAttr = tag.attrs.find(([k]) => k === 'type')
  let scriptType: string | null = null
  if (typeAttr) {
    scriptType = asciiLower(trimHtmlSpace(decodeHtmlAndNumericEntities(typeAttr[1])))
  } else {
    const langAttr = tag.attrs.find(([k]) => k === 'language')
    const langVal = langAttr ? decodeHtmlAndNumericEntities(langAttr[1]) : ''
    if (langVal) scriptType = asciiLower(trimHtmlSpace(`text/${langVal}`))
  }
  const isModule = scriptType === 'module'
  if (tag.attrs.some(([k]) => k === 'nomodule') && !isModule) return false
  if (scriptType === null || scriptType === '') return true
  if (scriptType.includes('"') || scriptType.trim() !== scriptType) return false
  return isExecutableScriptOpenTag(`<script type="${scriptType}">`)
}

function isNavigableScriptUrlAttr(tag: HtmlStartTag, attrName: string): boolean {
  return (
    (attrName === 'href' && (tag.name === 'a' || tag.name === 'area')) ||
    (attrName === 'xlink:href' && tag.name === 'a') ||
    (attrName === 'src' &&
      ((tag.name === 'iframe' && !iframeSandboxBlocksScripts(tag.attrs)) ||
        tag.name === 'frame' ||
        tag.name === 'embed')) ||
    (attrName === 'action' && tag.name === 'form') ||
    (attrName === 'formaction' && (tag.name === 'button' || tag.name === 'input')) ||
    (attrName === 'data' && tag.name === 'object')
  )
}

/**
 * `nonce` sits in a JS code token (BH73 `jsCodeCarriesNonce`) of a closed inline executable `<script>`, `on<event>=`,
 * navigable `javascript:` URL, or unsandboxed `<iframe srcdoc>` of a real start tag (`scanHtmlStartTags`).
 */
export function hasNonceInExecutableMarkupContext(body: string, nonce: string): boolean {
  if (!body || !nonce) return false
  const slice = body.slice(0, 256 * 1024)
  if (!slice.includes(nonce)) return false
  const lowerNonce = asciiLower(nonce)
  for (const tag of scanHtmlStartTags(slice)) {
    if (isExecutableInlineScript(tag) && jsCodeCarriesNonce(asciiLower(tag.body), lowerNonce))
      return true
    for (const [attrName, rawVal] of tag.attrs) {
      const attrVal = rawVal.trim()
      if (!asciiLower(attrVal).includes(lowerNonce)) continue
      const decoded = decodeHtmlAndNumericEntities(attrVal)
      if (/^on[a-z]{2,32}$/.test(attrName) && jsCodeCarriesNonce(asciiLower(decoded), lowerNonce))
        return true
      if (isNavigableScriptUrlAttr(tag, attrName) && scriptUrlCarriesNonce(decoded, nonce))
        return true
      if (
        tag.name === 'iframe' &&
        attrName === 'srcdoc' &&
        !iframeSandboxBlocksScripts(tag.attrs) &&
        hasNonceInExecutableMarkupContext(decoded, nonce)
      )
        return true
    }
  }
  return false
}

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
