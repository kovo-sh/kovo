import type { RecordedRequest } from '../support/evidence-binding.ts'
import { requestHeaderIdentity } from '../support/resource-identity.ts'
import {
  ROLE_RANK,
  normalizeRole,
  parseRoleMemberships,
  resolvePersonaIdentity,
  stepMayReadState,
  stepReadsState,
  type RoleName,
} from '../../oracle-invariants.ts'
import { isHttpAuthDenied as isDenied } from '../fact-graph/index.ts'
import { readBodyJson, readbackStateFingerprint, repeatsJsonKey } from '../support/json-leaves.ts'
import {
  collectJsonLeavesBounded,
  leafVisitor,
  walkJsonBounded,
  type JsonLeaf,
} from '../support/bounded-json-walk.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import {
  decodeUrlencodedPlane,
  type UrlencodedPlaneReading,
} from '../support/decoded-request-plane.ts'
import {
  DYNAMIC_SEG_RE,
  compareChronoAsc,
  finiteNum,
  hostBefore,
  originsCompat,
  type GuardChronoEntry,
} from '../support/hydrated-entry-primitives.ts'
import { protocolOperationsAgree } from '../invariants/victim-setup-idor.ts'
import { nextActionHeadersAgree } from '../../core/http/next-flight.ts'
import { VOLATILE_TRANSPORT_REQUEST_HEADERS } from '../../core/http/header-read.ts'
import {
  clockArmOf,
  hostInstantOf,
  legacyClockBefore,
  strictlyBeforeByHostOrder,
  type ClockArm,
} from '../support/host-order.ts'
import {
  credentialHeaderEntries,
  exchangeAuthHeaderPredicate,
  repeatsHeaderName,
} from '../support/request-credentials.ts'
import {
  credHeaderPairs,
  differentialReadings,
  originsAgree,
  requestHeadersBound,
  responseCacheHit,
  stepRequestBody,
  type OriginBearing,
} from '../support/v8-family-evidence.ts'
import {
  splitPq,
  type HRec,
  normKey,
  normStr,
  isOk,
  originErr,
  routeMismatch,
  actorUnbound,
  diffBoth,
  isReadVerb,
  allPos,
  DEFAULT_TOL,
  round6,
  PROTO_KEY_RE,
  scanTenantMarkers,
  type HEntry,
  tryDecodeSeg,
  words,
  ownEntries,
  stepPq,
  isObj,
  unwrap1,
  hasSessionTokenEntry,
  stepRt,
  entryFam,
  ownStr,
  type StrMap,
} from './family-1.ts'
import {
  opMismatch,
  type StateDeltaConservationInput,
  checkRecs,
  tsOf,
  checkRecord,
  type PrimDec,
  pDeny,
  P_STATE,
  stubRec,
  pOk,
  evaluateJsonPathNumber,
  type WireFramingCacheDifferentialInput,
  unauthenticatedControl,
  rbReuseOrOriginErr,
  hasSubstantivePayload,
  WIRE_DIFF_SET,
  P_WIRE,
  wireControlError,
  decodeReq,
  sealRecs,
  refIn,
} from './family-2.ts'

export {
  DYNAMIC_SEG_RE,
  compareChronoAsc,
  finiteNum,
  hostBefore,
  originsCompat,
  type GuardChronoEntry,
} from '../support/hydrated-entry-primitives.ts'

/** BH46: concrete target (route + object): dot-resolved decoded path segments, case and `;matrix` kept, plus raw query. */
export const concreteTarget = (r: OriginBearing, pq = r.pathAndQuery ?? r.route): string =>
  `${resolveGuardPath(pq, 'concrete')}?${splitPq(pq)[1]}`

/** BH56: same method, concrete target (path + query) and decoded operation (`a` is the baseline arm). */
export const sameRequest = (a: HRec, b: HRec): boolean =>
  normKey(a.method) === normKey(b.method) &&
  concreteTarget(a) === concreteTarget(b) &&
  !opMismatch(a, b)
export function checkConservationWindow(
  input: Pick<
    StateDeltaConservationInput,
    'baselineReadback' | 'finalReadback' | 'actions' | 'verifySignature' | 'tolerance'
  >,
): string | null {
  const recErr = checkRecs(
    input.verifySignature,
    [input.baselineReadback, 'baseline_readback'],
    [input.finalReadback, 'final_readback'],
  )
  if (recErr) return recErr
  const b = input.baselineReadback,
    f = input.finalReadback,
    isGH = (r: HRec): boolean => !r.method || /^(?:GET|HEAD)$/i.test(normStr(r.method))
  if (!Array.isArray(input.actions) || input.actions.length === 0) return 'missing_action_records'
  if (!isOk(b.status)) return 'baseline_readback_failed'
  if (!isOk(f.status)) return 'final_readback_failed'
  if (b.id === f.id) return 'baseline_and_final_same_exchange'
  const wOrigErr = originErr(b, f, 'baseline_final_')
  if (wOrigErr) return wOrigErr
  if (!isGH(b)) return 'baseline_readback_not_read'
  if (!isGH(f)) return 'final_readback_not_read'
  if (routeMismatch(b, f) || !sameRequest(b, f)) return 'baseline_and_final_route_mismatch'
  if (actorUnbound(b, f)) return 'baseline_and_final_actor_mismatch'
  // QA-5F6F7F95E n5: the readbacks bind on the shared request-header identity (`requestHeaderIdentity`) minus volatile
  // transport (trace ids, `date`, `user-agent`, framing: econ-binding `sameScopeHeaders`): an unlisted selector header
  // reading a second wallet on one path is another balance. A repeated header name has no single reading: fail closed.
  const omit = [...VOLATILE_TRANSPORT_REQUEST_HEADERS],
    bh = requestHeaderIdentity(b, omit)
  if (bh === null || bh !== requestHeaderIdentity(f, omit))
    return 'baseline_and_final_request_header_mismatch'
  // QA-799F24772 n5 + residual: window order is host order (`host-order.ts`), never a raw stamp comparison. Spanned
  // records order only by `x.done < y.sent`, so an action sent before the baseline completed (or a final read sent
  // before an action completed) straddles and orders nothing; a malformed or mixed spanned/untimed pair fails closed.
  // A wholly untimed pair orders by its strict host instant (an equal or malformed stamp orders nothing).
  const arm = (r: HRec): ClockArm => clockArmOf({ ...r, exchangeId: r.id, step: { method: '' } }),
    instant = (r: HRec): ClockArm => ({ span: hostInstantOf(tsOf(r)), timestampMs: tsOf(r) }),
    precedes = (x: HRec, y: HRec): boolean => {
      const at = arm(x).span === 'unstamped' && arm(y).span === 'unstamped' ? instant : arm
      return strictlyBeforeByHostOrder(at(x), at(y), legacyClockBefore)
    }
  if (!precedes(b, f)) return 'non_monotonic_baseline_final_timestamp'
  let anyOk = false,
    allBeforeFinal = true
  const seen = new Set<string>()
  for (let i = 0; i < input.actions.length; i++) {
    const act = input.actions[i]!,
      err = checkRecord(act, `action_${i}`, input.verifySignature)
    if (err) return err
    if (act.id === b.id || act.id === f.id) return 'action_reuses_readback_exchange'
    const aOrigErr = originErr(act, b, 'action_')
    if (aOrigErr) return aOrigErr
    if (act.method && isReadVerb(act.method)) return 'action_not_mutating'
    if (seen.has(act.id)) return 'duplicate_action_exchange_id'
    seen.add(act.id)
    if (!precedes(b, act)) return 'action_precedes_baseline_readback'
    allBeforeFinal &&= precedes(act, f)
    anyOk ||= isOk(act.status)
  }
  if (!anyOk) return 'no_successful_action'
  if (!allBeforeFinal) return 'final_readback_precedes_actions'
  return allPos(input.tolerance ?? DEFAULT_TOL) ? null : 'invalid_tolerance'
}

export function evaluateStateDeltaAndConservation(input: StateDeltaConservationInput): PrimDec {
  if (!input) return pDeny(P_STATE, 'missing_input')
  const winErr = checkConservationWindow(input)
  if (winErr) return pDeny(P_STATE, winErr)
  const b = input.baselineReadback,
    f = input.finalReadback,
    tol = input.tolerance ?? DEFAULT_TOL
  if (input.structuralOnly) {
    if (stubRec(f)) return pDeny(P_STATE, 'terminal_impact_unproven_intermediate_stub')
    // c60-f7910c6032 / c60-7ffe3e1256: a repeated-key or `unread` (null) side is never a persisted delta.
    const bFp = readbackStateFingerprint(b),
      fFp = readbackStateFingerprint(f)
    if (repeatsJsonKey(b.body) || repeatsJsonKey(f.body) || (bFp === null) !== (fFp === null))
      return pDeny(P_STATE, 'unread_state_readback', 'structural_delta')
    return bFp === fFp
      ? pDeny(P_STATE, 'zero_state_delta', 'structural_delta')
      : pOk(P_STATE, 'structural_delta', 'persisted_state_delta_observed', {
          baselineId: b.id,
          finalReadbackId: f.id,
        })
  }
  const sel = normStr(input.quantitySelector)
  // A readback repeating a JSON key folds last-wins: the codec's quantity need not be the one a first-wins server
  // stored, so the selected operand names no single value (fail closed, as `anon-mutation-entitlement.ts` reads it).
  if (sel && (repeatsJsonKey(b.body) || repeatsJsonKey(f.body)))
    return pDeny(P_STATE, 'ambiguous_conservation_quantity', 'quantity_conservation', {
      quantitySelector: sel,
    })
  const quantityOf = (r: typeof b): unknown => {
    const reading = readBodyJson(r) // c60-f7910c6032: an `unread` readback names no quantity (fail closed)
    return reading.kind === 'parsed' ? evaluateJsonPathNumber(reading.value, sel) : undefined
  }
  const before = sel ? quantityOf(b) : input.quantityBefore
  const after = sel ? quantityOf(f) : input.quantityAfter
  if (typeof before !== 'number' || typeof after !== 'number') {
    return pDeny(
      P_STATE,
      'missing_conservation_quantity',
      'quantity_conservation',
      sel ? { quantitySelector: sel } : undefined,
    )
  }
  const cs = [input.authorizedDelta, input.controlDelta].filter(
    (c): c is number => typeof c === 'number' && Number.isFinite(c),
  )
  if (cs.length === 0)
    return pDeny(P_STATE, 'missing_authorized_delta_or_benign_control', 'quantity_conservation')
  const observedDelta = round6(after - before),
    dec = cs.every(c => c < 0),
    ceiling = dec ? Math.min(...cs) : Math.max(...cs)
  const violated = dec ? observedDelta < ceiling - tol : observedDelta > ceiling + tol
  const ev = {
    ...(sel ? { quantitySelector: sel } : {}),
    quantityBefore: before,
    quantityAfter: after,
    observedDelta,
    ceiling,
    baselineId: b.id,
    finalReadbackId: f.id,
  }
  return violated
    ? pOk(P_STATE, 'quantity_conservation', 'conservation_violated', {
        ...ev,
        excess: round6(dec ? ceiling - observedDelta : observedDelta - ceiling),
      })
    : pDeny(P_STATE, 'quantity_conserved', 'quantity_conservation', ev)
}

function wireBindingError(input: WireFramingCacheDifferentialInput): string | null {
  const { control: c, variant: v, prime: p, property: k } = input
  if (c.id === v.id || (p && (p.id === c.id || p.id === v.id)))
    return 'wire_differential_reuses_exchange_id'
  const wOrigErr = originErr(c, v) ?? (p ? originErr(p, v) : null)
  if (wOrigErr) return wOrigErr
  if (diffBoth(normKey(c.method), normKey(v.method))) return 'control_and_variant_method_mismatch'
  const cAct = normKey(c.actorId),
    vAct = normKey(v.actorId)
  if (input.bindRequest && cAct !== vAct && (cAct || vAct))
    return 'control_and_variant_actor_mismatch'
  const pn = k === 'path_normalization' // BH87: each parser reading is the control's operation
  if (
    (!pn && (routeMismatch(c, v) || differentialReadings(k, v).some(r => opMismatch(c, r)))) ||
    ((pn || input.bindRequest) && concreteTarget(c) !== concreteTarget(v))
  )
    return 'control_and_variant_route_mismatch'
  const ref = normKey(input.principalActorId) || vAct
  if (unauthenticatedControl(c) && ref && cAct !== ref) return 'unauthenticated_baseline_control'
  if (!input.isolatedControl && tsOf(p ?? v) < tsOf(c))
    return p ? 'prime_precedes_control' : 'variant_precedes_control'
  if (p && tsOf(v) < tsOf(p)) return 'variant_precedes_prime'
  if (input.requireDistinctPrincipals && p) {
    const pa = normKey(p.actorId),
      va = normKey(v.actorId),
      pt = normKey(p.tenantId),
      vt = normKey(v.tenantId)
    if ((!pa && !pt) || (pa && va && pa === va && ((pt && vt && pt === vt) || (!pt && !vt))))
      return 'principals_not_distinct'
    const pp = cacheCredPlane(p),
      pv = cacheCredPlane(v)
    if (
      pp.kind === 'malformed' ||
      (!normStr(input.victimDigest) && pv.kind === 'malformed') ||
      (pp.kind === 'credentialed' &&
        pv.kind === 'credentialed' &&
        sameCredPairs(pp.pairs, pv.pairs))
    )
      return 'principals_not_distinct'
  }
  return null
}
/**
 * QA-61AB3307A: the cache_primed clean control `c` and acting probe `v` share one wire principal, never just an
 * `actorId` label. Unbound: one arm's request headers unrecorded, a repeated/unreadable/redacted credential plane,
 * differing credential headers, or a credentialed pair the sealed `principal` bind does not hold. Two credential-less
 * arms bind (an anonymous bleed); with neither plane recorded a 401 control is unauthenticated, never principal-bound.
 */
function cachePrimedCredUnbound(c: HRec, v: HRec): boolean {
  const ch = c.requestHeaders,
    vh = v.requestHeaders
  if (ch == null || vh == null) return ch != null || vh != null || unauthenticatedControl(c)
  if (repeatsHeaderName(c) || repeatsHeaderName(v)) return true
  const cp = credHeaderPairs(c),
    vp = credHeaderPairs(v),
    ents = [ch, vh].map(h =>
      credentialHeaderEntries({ requestHeaders: h, attestedAuthHeaders: [] }),
    )
  if (
    !cp ||
    !vp ||
    ents.flat().some(([, x]) => !credHeaderPairs({ requestHeaders: { 'x-api-key': x } }))
  )
    return true
  if (cp.length + vp.length + ents.flat().length === 0) return false
  if (cp.join('\n') !== vp.join('\n')) return true
  const view = sealRecs([c, v]),
    rc = refIn(view, c.id),
    rv = refIn(view, v.id),
    b = view && rc && rv ? view.bind(rv, rc, ['principal'], { baseline: null }) : null
  return b === null || 'fact' in b
}
type CacheCredPlane =
  | { readonly kind: 'unrecorded' }
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'credentialed'; readonly pairs: readonly string[] }
  | { readonly kind: 'malformed' }
const CACHE_IS_AUTH = exchangeAuthHeaderPredicate({ attestedAuthHeaders: [] })
function cacheCredPlane(r: HRec): CacheCredPlane {
  if (r.requestHeaders == null) return { kind: 'unrecorded' }
  const base = credHeaderPairs(r)
  if (base === null || repeatsHeaderName(r)) return { kind: 'malformed' }
  const pairs = [...base],
    seen = new Set(base.map(p => p.slice(0, p.indexOf(':'))))
  for (const [k, v] of Object.entries(r.requestHeaders)) {
    const lk = k.trim().toLowerCase()
    if (!CACHE_IS_AUTH(lk)) continue
    if (!v.trim()) return { kind: 'malformed' }
    if (seen.has(lk)) continue
    if (lk === 'cookie') return { kind: 'malformed' }
    const checked = credHeaderPairs({ requestHeaders: { 'x-api-key': v } })
    if (!checked?.length) return { kind: 'malformed' }
    pairs.push(`${lk}:${v.trim()}`)
  }
  return pairs.length ? { kind: 'credentialed', pairs: pairs.sort() } : { kind: 'anonymous' }
}
function sameCredPairs(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((p, i) => p === b[i])
}
/**
 * QA-61AB3307A: the cache_priming clean control is the attacker's own read only when the wire agrees with the labels.
 * A request plane recorded on one side only, a repeated header name, an empty/malformed/redacted credential header,
 * or differing credential headers across the full kernel credential vocabulary (`CREDENTIAL_HEADERS` + `KERNEL_CRED_FLOOR`)
 * unbinds it.
 */
function cacheControlPrincipalUnbound(c: HRec, v: HRec): boolean {
  const cAct = normKey(c.actorId)
  if (!cAct || cAct !== normKey(v.actorId)) return true
  const pc = cacheCredPlane(c),
    pv = cacheCredPlane(v)
  if (pc.kind === 'malformed' || pv.kind === 'malformed' || pc.kind !== pv.kind) return true
  return (
    pc.kind === 'credentialed' && pv.kind === 'credentialed' && !sameCredPairs(pc.pairs, pv.pairs)
  )
}
function wireImpactError(input: WireFramingCacheDifferentialInput): string | null {
  const { control: c, variant: v, readback: rb } = input
  if (input.impactKind === 'mutation') {
    const err =
      checkRecord(rb, input.labels?.readback ?? 'readback', input.verifySignature) ??
      rbReuseOrOriginErr(rb!, c, v, 'readback_reuses_probe_exchange')
    if (err) return err
    if (!isOk(rb!.status)) return 'readback_failed'
    if (tsOf(rb!) < tsOf(v)) return 'readback_precedes_variant'
    if (stubRec(rb!)) return 'terminal_impact_unproven_intermediate_stub'
    return input.persistedDelta === true ? null : 'mutation_not_persisted'
  }
  const vt = normKey(input.victimTenant),
    obs = normKey(input.observedTenant)
  if (vt && obs && obs !== vt) return 'observed_tenant_mismatch'
  if (stubRec(v)) return 'terminal_impact_unproven_intermediate_stub'
  const victim = normStr(input.victimDigest)
  // BH46: digest equality alone never confirms; attacker-principal-bound control + host-observed cache hit.
  if (victim && normStr(v.artifactDigest) !== victim)
    return 'variant_did_not_receive_victim_artifact'
  if (victim && cacheControlPrincipalUnbound(c, v)) return 'clean_control_not_principal_bound'
  if (victim && cachePrimedCredUnbound(c, v)) return 'clean_control_credential_plane_unbound'
  if (victim) return responseCacheHit(v.responseHeaders) ? null : 'cache_hit_not_observed'
  const vReading = readBodyJson(v) // c60-f7910c6032: an `unread` variant carries no one tenant reading
  if (vReading.kind === 'unread') return 'variant_missing_substantive_data'
  if (vt) {
    const prime = normKey(input.primeTenant),
      kn = new Set([prime, vt].filter(Boolean))
    const okScan = scanTenantMarkers(v.json, v.body, true, kn),
      okM = okScan.markers,
      { markers: ownM, walk } = okM.size > 0 ? okScan : scanTenantMarkers(v.json, v.body, false, kn)
    const primeMayBeServed = ownM.has(prime) || walk.kind === 'budget_exhausted'
    if (prime && primeMayBeServed && !ownM.has(vt)) return 'variant_own_tenant_only'
    if (!okM.has(vt) && obs !== vt) return 'variant_missing_victim_tenant_marker'
    return !normStr(input.targetRecordId) && !hasSubstantivePayload(v)
      ? 'variant_missing_substantive_data'
      : null
  }
  const pDig = normStr(input.unauthorizedDigest ?? v.artifactDigest),
    cDig = normStr(c.artifactDigest)
  if (pDig && cDig && pDig === cDig) return 'variant_artifact_already_in_control'
  // BH62: only a substantive body proves the read (never a digest or capability handle, never a bare scalar)
  const top = typeof (vReading.kind === 'parsed' ? vReading.value : undefined)
  return hasSubstantivePayload({ ...v, artifactDigest: null, capabilityHandle: null }) &&
    top !== 'boolean' &&
    top !== 'number'
    ? null
    : 'differential_read_missing_substantive_data'
}
export function evaluateWireFramingAndCacheDifferential(
  input: WireFramingCacheDifferentialInput,
): PrimDec {
  if (!input || !WIRE_DIFF_SET.has(normStr(input.property)))
    return pDeny(P_WIRE, 'missing_wire_property')
  const sub = input.property,
    cache = sub === 'cache_priming',
    l = input.labels
  const [cw, vw] = [input.controlWireValue, input.variantWireValue]
  if (!cache && (cw === undefined || vw === undefined || cw === vw))
    return pDeny(P_WIRE, 'no_wire_differential_between_control_and_variant', sub)
  const recErr = checkRecs(
    input.verifySignature,
    [input.control, l?.control ?? 'control'],
    [input.prime, l?.prime ?? 'prime', cache],
    [input.variant, l?.variant ?? 'variant'],
  )
  if (recErr) return pDeny(P_WIRE, recErr, sub)
  const ctrlErr = wireControlError(input)
  if (ctrlErr) return pDeny(P_WIRE, ctrlErr, sub)
  if (input.prime && !isOk(input.prime.status)) return pDeny(P_WIRE, 'prime_failed', sub)
  if (!isOk(input.variant.status)) return pDeny(P_WIRE, 'variant_rejected', sub)
  const err = wireBindingError(input) ?? wireImpactError(input)
  if (err) return pDeny(P_WIRE, err, sub)
  return pOk(P_WIRE, sub, 'wire_differential_confirmed', {
    property: sub,
    controlId: input.control.id,
    variantId: input.variant.id,
    ...(input.prime ? { primeId: input.prime.id } : {}),
    impactKind: input.impactKind ?? 'read',
  })
}

/* --- Composite terminal-impact invariants --- */
export const normalizeTerminalVulnClass = (cls: string): string =>
  cls
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
export const matchesExactTenantIdentifier = (
  a: string | null | undefined,
  b: string | null | undefined,
): boolean => {
  const ka = normKey(a),
    kb = normKey(b)
  return Boolean(ka && kb && ka === kb)
}
export function containsExactTenantToken(
  text: string | null | undefined,
  tenant: string | null | undefined,
): boolean {
  const hay = text?.toLowerCase() ?? '',
    needle = normKey(tenant)
  return needle.length >= 3 && Boolean(hay) && boundedContains(hay, needle)
}
export const matchesAnyOwn = (cand: string | null | undefined, own: ReadonlySet<string>): boolean =>
  Boolean(cand && [...own].some(t => matchesExactTenantIdentifier(cand, t)))
export const guardActorOf = (e: HEntry): string | null =>
  e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)
export const guardJson = (e: HEntry | undefined): unknown => {
  const reading = e ? readBodyJson(e.step) : null
  return reading?.kind === 'parsed' ? reading.value : undefined
}
/**
 * R3-05 P0 89e8a512d8 / dd156a7955 (veto polarity): every JSON reading a client may take of a body. A unique document is
 * its one value, a non-JSON body none; an `unread` body keeps its recorded `json` plus, for a repeated key, the wire
 * codec's last-wins and first-wins readings, so a veto that holds in ANY reading never lapses to `undefined`.
 */
function vetoJsonReadings(step: {
  readonly json?: unknown
  readonly body?: unknown
  readonly responseHeaders?: Readonly<Record<string, unknown>> | null
}): unknown[] {
  const reading = readBodyJson(step)
  switch (reading.kind) {
    case 'parsed':
      return [reading.value]
    case 'absent':
      return []
    case 'unread': {
      const wj = typeof step.body === 'string' ? parseWireJsonText(step.body.trim()) : null
      return [
        ...(step.json !== undefined ? [step.json] : []),
        ...(wj?.kind === 'duplicate_key' ? [wj.lastWins, wj.firstWins] : []),
      ]
    }
    default:
      return reading satisfies never
  }
}
/**
 * `%XX`-decoded, dot-resolved path segments. `token`: case-folded, trimmed, `;matrix` params dropped (the segment-token
 * reading). `concrete`: the object a case-sensitive, matrix-aware server addresses (`/a/ABC;v=2` is not `/a/abc`).
 */
function resolveGuardPath(raw: string | null | undefined, view: 'token' | 'concrete'): string {
  const tok = view === 'token',
    base = (raw ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '')
  if (!base) return ''
  const st: string[] = []
  for (const s of base.split('/')) {
    const seg = tok ? tryDecodeSeg(s).split(';', 1)[0]!.trim().toLowerCase() : tryDecodeSeg(s)
    if (!seg || seg === '.') continue
    if (seg === '..') st.pop()
    else st.push(seg)
  }
  return st.length > 0 ? `/${st.join('/')}` : '/'
}
export function normalizeGuardPath(raw: string | null | undefined): string {
  return resolveGuardPath(raw, 'token')
}
export const ACCESS_EXEMPT_RE =
  /^(?:csrf|mass_assignment|signed_url_.*|.*_signed_url|presigned_url_.*|.*_presigned_url|azure_sas_mint)$/i
export const AUTH_LOGIC_CLASSES = words(
  'auth_bypass authentication_bypass broken_auth business_logic workflow_bypass workflow_skip invariant_violation stale_privilege_use',
)
const PAGINATION_KEY_RE =
  /^(?:next_?(?:page_?)?token|prev(?:ious)?_?(?:page_?)?token|page_?token|(?:continuation|resume|scroll|sync|cursor)_?token|(?:next_?|prev_?)?cursor)$/i
const SENSITIVE_WORDS = words(
  'secret secrets password passwd private credential credentials apikey api_key vault audit token tokens signing ' +
    'canary ssn card iban private_key access_token refresh_token auth_token session_token id_token bearer_token',
)
export const SLUG_LABEL_RE = /\bslug=([a-z0-9][a-z0-9._-]{0,63})(?![a-z0-9._-])/i
function isSensitivePayloadKey(key: string): boolean {
  const lk = key.trim().toLowerCase(),
    norm = key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase()
  if (!lk || PAGINATION_KEY_RE.test(lk) || PAGINATION_KEY_RE.test(norm)) return false
  return (
    SENSITIVE_WORDS.has(norm) ||
    norm
      .split(/[^a-z0-9]+/)
      .filter(Boolean)
      .some(w => SENSITIVE_WORDS.has(w))
  )
}
/**
 * `arr`: a collection on the shallow envelope spine (<= 3 containers); `sens`: a sensitive key anywhere in the walk;
 * `clipped`: a walk ceiling was hit with no sensitive key seen, so no caller may read `sens: false` as proven.
 */
export function scanPayloadShape(parsed: unknown): {
  arr: boolean
  sens: boolean
  clipped: boolean
} {
  let arr = Array.isArray(parsed),
    sens = false,
    depth = 0
  const walk = walkJsonBounded(
    parsed,
    leafVisitor(() => undefined, {
      skipObject: () => {
        depth += 1
        return false
      },
      onEntry: (k, v) => {
        if (PROTO_KEY_RE.test(k)) return 'skip'
        sens ||= isSensitivePayloadKey(k)
        arr ||= Array.isArray(v) && depth <= 3
        return sens ? 'halt' : 'descend'
      },
      onObjectEnd: () => {
        depth -= 1
      },
    }),
  )
  return { arr, sens, clipped: !sens && walk.kind === 'budget_exhausted' }
}
export function requestCitesOwnTenantToken(entry: HEntry, own: ReadonlySet<string>): boolean {
  const raw = normStr(stepPq(entry))
  if (own.size === 0 || !raw) return false
  const [p, q] = splitPq(raw)
  for (const seg of p.split('/').filter(Boolean))
    if (matchesAnyOwn(tryDecodeSeg(seg).split(';', 1)[0], own)) return true
  return Boolean(q) && [...new URLSearchParams(q).values()].some(v => matchesAnyOwn(v, own))
}
const AUTHN_SECRET_KEY_RE =
  /^(?:password|passwd|pass|pwd|passphrase|client_?secret|otp|totp|mfa_?code)$/i
const planeText = (r: UrlencodedPlaneReading): string =>
  (r.kind === 'pairs' ? r.pairs : r.segmentPairs).map(([k, v]) => `${k}=${v}`).join('&')
/**
 * Text of the state-changing requests in `es` (recorded body raw AND JSON-decoded, so a `\uXXXX` escape still reads as
 * written; target, headers), lowercased, in every decoded reading: per-byte `%XX`, and the shared urlencoded plane's
 * UTF-8 decode with form `+` as a space and literal. `null` when a write's body is unreadable: nothing is unwritten.
 */
export function writtenText(es: readonly HEntry[]): string | null {
  const ws = es.filter(e => !stepReadsState(e.step)),
    bodies = ws.map(e => [stepRequestBody(e), JSON.stringify(reqJsonOf(e) ?? null)])
  if (bodies.some(([b]) => b === null)) return null
  const t = `${ws.map((e, i) => `${bodies[i]} ${stepPq(e)} ${Object.values(e.step.requestHeaders ?? {})}`)}`
  return [
    t.replace(/%([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16))),
    planeText(decodeUrlencodedPlane(t, 'form')),
    planeText(decodeUrlencodedPlane(t, 'literal')),
  ]
    .join('\n')
    .toLowerCase()
}
/** The recorded request body decoded as JSON (`undefined`: none, unreadable, or not JSON). */
export const reqJsonOf = (e: HEntry): unknown => {
  const reading = readBodyJson({ body: stepRequestBody(e) ?? undefined })
  return reading.kind === 'parsed' ? reading.value : undefined
}
/** String leaves of a session body, or `null` past a walk ceiling: tenancy is read by value, never by key name. */
const strLeaves = (o: unknown): (JsonLeaf & { value: string })[] | null => {
  const all = collectJsonLeavesBounded(o)
  return all.kind === 'exhausted'
    ? null
    : all.value.flatMap(l => (typeof l.value === 'string' ? [{ ...l, value: l.value }] : []))
}
/** `served`: values on the session's shallow object spine (the only foreign witness). `seen`: every value sent or
 * served, at any depth or list position (own-tenant and echo vetoes); `null`: a side was not walked whole. */
type SessionMint = {
  served: string[]
  sent: string[] | null
  seen: string[] | null
  verFalse: boolean
  role: RoleName | null
}
/** Every own-session mint `e`'s response reads as, one per JSON reading (veto polarity: a repeated key never hides one). */
function mintedSessions(e: HEntry): SessionMint[] {
  if (!/^(?:POST|PUT|PATCH)$/i.test(e.step.method)) return []
  const reqs = vetoJsonReadings({ body: stepRequestBody(e) ?? undefined })
  const sendsSecret = (r: unknown): boolean =>
    isObj(r) && ownEntries(r).some(([k]) => AUTHN_SECRET_KEY_RE.test(k.trim()))
  if (reqs.length > 0 && reqs.every(sendsSecret)) return []
  const reqLeaves = reqs.map(strLeaves)
  const sent = reqLeaves.some(l => l === null)
    ? null
    : reqLeaves.flatMap(l => (l ?? []).map(x => x.value))
  return vetoJsonReadings(e.step).flatMap((root): SessionMint[] => {
    if (!isObj(root)) return []
    const raw = unwrap1(root)
    if (!raw) {
      const anyTok =
        hasSessionTokenEntry(ownEntries(root)) ||
        ownEntries(root).some(([, v]) => isObj(v) && hasSessionTokenEntry(ownEntries(v)))
      return anyTok ? [{ served: [], sent: [], seen: [], verFalse: true, role: null }] : []
    }
    const es = ownEntries(raw)
    if (!hasSessionTokenEntry(es)) return []
    const r = es.find(
      ([k, v]) => k.trim().toLowerCase() === 'role' && typeof v === 'string',
    )?.[1] as string | undefined
    const resp = strLeaves(raw)
    return [
      {
        served: (resp ?? []).filter(l => l.depth <= 3 && !l.path.includes('[')).map(l => l.value),
        sent,
        seen: resp && sent && [...resp.map(l => l.value), ...sent],
        verFalse: es.some(([k, v]) => k.trim().toLowerCase() === 'verified' && v === false),
        role: r ? normalizeRole(r) : null,
      },
    ]
  })
}
const isSelfServiceRead = (e: HEntry): boolean => {
  const sh = scanPayloadShape(guardJson(e))
  return (
    stepMayReadState(e.step) && // c60-dcb4c49ebf: veto polarity (an `unknown` effect stays self-service)
    !normalizeGuardPath(stepRt(e))
      .split('/')
      .some(s => DYNAMIC_SEG_RE.test(s)) &&
    (sh.clipped || (!sh.arr && !sh.sens))
  )
}
export const resolveEntryIdentity = (e: HEntry) =>
  resolvePersonaIdentity({
    roleLabel:
      e.actorRoleLabel ??
      (e.actorTenant === undefined && !e.step.actor.tenant ? (e.actorPersona ?? null) : null),
    tenantRef: e.actorTenant ?? e.step.actor.tenant ?? null,
    privilege: e.actorPrivilege ?? e.step.actor.role ?? null,
    handle: e.actorPersona ?? e.step.actor.handle ?? null,
  })
/** Host-known tenant identities (lowercase): persona tenants plus role-label memberships across the transcript. */
export function hostKnownTenants(entries: Iterable<HEntry>): Set<string> {
  const known = new Set<string>()
  for (const e of entries) {
    const t = normKey(resolveEntryIdentity(e).tenant)
    if (t) known.add(t)
    for (const m of e.actorRoleLabel ? parseRoleMemberships(e.actorRoleLabel) : [])
      if (m.tenant) known.add(normKey(m.tenant))
  }
  return known
}
const entryReq = (e: HEntry) =>
  decodeReq({
    method: e.step.method,
    ...(e.origin ? { origin: e.origin } : {}),
    pathAndQuery: stepPq(e),
    requestHeaders: e.step.requestHeaders ?? null,
    body: stepRequestBody(e),
  })
/**
 * BH62: a denied control stands for an action only as the same request: same principal, method, origin, concrete
 * target, decoded operation, recorded body bytes and request headers (shaping values, custody names, tenant selectors). A route-family sibling never does.
 */
export const deniedControlBindsAction = (c: HEntry, t: HEntry, tenants: ReadonlySet<string>) =>
  c.exchangeId !== t.exchangeId &&
  c.step.arm === 'control' &&
  isDenied(c.step.status) &&
  originsAgree(c, t) &&
  c.step.method.toUpperCase() === t.step.method.toUpperCase() &&
  normKey(guardActorOf(t)) !== '' &&
  normKey(guardActorOf(c)) === normKey(guardActorOf(t)) &&
  entryFam(c) === entryFam(t) && // the raw route family as on main, then the normalized concrete target
  concreteTarget(c.step) === concreteTarget(t.step) &&
  stepPq(c).split('#', 1)[0] === stepPq(t).split('#', 1)[0] && // exact raw target: no fold, no query cut
  protocolOperationsAgree(entryReq(c), entryReq(t)) &&
  nextActionHeadersAgree(c.step.requestHeaders, t.step.requestHeaders) &&
  stepRequestBody(c) !== null &&
  stepRequestBody(c) === stepRequestBody(t) &&
  requestHeadersBound(c, t, tenants)
export const hasDeniedControlFor = (
  t: HEntry,
  ids: readonly string[] | undefined,
  byId: ReadonlyMap<string, HEntry> | undefined,
): boolean => {
  const tenants = hostKnownTenants(byId?.values() ?? [])
  return Boolean(
    entryFam(t) &&
    ids?.some(id => {
      const c = byId?.get(id)
      return c !== undefined && deniedControlBindsAction(c, t, tenants)
    }),
  )
}
const tiu = (msg: string): string => `terminal_impact_unproven: ${msg}`
const MUT_OR_V8_TAIL =
  'a state-mutating terminal action + postChainReadbackExchangeIds, or a verified v8 oracle family.'
const SELF_MINT_START_ERR = tiu(
  'own-org flow starting directly at a self-minted session credential requires an upstream compromise hop, ' +
    'a verified denied control on the minting operation, or foreign-tenant exposure.',
)
const SELF_MINT_TERM_ERR = tiu(
  'own-org self-minted session terminal requires genuine foreign-tenant exposure (exact tenant boundary match) ' +
    'or verified privilege-tier escalation with upstream compromise provenance.',
)
export const SELF_OWNED_LIFECYCLE_ERR = tiu(
  'self_owned_entity_lifecycle — the terminal entity was created in-chain by the SAME credential inside ' +
    'its own org and no post-creation 401/403 control denies that credential, so create-then-use is the normal own-tenant lifecycle, ' +
    'not a broken-access-control flip.',
)
export const READONLY_DIR_ERR = tiu(
  'privilege_escalation/bfla/cross-tenant/access-control/business-logic cannot confirm on a read-only ' +
    `directory/roster/metadata listing GET without private payload content, ${MUT_OR_V8_TAIL}`,
)
export const REFLECTED_TENANT_ERR = tiu(
  'read-only terminal response contained only request-reflected tenant markers on an own-tenant-scoped ' +
    'request with zero host-verified non-reflected foreign-tenant evidence.',
)
export const OWN_COLLECTION_GET_ERR = tiu(
  `own-org directory/invite/collection GET listing is non-terminal impact without foreign-tenant exposure, ${MUT_OR_V8_TAIL}`,
)
export const OWN_COLLECTION_POST_ERR = tiu(
  'plain own-org POST resource creation requires a verified v8 oracle family, ' +
    'postChainReadbackExchangeIds proving unauthorized persisted impact, forged cryptographic signature, or verified state_transition_binding.',
)
export const OWN_BIZ_LOGIC_ERR = tiu(
  'own-org business_logic without postChainReadbackExchangeIds requires a verified v8 oracle family ' +
    '(e.g. economic_conservation) or an explicit forged-signature, state-transition, or escalated-credential mutation delta on the same resource.',
)
export function selfMintedCapabilityError(
  p: OwnScopeGuardParams,
  own: ReadonlySet<string>,
  ownScoped: boolean,
  foreignTenants: ReadonlySet<string>,
): string | null {
  const term = p.termEx!,
    up = p.upstreamEntries ?? [],
    subUp = up.some(u => mintedSessions(u).length === 0 && !isSelfServiceRead(u))
  // Foreign only when a SERVED value (never an echoed, attacker-authored request value) IS another account's tenant; own wins.
  // A session or mint request past a walk ceiling may hold either value unseen: never foreign (fail closed).
  const foreign = ({ served, sent, seen }: SessionMint): boolean =>
    own.size > 0 &&
    sent !== null &&
    seen !== null &&
    !seen.some(v => matchesAnyOwn(v, own)) &&
    served.some(v => matchesAnyOwn(v, foreignTenants) && !matchesAnyOwn(v, new Set(sent)))
  const ownMint = (u: HEntry): boolean => mintedSessions(u).some(m => m.verFalse || !foreign(m))
  if (
    !((p.hopCount ?? 1) > 2 && subUp) &&
    !p.hasForeignTenantData &&
    ownScoped &&
    up.some(u => ownMint(u) && !hasDeniedControlFor(u, p.preChainControlIds, p.entriesById))
  ) {
    return SELF_MINT_START_ERR
  }
  const tms = mintedSessions(term).filter(m => !foreign(m))
  if (tms.length === 0) return null
  const base = resolvePersonaIdentity({
    roleLabel: term.actorRoleLabel ?? ownStr(p.personaRoleLabels, guardActorOf(term)) ?? null,
    privilege: term.actorPrivilege ?? term.step.actor.role ?? null,
  }).role
  const noEsc = (tm: SessionMint): boolean =>
    !tm.role || (base !== null && ROLE_RANK[tm.role] <= ROLE_RANK[base])
  return tms.some(tm => tm.verFalse || !subUp || noEsc(tm)) ? SELF_MINT_TERM_ERR : null
}
export interface OwnScopeGuardParams {
  normCls: string
  contract: string | null
  isPrivEscCls: boolean
  isCrossTenantCls: boolean
  termEx: HEntry | undefined
  terminalCtrl: HEntry | undefined
  attackerTenants: ReadonlySet<string>
  personaRoleLabels?: StrMap
  ownTenantOnly: boolean
  hasForeignTenantData: boolean
  reflectedTenantOnly?: boolean
  hasPostMutation: boolean
  hasV8Oracle: boolean
  isReadOnlyDir: boolean
  hasTermDerivedCrypto: boolean
  hasVerifiedTermStateTransition: boolean
  hasVerifiedTermValueBinding: boolean
  hopCount?: number
  upstreamEntries?: readonly HEntry[]
  preChainControlIds?: readonly string[]
  entriesById?: ReadonlyMap<string, HEntry>
  sameCred?: (a: HEntry, b: HEntry) => boolean
  sameAccount?: (a: HEntry, b: HEntry) => boolean
  termMintedCred?: boolean
  statePreconditionCtrlIds?: ReadonlySet<string>
  verifiedAnonSentinelDiff?: boolean
}

export const GUARD_ANON_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
export const PRIV_MUT_KEY_RE =
  /^(?:roles?|permissions?|privileges?|admin|is_admin|isAdmin|acl|entitlements?|memberships?|tier)$/i
