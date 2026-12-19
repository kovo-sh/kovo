/**
 * Pure R3-05 kernel oracle family `protocol-state` (sync, zero-I/O, fail-closed; no clock, randomness or regexes).
 *
 * C60-1FILE-PROTOCOL-STATE: arm order and request / response bodies are read only through one sealed `EvidenceView`
 * per evaluation (`protocol_state_arms`, `legacy_host_window`): host `[sentOrder, doneOrder]` stamps order stamped arms
 * (a straddling or half-stamped arm is never ordered), wholly unstamped arms keep the completion-seq fallback, and raw
 * wire bodies win over the host's pre-parsed records (a cut body or a repeated JSON / form key is unobserved).
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import type { ObservedOrAbsentBaseline } from '../support/typed-baseline.ts'
import { unauthControlDenied } from '../support/unauth-denial-parity.ts'
import * as H from './protocol-state-helpers.ts'
import {
  assessMassPremise,
  MASS_PREMISE_REJECTS,
  type MassPremiseFields,
} from './protocol-state-mass-premise.ts'
import { bindEvidence, operationBindingSuffix } from '../support/evidence-binding.ts'
import { evaluateJwtOauthBypass, type JwtOauthBypassInput } from './protocol-state-jwt.ts'
import { CSRF_REJECTS, csrfBrowserGate } from '../support/csrf-browser-delivery.ts'
import {
  evaluateMixedOpRace,
  evaluateSerialTwinRace,
  type MixedOpRaceInput,
  type SerialTwinRaceInput,
} from './protocol-state-mixed-race.ts'
import {
  evaluateCredentialRedemption,
  evaluateCredentialRotation,
  evaluateForcedSessionInvalidation,
  loginFail,
  type CredentialRedemptionInput,
  type ForcedSessionInvalidationInput,
  type CredentialRotationInput,
  MIN_CANARY_CHARS,
  type LoginGap,
  type SessionElevationInput,
  type StepArm,
  type StepUpArm,
  type StepUpFactorBypassInput,
} from './protocol-state-reauth.ts'
import {
  armOperation,
  canaryReadbackDelta,
  OPERATION_REJECTS,
  readGroup,
  sameRoute,
  writeAccepted,
  type ProtocolReadArm,
  type ReadArm,
  type ReadView,
} from './protocol-state-readback.ts'

export type * from './protocol-state-helpers.ts'
export type { ProtocolReadArm } from './protocol-state-readback.ts'
export type * from './protocol-state-reauth.ts'
export { evaluateCredentialRotation } from './protocol-state-reauth.ts'
export { evaluateJwtOauthBypass } from './protocol-state-jwt.ts'
export { evaluateMixedOpRace, evaluateSerialTwinRace } from './protocol-state-mixed-race.ts'
export type * from './protocol-state-mixed-race.ts'
export type {
  JwtOauthBypassInput,
  JwtTamperKind,
  JwtTokenCustody,
  JwtWireToken,
} from './protocol-state-jwt.ts'

/** C-BIND-2: controls share the probe's route; their decoded operation is bound through `bindEvidence`. */
const controlOp = (cs: readonly ProtocolReadArm[], p: ProtocolReadArm) =>
  cs.every(c => sameRoute(c, p))
    ? operationBindingSuffix(bindEvidence(cs.map(c => armOperation(p, c))))
    : 'target_mismatch'

// ===== C60: one sealed EvidenceView over an evaluation's arms =====

const ARMS_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-round' })
/** A request body the sealed view cannot show whole or as one reading (cut, lossy, repeated key, unsealable arm). */
const UNOBSERVED: unknown = Object.freeze({ unobserved: 'protocol-state-request-body' })
/** A sealed response: complete raw text (`''` = a recorded empty body), its JSON (`undefined` = not JSON), and `text/html`. */
interface SealedResponse {
  readonly text: string
  readonly json: unknown
  readonly isHtml: boolean
}

interface ArmsView {
  /** `a` completed before `b` was sent; an unsealable, straddling or mixed-stamp pair is never ordered. */
  readonly precedes: (a: H.Arm, b: H.Arm) => boolean
  /** `x` provably ran wholly before `open` or wholly after `close` (`overlapping` / `unplaced` = inside). */
  readonly outside: (x: H.Arm, open: H.ProtocolExchange, close: H.ProtocolExchange) => boolean
  /** Decoded request body (`undefined` = none sent): raw JSON text, else a urlencoded form; never the record. */
  readonly requestPayload: (x: H.Arm) => unknown
  /** QA-03AAD72E4: `absent` (unrecorded, cut, lossy, contradicted, unsealable) is never an observed empty body. */
  readonly response: (x: H.Arm) => ObservedOrAbsentBaseline<SealedResponse>
}

/** The single `Content-Type` of a sealed request is a urlencoded form (a repeated or unrecorded header is not). */
function isFormBody(view: EvidenceView, r: AttestedExchangeRef): boolean {
  const ct = view.wireHeaders(r, 'request', 'content-type')
  if ('kind' in ct || ct.length !== 1) return false
  const media = view.read(ct[0]!).split(';')[0]!.trim().toLowerCase()
  return media === 'application/x-www-form-urlencoded'
}

/** The single `Content-Type` of a sealed response is `text/html` (a repeated, comma-folded, non-HTML or unrecorded header is not). */
function isHtmlResponse(view: EvidenceView, r: AttestedExchangeRef): boolean {
  const ct = view.wireHeaders(r, 'response', 'content-type')
  if ('kind' in ct || ct.length !== 1) return false
  const raw = view.read(ct[0]!)
  return !raw.includes(',') && raw.split(';')[0]!.trim().toLowerCase() === 'text/html'
}

/** Urlencoded form fields as own properties (a `__proto__` key stays data); a repeated key is two readings. */
function formFields(text: string): unknown {
  const fields: Record<string, string> = {}
  for (const [k, value] of new URLSearchParams(text)) {
    if (Object.hasOwn(fields, k)) return UNOBSERVED
    Object.defineProperty(fields, k, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    })
  }
  return fields
}

/** Seals the arms (first occurrence per exchange id wins); `null` when the seal refuses (fail closed). */
function sealArms(arms: readonly H.Arm[]): ArmsView | null {
  const ids = new Set<string>()
  const exchanges = arms.filter((x): x is H.ProtocolExchange => {
    if (!x || typeof x.exchangeId !== 'string' || x.exchangeId === '' || ids.has(x.exchangeId))
      return false
    ids.add(x.exchangeId)
    return true
  })
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: ARMS_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = (x: H.Arm): AttestedExchangeRef | null => {
    const r = x && typeof x.exchangeId === 'string' ? view.ref(x.exchangeId) : null
    return r === null || 'kind' in r ? null : r
  }
  const precedes = (a: H.Arm, b: H.Arm): boolean => {
    const [ra, rb] = [ref(a), ref(b)]
    return !!ra && !!rb && view.order(ra, rb) === 'before'
  }
  const outside = (x: H.Arm, open: H.ProtocolExchange, close: H.ProtocolExchange): boolean => {
    const [r, ro, rc] = [ref(x), ref(open), ref(close)]
    const at = r && ro && rc ? view.placeIn(r, { open: ro, close: rc }) : 'unplaced'
    return at === 'before' || at === 'after'
  }
  const requestPayload = (x: H.Arm): unknown => {
    const r = ref(x)
    const raw = r ? view.rawBodyText(r, 'request') : null
    if (!r || !raw) return UNOBSERVED
    if ('kind' in raw) return raw.suffix === 'envelope_absent' ? undefined : UNOBSERVED
    const text = view.read(raw)
    if (text.trim() === '') return undefined
    const walk = view.walkPayload(r, 'request', null)
    if (walk.kind !== 'unwalked') return JSON.parse(text) as unknown
    // R3-05: a repeated form key is two readings, like a repeated JSON key.
    if (walk.fact.suffix !== 'json_malformed' || !isFormBody(view, r)) return UNOBSERVED
    return formFields(text)
  }
  const response = (x: H.Arm): ObservedOrAbsentBaseline<SealedResponse> => {
    const r = ref(x)
    const raw = r ? view.rawBodyText(r, 'response') : null
    if (!r || !raw) return { kind: 'absent', reason: 'exchange_unsealable' }
    if ('kind' in raw) return { kind: 'absent', reason: raw.suffix }
    const walk = view.walkPayload(r, 'response', null)
    if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted')
      return { kind: 'absent', reason: walk.fact.suffix }
    const json = view.responseJson(r)
    const value = { text: view.read(raw), json: 'kind' in json ? undefined : view.read(json) }
    return { kind: 'observed', value: { ...value, isHtml: isHtmlResponse(view, r) } }
  }
  return Object.freeze({ precedes, outside, requestPayload, response })
}

/**
 * R3-05 credit-side sealed acceptance: `H.isAccepted(ex)` plus an observed raw-wire response must not carry a
 * structured failure envelope (raw wire wins over pre-parsed `responseJson`). An `absent` body stays unhandled here so
 * callers that require an observed body fail under their own unobserved-body code (e.g. `readback_failed`,
 * `rotation_not_fresh`) rather than misclassifying a cut response as a refuting rejection.
 */
function sealedAccepted(ex: H.ProtocolExchange, av: ArmsView): boolean {
  if (!H.isAccepted(ex)) return false
  const r = av.response(ex)
  return r.kind === 'absent' || !H.isStructuredFailure(r.value.json)
}

/**
 * R3-05 veto-side sealed acceptance: true when `H.isAccepted(ex)` holds OR a 2xx arm's sealed raw-wire response is
 * absent / cut / contradicted or lacks a structured failure envelope (a stale pre-parsed failure never masks wire 2xx).
 */
function sealedControlAccepted(ex: H.ProtocolExchange, av: ArmsView): boolean {
  if (H.isAccepted(ex)) return true
  if (!H.isOk(ex.status)) return false
  const r = av.response(ex)
  return r.kind === 'absent' || !H.isStructuredFailure(r.value.json)
}

/** R3-05: a write accepted by `writeAccepted` (2xx or PRG) still fails closed on a raw-wire 2xx structured failure. */
const sealedWriteAccepted = (ex: H.ProtocolExchange, av: ArmsView): boolean =>
  writeAccepted(ex) && (!H.isOk(ex.status) || sealedAccepted(ex, av))

// ===== 1. JWT / OAuth credential-verification bypass (3-arm): `protocol-state-jwt.ts` =====

// ===== 2. CSRF bypass with victim-state readback custody =====

export interface CsrfBypassInput {
  /** Host-minted canary the cross-origin probe writes, expected in the after-readback. */
  readonly canary: string
  readonly validCsrfControl: H.Arm
  readonly unauthControl: H.Arm
  readonly crossOriginProbe: ReadArm
  readonly beforeReadback: H.Arm
  readonly afterReadback: H.Arm
  /** Host-complete round transcript: an uncited mutation inside the readback window vetoes. */
  readonly transcript: readonly ReadArm[]
  /** Host-attested `SameSite` of the probe's session cookie (omitted = `Lax`; `null` = unattested, fails closed). */
  readonly sessionCookieSameSite: string | null
}

/** Shared readback-window transcript veto codes (`H.windowMutation`). */
const WINDOW_REJECTS = {
  missing_transcript: ['host_transcript', 'Host transcript missing or malformed.'],
  intervening_mutation: ['zero_intervening_mutations', 'Uncited mutation inside the window.'],
} as const

const CSRF_TABLE = { ...OPERATION_REJECTS, ...CSRF_REJECTS, ...WINDOW_REJECTS } as const

export function evaluateCsrfBypass(input: CsrfBypassInput): H.ProtocolStateVerdict {
  const fail = H.makeFail('csrf_bypass', CSRF_TABLE)
  const canary = H.cleanStr(input?.canary)
  if (canary.length < MIN_CANARY_CHARS) return fail('weak_canary')
  const arms = H.assessArmCustody({
    validCsrfControl: input.validCsrfControl,
    unauthControl: input.unauthControl,
    crossOriginProbe: input.crossOriginProbe,
    beforeReadback: input.beforeReadback,
    afterReadback: input.afterReadback,
  })
  if (H.isReject(arms)) return fail(arms)
  const [valid, unauth] = [input.validCsrfControl!, input.unauthControl!]
  const [probe, before, after] = [
    input.crossOriginProbe!,
    input.beforeReadback!,
    input.afterReadback!,
  ]
  const t = arms.crossOriginProbe
  if (!H.isMutating(t)) return fail('probe_not_mutating')
  const op = controlOp([valid, unauth], probe)
  if (op) return fail(op)
  const rb = arms.beforeReadback
  const twin = H.sameTarget(rb, arms.afterReadback) && H.sameRequest(before, after)
  if (!H.isGet(rb) || !twin || rb.origin !== t.origin) return fail('readback_mismatch')
  const victim = H.principal(probe)
  const readers = [H.principal(before), H.principal(after)]
  if (!victim || !H.principal(valid) || readers.some(r => r !== victim))
    return fail('session_custody')
  if (H.principal(unauth) || H.fingerprint(unauth)) return fail('unauth_control_has_session')
  if (probe.csrfToken !== 'missing' && probe.csrfToken !== 'mismatched')
    return fail('probe_token_not_bypassed')
  if (valid.csrfToken !== 'valid') return fail('control_token_not_valid')
  const probeOrigin = H.normalizeProtocolOrigin(probe.requestOrigin)
  if (!probeOrigin || probeOrigin === t.origin) return fail('probe_not_cross_origin')
  if (valid.requestOrigin != null && H.normalizeProtocolOrigin(valid.requestOrigin) !== t.origin) {
    return fail('control_not_same_origin')
  }
  const av = sealArms([valid, unauth, probe, before, after])
  if (!av || !av.precedes(before, probe) || !av.precedes(probe, after)) return fail('ordering')
  if (![valid, unauth].every(c => av.outside(c, before, after)))
    return fail('control_inside_window')
  const ev = { probe: probe.exchangeId, before: before.exchangeId, after: after.exchangeId }
  if (sealedControlAccepted(unauth, av)) return fail('unauth_route', ev)
  if (!unauthControlDenied(unauth, valid, canary, 'anonymous'))
    return fail('unauth_control_not_denied', ev)
  if (!sealedWriteAccepted(valid, av)) return fail('valid_control_failed', ev)
  if (!sealedWriteAccepted(probe, av)) return fail('probe_rejected', ev)
  const probeBody = av.requestPayload(probe)
  if (probeBody === UNOBSERVED) return fail('probe_canary_unobserved', ev)
  const probeCanaryPaths = H.leafPathsEqual(probeBody, canary)
  if (probeCanaryPaths.length === 0) return fail('probe_missing_canary', ev)
  if ([valid, unauth].some(c => H.requestCarries(c, canary)))
    return fail('control_carries_canary', ev)
  // C60 / QA-03AAD72E4: readbacks credit only sealed raw-wire payloads; a cut, unrecorded or repeated-key body is an
  // `absent` baseline, never an empty canary-free one.
  const [bRes, aRes] = [av.response(before), av.response(after)]
  if (bRes.kind === 'absent' || aRes.kind === 'absent') return fail('readback_failed', ev)
  if (!sealedAccepted(before, av) || !sealedAccepted(after, av)) return fail('readback_failed', ev)
  // ORACLE-SHAPE-B2: JSON leaf paths, or one whole HTML text node when both readbacks are non-JSON markup.
  const afterCanaryPaths = canaryReadbackDelta(bRes.value, aRes.value, canary)
  if (typeof afterCanaryPaths === 'string') return fail(afterCanaryPaths, ev)
  // R3-05: a readback echoing the canary from its own request is reflection, not persistence.
  if ([before, after].some(r => H.requestCarries(r, canary))) return fail('state_not_persisted', ev)
  if (probe.credentialCarrier !== 'cookie') return fail('credential_not_ambient', ev)
  const all = [valid, unauth, probe, before, after]
  const mid = H.windowMutation(input.transcript, all, before, after, true)
  // R3-05: an uncited request carrying the canary may write it, whatever its method (GET setter).
  const asWrite = (x: H.Arm) => (x && H.requestCarries(x, canary) ? [{ ...x, method: 'POST' }] : [])
  const hit = mid ?? H.windowMutation(input.transcript.flatMap(asWrite), all, before, after, true)
  if (hit) return H.midFail(fail, hit)
  // Preflight candidates: transcript arms with a canonical target, custody read by this oracle's own helpers.
  const preflights = input.transcript.flatMap(p => {
    const [tp, credentialed] = [H.targetOf(p), !!p && !!(H.principal(p) || H.fingerprint(p))]
    return p && tp ? [{ arm: p, ...tp, credentialed, ok: H.isOk(p.status) }] : []
  })
  const sameSite = input.sessionCookieSameSite
  const browser = csrfBrowserGate({ sameSite, probe, probeTarget: t, probeOrigin, preflights })
  if (browser) return fail(browser, ev)
  return H.confirmVerdict(
    'csrf_bypass',
    'Cross-origin token-less mutation persisted the canary into victim state; controls prove auth + token path.',
    { ...ev, probeCanaryPaths, afterCanaryPaths, tokenState: probe.csrfToken },
  )
}

// ===== 3. Serial-twin race + M8 mixed-op race: `protocol-state-mixed-race.ts` =====

// ===== 4. Authority-twin mass assignment / prototype pollution =====

export interface AuthorityTwinMassAssignInput extends MassPremiseFields {
  readonly vulnClass: 'mass_assignment' | 'prototype_pollution'
  /** Restricted probe-body field path (PP: prototype segment). */
  readonly restrictedWritePath: H.JsonPath
  /** Own-property path of the restricted value in the readbacks. */
  readonly restrictedReadPath: H.JsonPath
  readonly attackerValue: H.Scalar
  readonly benignFieldPath: H.JsonPath
  readonly benignValue: H.Scalar
  /**
   * Benign field path in the readbacks' decoded payload. Omitted = `benignFieldPath` ONLY when the clean-twin
   * readback actually exposes that leaf (flat echo shape); otherwise `benign_read_path_unresolved`, never a guess.
   */
  readonly benignReadPath?: H.JsonPath
  readonly beforeReadback: ReadArm
  readonly benignControlWrite: H.Arm
  /** Readback between benign and restricted writes (server-default guard). */
  readonly cleanTwinReadback: ReadArm
  readonly probeWrite: H.Arm
  readonly afterReadback: ReadArm
  /** Host-complete round transcript: an uncited mutation inside the custody window vetoes. */
  readonly transcript: readonly H.Arm[]
}

const MASS_REJECTS = {
  unknown_class: ['declared_vuln_class', 'Unknown vuln class.'],
  malformed_paths: ['own_property_field_paths', 'Field paths or values malformed.'],
  benign_not_distinct: ['distinct_benign_field', 'Benign field/value overlaps the restricted one.'],
  class_path_mismatch: ['class_consistent_write_path', 'Write path does not match the vuln class.'],
  weak_canary: ['host_minted_pollution_canary', 'Pollution marker is low-entropy.'],
  target_mismatch: ['same_mutating_write_target', 'Writes are not a same-target twin pair.'],
  readback_mismatch: [
    'same_resource_read_readbacks',
    'Readbacks are not a same-origin read-operation triple.',
  ],
  write_session_custody: ['same_principal_writes', 'Writes not by one authenticated actor.'],
  readback_session_custody: ['same_principal_readbacks', 'Readbacks use mixed sessions.'],
  ordering: ['before_benign_twin_probe_after', 'Arms are not in custody-chain order.'],
  benign_missing_field: ['benign_field_in_control', 'Benign control lacks the benign field.'],
  benign_field_unobserved: ['benign_field_in_control', 'Benign body unobserved; never refutes.'],
  benign_carries_restricted: [
    'benign_only_control_write',
    'Benign control sets the restricted field.',
  ],
  benign_control_failed: ['benign_control_accepted', 'Benign write failed.'],
  probe_rejected: ['probe_write_accepted', 'Restricted write rejected.'],
  readback_failed: ['substantive_readbacks', 'Readbacks not substantive.'],
  value_preexisting: ['restricted_value_absent_before', 'Restricted value already present.'],
  benign_read_path_unresolved: [
    'explicit_benign_read_path',
    'benignReadPath omitted and the readback has no benignFieldPath leaf; pass the readback path.',
  ],
  benign_not_persisted: ['benign_write_observed', 'Benign write not reflected in readback.'],
  server_defaulted: ['restricted_value_absent_in_clean_twin', 'Benign write alone set the value.'],
  restricted_not_persisted: ['restricted_value_in_after_readback', 'Server ignored the field.'],
  after_readback_echo: ['plain_after_readback', 'After-readback request carries the value.'],
  ...WINDOW_REJECTS,
  ...H.PROBE_BODY_REJECTS,
  ...MASS_PREMISE_REJECTS,
} as const
type MassCode = keyof typeof MASS_REJECTS

interface MassPaths {
  readonly wp: H.JsonPath
  readonly rp: H.JsonPath
  readonly bp: H.JsonPath
  readonly brp: H.JsonPath
}

const pathKey = (p: H.JsonPath): string => p.join('\u0001')
const hasProto = (p: H.JsonPath): boolean => p.some(H.isPrototypeSegment)
const readEquals = (root: unknown, p: H.JsonPath, v: H.Scalar): boolean => {
  const r = H.readPath(root, p)
  return r.found && r.value === v
}

function massPaths(input: AuthorityTwinMassAssignInput): MassCode | MassPaths {
  const cls = input?.vulnClass
  if (cls !== 'mass_assignment' && cls !== 'prototype_pollution') return 'unknown_class'
  const { restrictedWritePath, restrictedReadPath, benignFieldPath, attackerValue: v } = input
  const [wp, rp, bp] = [restrictedWritePath, restrictedReadPath, benignFieldPath].map(H.cleanPath)
  const brp = H.cleanPath(input.benignReadPath === undefined ? bp : input.benignReadPath)
  if (!wp || !rp || !bp || !brp || !H.isScalar(v) || !H.isScalar(input.benignValue))
    return 'malformed_paths'
  if (hasProto(rp) || hasProto(bp) || hasProto(brp)) return 'malformed_paths'
  const bk = pathKey(bp)
  if (
    v === input.benignValue ||
    bk === pathKey(wp) ||
    bk === pathKey(rp) ||
    pathKey(brp) === pathKey(rp)
  )
    return 'benign_not_distinct'
  const pp = cls === 'prototype_pollution'
  if (pp !== hasProto(wp)) return 'class_path_mismatch'
  if (pp && (typeof v !== 'string' || v.trim().length < MIN_CANARY_CHARS)) return 'weak_canary'
  return { wp, rp, bp, brp }
}

/** PP markers are unique canaries (any leaf hit); mass assignment reads the declared path. */
const holdsValue = (input: AuthorityTwinMassAssignInput, json: unknown, rp: H.JsonPath): boolean =>
  input.vulnClass === 'prototype_pollution'
    ? H.leafPathsEqual(json, input.attackerValue).length > 0
    : readEquals(json, rp, input.attackerValue)

export function evaluateAuthorityTwinMassAssign(
  input: AuthorityTwinMassAssignInput,
): H.ProtocolStateVerdict {
  const fail = H.makeFail('authority_twin_mass_assign', MASS_REJECTS)
  const paths = massPaths(input)
  if (typeof paths === 'string') return fail(paths)
  const { wp, rp, bp, brp } = paths
  const arms = H.assessArmCustody({
    beforeReadback: input.beforeReadback,
    benignControlWrite: input.benignControlWrite,
    cleanTwinReadback: input.cleanTwinReadback,
    probeWrite: input.probeWrite,
    afterReadback: input.afterReadback,
  })
  if (H.isReject(arms)) return fail(arms)
  const [before, benign] = [input.beforeReadback!, input.benignControlWrite!]
  const [twin, probe, after] = [input.cleanTwinReadback!, input.probeWrite!, input.afterReadback!]
  const value = input.attackerValue
  if (!H.isMutating(arms.probeWrite) || !H.sameTarget(arms.benignControlWrite, arms.probeWrite)) {
    return fail('target_mismatch')
  }
  const views = readGroup(
    [before, twin, after],
    [arms.beforeReadback, arms.cleanTwinReadback, arms.afterReadback],
    arms.probeWrite.origin,
  )
  if (!views) return fail('readback_mismatch')
  const [beforeData, twinData, afterData] = views.map(v => v.payload)
  const writer = H.principal(probe)
  if (!writer || H.principal(benign) !== writer) return fail('write_session_custody')
  const reader = H.principal(before)
  if ([twin, after].some(r => H.principal(r) !== reader)) return fail('readback_session_custody')
  const chain = [before, benign, twin, probe, after]
  const av = sealArms(chain)
  if (!av || chain.some((x, i) => i > 0 && !av.precedes(chain[i - 1], x))) return fail('ordering')
  const ev = { probe: probe.exchangeId, after: after.exchangeId, cls: input.vulnClass }
  const ma = input.vulnClass === 'mass_assignment'
  const gap = H.probeBodyGap(probe, wp, value, !ma)
  if (gap) return fail(gap, ev)
  const benignBody = av.requestPayload(benign)
  if (benignBody === UNOBSERVED) return fail('benign_field_unobserved', ev)
  if (!readEquals(benignBody, bp, input.benignValue)) return fail('benign_missing_field', ev)
  const leaks = H.readPath(benignBody, wp).found || H.leafPathsEqual(benignBody, value).length > 0
  if (leaks) return fail('benign_carries_restricted', ev)
  if (!sealedWriteAccepted(benign, av)) return fail('benign_control_failed', ev)
  if (!sealedWriteAccepted(probe, av)) return fail('probe_rejected', ev)
  const readOk = (r: H.ProtocolExchange, data: unknown) =>
    sealedAccepted(r, av) && H.isSubstantiveObject(data)
  if (!readOk(before, beforeData) || !readOk(twin, twinData) || !readOk(after, afterData))
    return fail('readback_failed', ev)
  if (holdsValue(input, beforeData, rp)) return fail('value_preexisting', ev)
  if (input.benignReadPath === undefined && !H.readPath(twinData, brp).found)
    return fail('benign_read_path_unresolved', ev)
  if (!readEquals(twinData, brp, input.benignValue)) return fail('benign_not_persisted', ev)
  if (holdsValue(input, twinData, rp)) return fail('server_defaulted', ev)
  if (!readEquals(afterData, rp, value)) return fail('restricted_not_persisted', ev)
  if (!sameRoute(after, before) || H.readbackEchoes(after, before, value))
    return fail('after_readback_echo', ev)
  const gate = ma
    ? assessMassPremise(input, { wp, rp, value, arms: [before, benign, twin, probe, after] })
    : null
  if (gate) return fail(gate, ev)
  const u = ma ? input.restrictedFieldPremise : null
  const ux = u?.kind === 'capability_unlock' ? [u.deniedBefore, u.grantedAfter] : []
  const cited = [before, benign, twin, probe, after, ...ux]
  const mid = H.windowMutation(input.transcript, cited, before, ux[1] ?? after, true)
  if (mid) return H.midFail(fail, mid)
  const pk = ma
    ? {
        premiseKind: input.restrictedFieldPremise!.kind,
        writerPrivilege: input.writerAuthority!.privilege,
      }
    : null
  const why = pk ? `; premise=${pk.premiseKind}; writer=${pk.writerPrivilege}` : ''
  return H.confirmVerdict(
    'authority_twin_mass_assign',
    `Restricted field persisted only after the restricted write; benign twin proves normal writes, no default${why}.`,
    {
      ...ev,
      ...pk,
      restrictedReadPath: rp.join('.'),
      benignFieldPath: bp.join('.'),
      benignReadPath: brp.join('.'),
    },
  )
}

// ===== 5. Step-up / re-auth factor bypass (5-arm) =====

const STEP_REJECTS = {
  ...OPERATION_REJECTS,
  unknown_effect: ['declared_step_up_effect', 'Unknown step-up effect.'],
  malformed_paths: ['own_property_state_path', 'State path malformed.'],
  probe_not_mutating: ['mutating_probe', 'Step-up probe must use a state-changing method.'],
  target_mismatch: ['same_target_controls', 'Controls hit a different factor-checked target.'],
  readback_mismatch: [
    'same_resource_read_readbacks',
    'Readbacks are not a same-origin read-operation twin.',
  ],
  session_custody: ['one_principal_on_probe_control_readbacks', 'Principal binding broken.'],
  unauth_control_has_session: [
    'anonymous_unauth_control',
    'Unauth control presented a credential.',
  ],
  factor_tags: [
    'invalid_factor_control_and_factorless_probe',
    'Factor presentation tags are wrong.',
  ],
  ordering: ['controls_before_probe_after_sequence', 'Arms are not in custody-chain order.'],
  missing_transcript: ['host_transcript', 'Host transcript missing or malformed.'],
  intervening_mutation: [
    'zero_intervening_mutations',
    'Another mutation ran inside the readback window.',
  ],
  before_not_active: [
    'factor_active_before',
    'Factor/resource not proven active before the probe.',
  ],
  unauth_route: [
    'unauth_control_denied',
    'Route accepts unauthenticated calls: not a step-up bypass.',
  ],
  unauth_control_not_denied: ['unauth_control_denied', 'Unauth control not auth-denied.'],
  wrong_factor_accepted: ['wrong_factor_denied', 'Invalid factor accepted: no step-up enforced.'],
  wrong_factor_not_denied: ['wrong_factor_denied', 'Wrong-factor control not an explicit denial.'],
  probe_rejected: ['factorless_probe_accepted', 'Factor-less probe rejected.'],
  state_not_persisted: [
    'persisted_factor_removal_or_deletion',
    'After readback shows no durable effect.',
  ],
  rotation_not_fresh: [
    'fresh_probe_minted_rotation',
    'Rotated value not freshly minted by the probe.',
  ],
} as const
const STEP_EFFECTS: ReadonlySet<unknown> = new Set([
  'factor_removal',
  'resource_deletion',
  'secret_rotation',
  'identity_rebind',
  'session_elevation',
])

const filled = (v: unknown): v is string | number =>
  (typeof v === 'string' && v.trim() !== '') || Number.isFinite(v)
/** Effect: flag off; gone; rotation = fresh probe-returned leaf; rebind = probe-sent leaf absent before. */
function stepUpPersisted(
  input: StepUpFactorBypassInput,
  sp: H.JsonPath,
  arms: readonly [StepUpArm, StepUpArm, StepUpArm],
  data: readonly [unknown, unknown],
  prior: readonly StepUpArm[],
  av: ArmsView,
) {
  const [before, probe, after] = arms
  const b = H.readPath(data[0], sp),
    a = H.readPath(data[1], sp)
  if (!sealedAccepted(before, av)) return 'before_not_active'
  const rot = input.effect === 'secret_rotation'
  if (rot || input.effect === 'identity_rebind') {
    if (!b.found || (rot && !filled(b.value))) return 'before_not_active'
    const v = a.value
    if (!sealedAccepted(after, av) || !a.found || !filled(v) || v === b.value)
      return 'state_not_persisted'
    // R3-05: reflected after-readback vetoes; numbers bind at statePath. C60: an unobserved sealed body vetoes a veto
    // reading (`veto`) and never credits.
    const sends = (x: StepUpArm, veto: boolean) => {
      const body = av.requestPayload(x)
      if (body === UNOBSERVED) return veto
      return (
        H.carries(v, body) ||
        (typeof v === 'string' && x.pathAndQuery.includes(encodeURIComponent(v)))
      )
    }
    if (sends(after, true)) return 'state_not_persisted'
    const [bRes, pRes] = [av.response(before), av.response(probe)]
    if (!rot) {
      const fresh = bRes.kind === 'observed' && !H.carries(v, data[0], bRes.value.text)
      return typeof v === 'string' && sends(probe, false) && fresh ? null : 'state_not_persisted'
    }
    const minted =
      pRes.kind === 'observed' &&
      (typeof v === 'string'
        ? H.carries(v, pRes.value.json, pRes.value.text)
        : H.readPath(pRes.value.json, sp).value === v)
    // Veto union: the record leaf, the sealed JSON leaf and the raw text; an unobserved prior response vetoes.
    const seen = (x: StepUpArm) => {
      const r = av.response(x)
      if (r.kind === 'absent') return true
      return H.carries(v, x.responseJson, r.value.text) || H.carries(v, r.value.json)
    }
    return !minted || sends(probe, true) || prior.some(seen) ? 'rotation_not_fresh' : null
  }
  if (input.effect === 'factor_removal') {
    if (!b.found || b.value !== true) return 'before_not_active'
    return sealedAccepted(after, av) && a.found && a.value === false ? null : 'state_not_persisted'
  }
  if (!b.found || b.value === null || b.value === undefined || b.value === '')
    return 'before_not_active'
  const kind = foldStatus(after.status).kind
  const fp = H.fingerprint(after)
  const sessionGone =
    kind === 'unauthenticated' && fp !== '' && [before, probe].every(x => H.fingerprint(x) === fp)
  const nulled = sealedAccepted(after, av) && a.found && a.value === null
  return kind === 'not_found' || sessionGone || nulled ? null : 'state_not_persisted'
}

/** Login custody: witnesses join the readback twin, enrollment leads, pre-login arms are sessionless. */
function loginCustody(
  input: SessionElevationInput,
  [before, wrong, unauth, probe, after]: readonly StepUpArm[],
  origin: string,
): ReadView[] | H.Reject | LoginGap {
  const t = H.assessArmCustody({
    enrollmentWitness: input.enrollmentWitness,
    wrongFactorReadback: input.wrongFactorReadback,
    ...{ before, wrong, unauth, probe, after },
  })
  if (H.isReject(t)) return t
  const [enroll, wrongRb] = [input.enrollmentWitness!, input.wrongFactorReadback!]
  const rb = [t.enrollmentWitness, t.wrongFactorReadback, t.before, t.after]
  const views = readGroup([enroll, wrongRb, before!, after!], rb, origin)
  if (!views) return 'readback_mismatch'
  const leads = H.spanPrecedes(enroll, wrong) && H.spanPrecedes(enroll, unauth)
  if (!leads || !H.spanPrecedes(wrong, wrongRb) || !H.spanPrecedes(wrongRb, probe))
    return 'ordering'
  const sessionless = (x: StepUpArm) => !H.principal(x) && !H.fingerprint(x)
  return [wrong!, wrongRb, before!, probe!].every(sessionless) ? views : 'session_custody'
}

/**
 * R3-05: a non-arm exchange not provably before the probe (and not provably after the after-readback), or an earlier
 * accepted mutating / credential-less call, may mint. Arm aliases are already `windowMutation`'s `missing_transcript`.
 */
const competingMinter = (
  input: SessionElevationInput,
  arms: readonly StepUpArm[],
  av: ArmsView,
): boolean =>
  input.transcript.some(x => {
    if (!x || av.precedes(input.afterStateReadback, x)) return false
    if (arms.some(a => a.exchangeId === x.exchangeId)) return false
    const t = H.targetOf(x)
    return (
      !av.precedes(x, input.factorlessProbe) ||
      (sealedControlAccepted(x, av) && (!t || H.isMutating(t) || !H.fingerprint(x)))
    )
  })

/** Elevation: denied readbacks, enrolled principal re-read with a credential first seen after the probe. */
function loginElevated(
  input: SessionElevationInput,
  sp: H.JsonPath,
  views: readonly ReadView[],
  prior: readonly StepUpArm[],
  arms: readonly StepUpArm[],
  av: ArmsView,
): LoginGap | null {
  const [enroll, wrongRb] = [input.enrollmentWitness!, input.wrongFactorReadback!]
  const [before, after] = [input.beforeStateReadback!, input.afterStateReadback!]
  if (sealedControlAccepted(wrongRb, av)) return 'wrong_factor_accepted'
  if (!H.isAuthDenied(wrongRb.status)) return 'wrong_factor_not_denied'
  if (sealedControlAccepted(before, av) || !H.isAuthDenied(before.status))
    return 'control_not_denied'
  const enrolled = (x: StepUpArm, v: ReadView) =>
    sealedAccepted(x, av) && H.readPath(v.payload, sp).value === true
  const p = H.principal(enroll)
  if (!p || !enrolled(enroll, views[0]!)) return 'before_not_active'
  if (!sealedAccepted(after, av)) return 'after_readback_not_ok'
  if (H.principal(after) !== p) return 'after_readback_persona_mismatch'
  const fp = H.fingerprint(after)
  if (!fp || !H.fingerprint(enroll) || prior.some(x => H.fingerprint(x) === fp))
    return 'readback_session_custody'
  if (competingMinter(input, arms, av)) return 'readback_session_custody'
  return enrolled(after, views[3]!) ? null : 'state_not_persisted'
}

export function evaluateStepUpFactorBypass(
  input: StepUpFactorBypassInput | CredentialRotationInput,
): H.ProtocolStateVerdict {
  const fail = H.makeFail('step_up_bypass', STEP_REJECTS)
  if (input?.effect === 'credential_rotation') return evaluateCredentialRotation(input)
  if (!STEP_EFFECTS.has(input?.effect)) return fail('unknown_effect')
  const sp = H.cleanPath(input.statePath)
  if (!sp || sp.some(H.isPrototypeSegment)) return fail('malformed_paths')
  const arms = H.assessArmCustody({
    beforeStateReadback: input.beforeStateReadback,
    wrongFactorControl: input.wrongFactorControl,
    unauthControl: input.unauthControl,
    factorlessProbe: input.factorlessProbe,
    afterStateReadback: input.afterStateReadback,
  })
  if (H.isReject(arms)) return fail(arms)
  const [before, wrong, unauth] = [
    input.beforeStateReadback!,
    input.wrongFactorControl!,
    input.unauthControl!,
  ]
  const [probe, after] = [input.factorlessProbe!, input.afterStateReadback!]
  const t = arms.factorlessProbe
  if (!H.isMutating(t)) return fail('probe_not_mutating')
  const op = controlOp([wrong, unauth], probe)
  if (op) return fail(op)
  const rbTargets = [arms.beforeStateReadback, arms.afterStateReadback]
  const views = readGroup([before, after], rbTargets, t.origin)
  if (!views) return fail('readback_mismatch')
  const login = input.effect === 'session_elevation' ? input : null
  const lv = login ? loginCustody(login, [before, wrong, unauth, probe, after], t.origin) : []
  if (!Array.isArray(lv)) return loginFail(lv)
  const actor = H.principal(probe)
  if (!login && (!actor || [before, wrong, after].some(x => H.principal(x) !== actor)))
    return fail('session_custody')
  if (H.principal(unauth) || H.fingerprint(unauth)) return fail('unauth_control_has_session')
  if (wrong.stepUpFactor !== 'invalid' || probe.stepUpFactor !== 'omitted')
    return fail('factor_tags')
  const extra = login ? [login.enrollmentWitness!, login.wrongFactorReadback!] : []
  const all = [before, wrong, unauth, probe, after, ...extra]
  const av = sealArms([...all, ...(Array.isArray(input.transcript) ? input.transcript : [])])
  // C60-S5: a denied control still in flight when `before` read could commit the effect the probe is credited with.
  if (!av || ![wrong, unauth].every(c => H.spanPrecedes(c, before)) || !av.precedes(before, probe))
    return fail('ordering')
  if (!av.precedes(probe, after)) return fail('ordering')
  const start = login ? login.enrollmentWitness! : before
  const mid = H.windowMutation(input.transcript, all, start, after, all.some(H.isSpanned))
  if (mid) return H.midFail(fail, mid)
  const ev = {
    probe: probe.exchangeId,
    before: before.exchangeId,
    after: after.exchangeId,
    effect: input.effect,
  }
  if (sealedControlAccepted(unauth, av)) return fail('unauth_route', ev)
  // R3-05: in `session_elevation`, both `unauth` and `probe` are sessionless, so non-401/403 parity against `probe`
  // would credit an identical un-stripped transient failure; only explicit 401/403 denies login-stage unauth.
  if (
    !(login ? H.isAuthDenied(unauth.status) : unauthControlDenied(unauth, probe, null, 'anonymous'))
  )
    return fail('unauth_control_not_denied', ev)
  if (sealedControlAccepted(wrong, av)) return fail('wrong_factor_accepted', ev)
  if (!H.isExplicitDenial(wrong)) return fail('wrong_factor_not_denied', ev)
  if (!sealedAccepted(probe, av)) return fail('probe_rejected', ev)
  // R3-05 veto set: every exchange not provably after the probe (concurrent, straddling or unsealable included).
  const mayPrecede = (x: H.Arm): x is StepUpArm =>
    !!x && x.exchangeId !== probe.exchangeId && !av.precedes(probe, x)
  const prior = [...all.filter(mayPrecede), ...input.transcript.filter(mayPrecede)]
  if (login) {
    const gap = loginElevated(login, sp, lv, prior, all, av)
    if (gap) return loginFail(gap, ev)
    return H.confirmVerdict(
      'step_up_bypass',
      'Factor-less login elevated a factor-enrolled principal; wrong-factor attempt and controls stayed denied.',
      { ...ev, enrollment: login.enrollmentWitness!.exchangeId, statePath: sp.join('.') },
    )
  }
  const state = stepUpPersisted(
    input,
    sp,
    [before, probe, after],
    [views[0]!.payload, views[1]!.payload],
    prior,
    av,
  )
  if (state) return fail(state, ev)
  return H.confirmVerdict(
    'step_up_bypass',
    'Factor-less call persisted a step-up-protected effect; wrong-factor and unauth controls prove enforcement.',
    { ...ev, statePath: sp.join('.') },
  )
}

// ===== Single dispatch entry point (terminal-oracle kernel root) =====

export type ProtocolStateOracleRequest =
  | { readonly oracle: 'jwt_oauth_bypass'; readonly input: JwtOauthBypassInput }
  | { readonly oracle: 'csrf_bypass'; readonly input: CsrfBypassInput }
  | { readonly oracle: 'serial_twin_race'; readonly input: SerialTwinRaceInput }
  | { readonly oracle: 'mixed_op_race'; readonly input: MixedOpRaceInput }
  | { readonly oracle: 'authority_twin_mass_assign'; readonly input: AuthorityTwinMassAssignInput }
  | {
      readonly oracle: 'step_up_bypass'
      readonly input: StepUpFactorBypassInput | CredentialRotationInput
    }
  | {
      readonly oracle: 'forced_session_invalidation'
      readonly input: ForcedSessionInvalidationInput
    }
  | { readonly oracle: 'credential_redemption'; readonly input: CredentialRedemptionInput }

const UNKNOWN_ORACLE = {
  unknown_oracle: ['declared_protocol_state_oracle', 'Unknown sub-oracle.'],
} as const

export function evaluateProtocolStateOracle(
  req: ProtocolStateOracleRequest,
): H.ProtocolStateVerdict {
  switch (req?.oracle) {
    case 'jwt_oauth_bypass':
      return evaluateJwtOauthBypass(req.input)
    case 'csrf_bypass':
      return evaluateCsrfBypass(req.input)
    case 'serial_twin_race':
      return evaluateSerialTwinRace(req.input)
    case 'mixed_op_race':
      return evaluateMixedOpRace(req.input)
    case 'authority_twin_mass_assign':
      return evaluateAuthorityTwinMassAssign(req.input)
    case 'step_up_bypass':
      return evaluateStepUpFactorBypass(req.input)
    case 'forced_session_invalidation':
      return evaluateForcedSessionInvalidation(req.input)
    case 'credential_redemption':
      return evaluateCredentialRedemption(req.input)
    default:
      return H.makeFail('protocol_state', UNKNOWN_ORACLE)('unknown_oracle')
  }
}
