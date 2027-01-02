/**
 * Pure R3-05 kernel oracle family `protocol-state` (sync, zero-I/O, fail-closed; no clock, randomness or regexes).
 *
 * C60-1FILE-PROTOCOL-STATE: arm order and request / response bodies are read only through one sealed `EvidenceView`
 * per evaluation (`protocol_state_arms`, `legacy_host_window`): host `[sentOrder, doneOrder]` stamps order stamped arms
 * (a straddling or half-stamped arm is never ordered), wholly unstamped arms keep the completion-seq fallback, and raw
 * wire bodies win over the host's pre-parsed records (a cut body or a repeated JSON / form key is unobserved).
 */
import { classifyAntiForgeryFormField } from '../../core/http/credential-headers.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isHostCsrfScrubDigest } from '../support/host-csrf-placeholder.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import {
  decodeReadArm,
  readArmBody,
  sealArms as sealArmsView,
  sealedAccepted,
  sealedControlAccepted,
  sealedWriteAccepted,
  UNOBSERVED,
  type ArmsPolicy,
  type ArmsView as ArmsViewOf,
} from '../support/protocol-state-arms-view.ts'
import { confirm } from '../causal/ruled-out.ts'
import { ruleSignInGrace } from '../causal/sign-in-grace.ts'
import { unauthControlDenied } from '../support/unauth-denial-parity.ts'
import * as H from './protocol-state-helpers.ts'
import type { FactorMintGap } from './protocol-state-helpers.ts'
import {
  assessMassPremise,
  MASS_PREMISE_REJECTS,
  type MassPremiseFields,
  type MassPremiseCode,
} from './protocol-state-mass-premise.ts'
import {
  bindEvidence,
  operationBindingSuffix,
  sameTargetExceptValue,
} from '../support/evidence-binding.ts'
import { competingMinter, type MinterReadings } from '../support/session-elevation-readings.ts'
import {
  evaluatePrerequisiteOmission,
  type PrerequisiteOmissionInput,
} from '../support/protocol-state-prerequisite.ts'
import { CSRF_REJECTS, csrfBrowserGate, isCrossSite } from '../support/csrf-browser-delivery.ts'
import {
  evaluateMixedOpRace,
  evaluateSerialTwinRace,
  type MixedOpRaceInput,
  type SerialTwinRaceInput,
  type MixedCode,
} from './protocol-state-mixed-race.ts'
import {
  evaluateCredentialRedemption,
  evaluateCredentialRotation,
  evaluateForcedSessionInvalidation,
  loginFail,
  STEP_REJECTS,
  type CredentialRedemptionInput,
  type ForcedSessionInvalidationInput,
  type CredentialRotationInput,
  MIN_CANARY_CHARS,
  type CrCode,
  type FsiCode,
  type LoginGap,
  type RotationGap,
  type SessionElevationInput,
  type StepArm,
  type StepUpArm,
  type StepUpFactorBypassInput,
} from './protocol-state-reauth.ts'
import { protocolStateDeleteHeld, TARGET_OBJECT } from '../support/delete-held.ts'
import { protocolStateWriteHeld } from '../support/write-held.ts'
import { canaryEffect, creditedWriteClaim } from '../support/protocol-state-prerequisite.ts'
import { DENIED_BODY_EQUAL, type DeniedControlBody } from '../support/request-plane-diffs.ts'
import {
  armOperation,
  armPlanes,
  benignWriteBound,
  canaryReadbackDelta,
  controlArmBound,
  csrfUnauthControlBound,
  csrfValidControlBound,
  OPERATION_REJECTS,
  readGroup,
  readbackPayloadOf,
  readGroupBinding,
  writeAccepted,
  type ProtocolReadArm,
  type ReadArm,
  type ReadView,
} from './protocol-state-readback.ts'

/**
 * Type-only: the reject codes `leads/reject-codes/protocol-state.ts` must classify (it fails `tsc` on a gap): every key
 * of the per-oracle reject tables, so a new table row cannot stay unclassified, plus the codes emitted inline.
 */
export type ProtocolStateRejectCode =
  | MassCode
  | MassPremiseCode
  | MixedCode
  | LoginGap
  | FactorMintGap
  | RotationGap
  | FsiCode
  | CrCode
  | 'control_carries_canary'
  | 'control_inside_window'
  | 'control_not_same_origin'
  | 'control_token_not_valid'
  | 'credential_not_ambient'
  | 'factorless_control_missing'
  | 'grace_window_open'
  | 'inside_sign_in_grace'
  | 'probe_canary_unobserved'
  | 'probe_not_cross_origin'
  | 'probe_token_not_bypassed'
  | 'rotation_not_fresh'
  | 'unknown_effect'
  | 'unknown_oracle'

export type * from './protocol-state-helpers.ts'
export type { ProtocolReadArm } from './protocol-state-readback.ts'
export type * from './protocol-state-reauth.ts'
export { evaluateCredentialRotation } from './protocol-state-reauth.ts'
export { evaluateMixedOpRace, evaluateSerialTwinRace } from './protocol-state-mixed-race.ts'
export type * from './protocol-state-mixed-race.ts'
export type * from '../support/protocol-state-prerequisite.ts'

/**
 * C-BIND-2: controls are bound control arms of the probe (`bound`: each arm's own pairing, `controlArmBound` or the
 * CSRF valid control's `csrfValidControlBound`); their decoded operation binds through `bindEvidence`.
 */
const controlOp = (cs: readonly ProtocolReadArm[], p: ProtocolReadArm, bound: boolean) =>
  bound ? operationBindingSuffix(bindEvidence(cs.map(c => armOperation(p, c)))) : 'target_mismatch'

// ===== C60: one sealed EvidenceView over an evaluation's arms (`../support/protocol-state-arms-view.ts`) =====

type ArmsView = ArmsViewOf<H.ProtocolExchange>

/** The family's acceptance readings; the sealed walk's single JSON reading is decoded here (allowlisted bare parse). */
const ARMS_POLICY = Object.freeze<ArmsPolicy<H.ProtocolExchange>>({
  decodeJson: (text: string): unknown => JSON.parse(text) as unknown,
  accepted: H.accepted,
  writeAccepted,
  responseJsonReading: (view, r) => {
    const walk = view.walkPayload(r, 'response', null)
    if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted')
      return { kind: 'absent', reason: walk.fact.suffix }
    const json = view.responseJson(r)
    return { kind: 'observed', value: 'kind' in json ? undefined : view.read(json) }
  },
  formFields: H.formFields,
})
const sealArms = (arms: readonly H.Arm[]): ArmsView | null => sealArmsView(arms, ARMS_POLICY)
const WINDOW_DEPS = { H, sealArms, readbackPayloadOf, armOperation, canaryReadbackDelta }

// ===== 1. CSRF contract violation with principal_b-state readback custody =====

export interface CsrfBypassInput {
  /** Host-minted canary the cross-origin probe writes, expected in the after-readback. */
  readonly canary: string
  readonly validCsrfControl: ReadArm
  readonly unauthControl: ReadArm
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
  const [before, after] = [input.beforeReadback!, input.afterReadback!]
  const probe = input.crossOriginProbe!
  const t = arms.crossOriginProbe
  if (!H.isMutating(t)) return fail('probe_not_mutating')
  // c60-8c7ee98750: the unauth control re-sends the probe's body, differing only in the probe's canary slots (it writes
  // its own value there; `control_carries_canary` below refuses a control carrying the canary).
  const bound =
    csrfValidControlBound(probe, valid) && csrfUnauthControlBound(probe, unauth, valid, canary)
  const op = controlOp([valid, unauth], probe, bound)
  if (op) return fail(op)
  const rb = arms.beforeReadback
  const twin = H.sameTarget(rb, arms.afterReadback) && H.sameRequest(before, after)
  // C-04: a decoded GraphQL / tRPC query reads like a GET, as its data root; a REST GET keeps its whole JSON / HTML body.
  const [bRead, aRead] = [before, after].map(x => decodeReadArm(x, H.isGet(rb), readbackPayloadOf))
  const reads = bRead!.kind !== 'not_a_read' && aRead!.kind !== 'not_a_read'
  if (!reads || !twin || rb.origin !== t.origin) return fail('readback_mismatch')
  const victim = H.principal(probe)
  const readers = [H.principal(before), H.principal(after)]
  if (!victim || !H.principal(valid) || readers.some(r => r !== victim))
    return fail('session_custody')
  if (H.principal(unauth) || H.fingerprint(unauth)) return fail('unauth_control_has_session')
  if (probe.csrfToken !== 'missing' && probe.csrfToken !== 'mismatched')
    return fail('probe_token_not_bypassed')
  if (valid.csrfToken !== 'valid') return fail('control_token_not_valid')
  const probeOrigin = H.normalizeProtocolOrigin(probe.requestOrigin)
  if (!probeOrigin || !isCrossSite(probeOrigin, t.origin)) return fail('probe_not_cross_origin')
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
  if (!sealedWriteAccepted(valid, av, 'credit')) return fail('valid_control_failed', ev)
  if (!sealedWriteAccepted(probe, av, 'credit')) return fail('probe_rejected', ev)
  const probeBody = av.requestPayload(probe)
  if (probeBody === UNOBSERVED) return fail('probe_canary_unobserved', ev)
  const probeCanaryPaths = H.leafPathsEqual(probeBody, canary)
  if (probeCanaryPaths.length === 0) return fail('probe_missing_canary', ev)
  if ([valid, unauth].some(c => H.requestCarries(c, canary)))
    return fail('control_carries_canary', ev)
  // C60 / QA-03AAD72E4: readbacks credit only sealed raw-wire bodies; a cut, unrecorded or repeated-key body is an
  // `absent` baseline, never an empty canary-free one.
  const [bRes, aRes] = [av.response(before), av.response(after)]
  if (bRes.kind === 'absent' || aRes.kind === 'absent') return fail('readback_failed', ev)
  if (!sealedAccepted(before, av) || !sealedAccepted(after, av)) return fail('readback_failed', ev)
  // ORACLE-SHAPE-B2: JSON leaf paths, or one whole HTML text node when both readbacks are non-JSON markup.
  const beforeBody = readArmBody(bRead!, bRes.value)
  const afterCanaryPaths = canaryReadbackDelta(beforeBody, readArmBody(aRead!, aRes.value), canary)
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
  const claim = creditedWriteClaim({
    arms: [before, probe, after],
    inert: [unauth],
    round: [...all, ...input.transcript],
    deps: WINDOW_DEPS,
    ...canaryEffect(WINDOW_DEPS, canary, probeBody, beforeBody, after),
  })
  if (!protocolStateWriteHeld(claim)) return fail('state_not_persisted', ev)
  // Preflight candidates: transcript arms with a canonical target, custody read by this oracle's own helpers.
  const preflights = input.transcript.flatMap(p => {
    const [tp, credentialed] = [H.targetOf(p), !!p && !!(H.principal(p) || H.fingerprint(p))]
    // Fetch's CORS-preflight "ok status" is any 2xx (a `207` included): the browser's own reading, not a body claim.
    return p && tp ? [{ arm: p, ...tp, credentialed, ok: H.okReading(p.status) !== 'not_ok' }] : []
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

// ===== 2. Serial-twin race + M8 mixed-op race: `protocol-state-mixed-race.ts` =====

// ===== 3. Authority-twin mass assignment / prototype pollution =====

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
   * Benign field path in the readbacks' decoded wire body. Omitted = `benignFieldPath` ONLY when the clean-twin
   * readback actually exposes that leaf (flat echo shape); otherwise `benign_read_path_unresolved`, never a guess.
   */
  readonly benignReadPath?: H.JsonPath
  readonly beforeReadback: ReadArm
  readonly benignControlWrite: ReadArm
  /** Readback between benign and restricted writes (server-default guard). */
  readonly cleanTwinReadback: ReadArm
  readonly probeWrite: ReadArm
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

type MassPaths = Readonly<Record<'wp' | 'rp' | 'bp' | 'brp', H.JsonPath>>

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
  // c60-fce987ea7f G2: every readback (twin included) binds on all sealed request planes, never the route alone.
  const group = readGroupBinding(
    [before, twin, after],
    [arms.beforeReadback, arms.cleanTwinReadback, arms.afterReadback],
    arms.probeWrite.origin,
    'one_principal',
  )
  if (!group) return fail('readback_mismatch')
  const views = group.views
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
  // c60-fce987ea7f G2: the benign write repeats the probe's every sealed plane (selector headers, cookies, query).
  if (!benignWriteBound(probe, benign)) return fail('target_mismatch', ev)
  const [benignBody, probeBody] = [av.sealedRequest(benign), av.sealedRequest(probe)]
  if (benignBody.kind === 'unobserved') return fail('benign_field_unobserved', ev)
  if (!H.bodyHolds(benignBody, bp, input.benignValue)) return fail('benign_missing_field', ev)
  if (H.benignCarriesRestricted(benignBody, probeBody, wp, value, ma))
    return fail('benign_carries_restricted', ev)
  if (!sealedWriteAccepted(benign, av, 'credit')) return fail('benign_control_failed', ev)
  if (!sealedWriteAccepted(probe, av, 'credit')) return fail('probe_rejected', ev)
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
  if (!group.bound || H.readbackEchoes(after, before, value)) return fail('after_readback_echo', ev)
  const gate = ma ? assessMassPremise(input, { wp, rp, value, arms: chain }) : null
  if (gate) return fail(gate, ev)
  const mid = H.windowMutation(input.transcript, chain, before, after, true)
  if (mid) return H.midFail(fail, mid)
  const claim = creditedWriteClaim({
    arms: [before, probe, after],
    inert: [],
    round: [...chain, ...input.transcript],
    shownAt: [rp],
    sentAt: [wp],
    deps: WINDOW_DEPS,
    stillShown: later => readEquals(readbackPayloadOf(later), rp, value),
  })
  if (!protocolStateWriteHeld(claim)) return fail('restricted_not_persisted', ev)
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

// ===== 4. Step-up / re-auth factor bypass (5-arm; reject table: protocol-state-reauth.ts) =====

const STEP_EFFECTS: ReadonlySet<unknown> = new Set([
  'factor_removal',
  'resource_deletion',
  'secret_rotation',
  'identity_rebind',
  'session_elevation',
])

/** A login elevation whose probe sends a second factor that an anonymous answer of the app issued (`H.factorMintGap`). */
export type FactorMintChainInput = Omit<SessionElevationInput, 'effect'> & {
  readonly effect: 'factor_mint_chain'
  readonly factorMint: H.FactorMintChain<StepArm>
}
type LoginInput = Omit<SessionElevationInput, 'effect'>

const filled = (v: unknown): v is string | number =>
  (typeof v === 'string' && v.trim() !== '') || Number.isFinite(v)
/** Effect: flag off; gone; rotation = fresh probe-returned leaf; rebind = probe-sent leaf absent before. */
function stepUpPersisted(
  input: StepUpFactorBypassInput | FactorMintChainInput,
  sp: H.JsonPath,
  arms: readonly [StepUpArm, StepUpArm, StepUpArm],
  views: readonly ReadView[],
  prior: readonly StepUpArm[],
  av: ArmsView,
) {
  const [before, probe, after] = arms
  const [b, a] = [H.readPath(views[0]!.payload, sp), H.readPath(views[1]!.payload, sp)]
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
      const fresh = bRes.kind === 'observed' && !H.carries(v, views[0]!.payload, bRes.value.text)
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
  input: LoginInput,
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
  const views = readGroup([enroll, wrongRb, before!, after!], rb, origin, 'session_transition')
  if (!views) return 'readback_mismatch'
  const leads = H.spanPrecedes(enroll, wrong) && H.spanPrecedes(enroll, unauth)
  if (!leads || !H.spanPrecedes(wrong, wrongRb) || !H.spanPrecedes(wrongRb, probe))
    return 'ordering'
  const sessionless = (x: StepUpArm) => !H.principal(x) && !H.fingerprint(x)
  return [wrong!, wrongRb, before!, probe!].every(sessionless) ? views : 'session_custody'
}

const MINTER_READINGS: MinterReadings<StepUpArm> = {
  mutates: x => (t => !t || H.isMutating(t))(H.targetOf(x)),
  signedIn: x => H.fingerprint(x) !== '',
  repeats: (x, read) =>
    sameTargetExceptValue(armPlanes(read), armPlanes(x), { kind: 'transition_read' }),
}

/** Elevation: denied readbacks, enrolled principal re-read with a credential first seen after the probe. */
function loginElevated(
  input: LoginInput,
  sp: H.JsonPath,
  views: readonly ReadView[],
  prior: readonly StepUpArm[],
  arms: readonly StepUpArm[],
  av: ArmsView,
  mint: H.Arm,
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
  // `H.factorMintGap` judged the mint: sessionless, and its answer set no cookie.
  const probe = input.factorlessProbe!
  const round = [...arms, ...input.transcript].filter(x => x?.exchangeId !== mint?.exchangeId)
  if (competingMinter(round, enroll, probe, after, av, MINTER_READINGS))
    return 'readback_session_custody'
  return enrolled(after, views[3]!) ? null : 'state_not_persisted'
}

/** The wrong-factor control's attested body factor field(s) as a denied-control body relation (`equal`: none). */
const NOT_CREDITED: DeniedControlBody = Object.freeze({ kind: 'not_credited' })
/** The wrong code sits where the probe sends the issued one; `H.factorMintGap` binds that leaf. */
const FACTOR_REPLACED: DeniedControlBody = Object.freeze({ kind: 'one_leaf_caller_bound' })

const factorAddedBody = (wrong: StepUpArm): DeniedControlBody =>
  wrong.attestedFactorFields && wrong.attestedFactorFields.length > 0
    ? { kind: 'factor_added', fields: wrong.attestedFactorFields }
    : DENIED_BODY_EQUAL

/** A broker CSRF scrub digest under any name, or a field the shared classifier reads as a canonical anti-forgery name. */
const isAntiForgeryField = (name: string, value: unknown): boolean =>
  typeof value === 'string' &&
  (isHostCsrfScrubDigest(value) || classifyAntiForgeryFormField(name, value) === 'canonical')

/**
 * recall-1a9df84320: the probe as the host's anonymous replay re-sends it. Once the control jar holds its own pair, the
 * host drops the persona's anti-forgery form fields / top-level JSON keys (`withoutForeignAntiForgery`), so the ones
 * `unauth` lacks leave the probe body too; every other field stays and still binds by value. Only beside a `401`: any
 * other refusal of a token-less write may be the anti-forgery check's, which proves no missing credential. A repeated
 * JSON key, a numeral its double cannot carry, a malformed form or another media type drops nothing.
 */
function asStrippedReplay(probe: StepUpArm, unauth: StepUpArm): StepUpArm {
  const [sent, replayed] = [armPlanes(probe).body, armPlanes(unauth).body]
  const denied = foldStatus(unauth.status).kind === 'unauthenticated'
  if (!denied || !sent || replayed === null) return probe
  const declared = (type: string) =>
    [probe, unauth].every(x => hasMediaType(x.requestHeaders ?? {}, type))
  if (declared('application/x-www-form-urlencoded')) {
    const [all, kept] = [sent, replayed].map(b => parseDecodedFormUrlEncodedPlane(b))
    if (!all || !kept || 'rawSegment' in all || 'rawSegment' in kept) return probe
    const names = new Set<string>(kept.entries.map(([k]) => k))
    const segments = sent.split('&').filter(segment => {
      const field = parseDecodedFormUrlEncodedPlane(segment)
      if ('rawSegment' in field) return true
      return !field.entries.some(([k, v]) => !names.has(k) && isAntiForgeryField(k, v))
    })
    return { ...probe, requestBody: segments.join('&') }
  }
  const [all, kept] = [parseWireJsonText(sent), parseWireJsonText(replayed)]
  if (!declared('application/json') || all.kind !== 'unique' || kept.kind !== 'unique') return probe
  const [from, to] = [all.value, kept.value]
  if (all.exactNumerals.size > 0 || !isJsonObject(from) || !isJsonObject(to)) return probe
  const fields = Object.entries(from).filter(
    ([k, v]) => Object.hasOwn(to, k) || !isAntiForgeryField(k, v),
  )
  return { ...probe, requestBody: JSON.stringify(Object.fromEntries(fields)) }
}
const isJsonObject = (v: unknown): v is object =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

export function evaluateStepUpFactorBypass(
  input: StepUpFactorBypassInput | CredentialRotationInput | FactorMintChainInput,
): H.ProtocolStateVerdict {
  const fail = H.makeFail('step_up_bypass', STEP_REJECTS)
  if (input?.effect === 'credential_rotation') return evaluateCredentialRotation(input)
  const chain = input?.effect === 'factor_mint_chain' ? input : null
  if (!chain && !STEP_EFFECTS.has(input?.effect)) return fail('unknown_effect')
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
  const [before, after] = [input.beforeStateReadback!, input.afterStateReadback!]
  const [wrong, unauth] = [input.wrongFactorControl!, input.unauthControl!]
  const probe = input.factorlessProbe!
  const t = arms.factorlessProbe
  if (!H.isMutating(t)) return fail('probe_not_mutating')
  const login = input.effect === 'session_elevation' ? input : chain
  // c60-8c7ee98750: both denied controls re-send the probe's body, adding only the wrong-factor control's host-attested
  // factor field(s) (`stepUpFactorTwinOf` `field`; the unauth control is its anonymous replay, which may also lack the
  // persona's anti-forgery fields: `asStrippedReplay`). A login-stage unauth
  // control beside a sessionless probe proves no missing credential, so its body is never credited (`not_credited`).
  const factorBody = chain ? FACTOR_REPLACED : factorAddedBody(wrong)
  const deniedBound =
    controlArmBound(probe, wrong, 'same', factorBody) &&
    (login
      ? controlArmBound(probe, unauth, 'credential_free', NOT_CREDITED)
      : controlArmBound(asStrippedReplay(probe, unauth), unauth, 'credential_free', factorBody))
  const op = controlOp([wrong, unauth], probe, deniedBound)
  if (op) return fail(op)
  const rbTargets = [arms.beforeStateReadback, arms.afterStateReadback]
  // A login-stage elevation's before / after reads straddle the probe's session transition (`loginCustody` binds them).
  const readers = login ? 'session_transition' : 'one_principal'
  const views = readGroup([before, after], rbTargets, t.origin, readers)
  if (!views) return fail('readback_mismatch')
  const lv = login ? loginCustody(login, [before, wrong, unauth, probe, after], t.origin) : []
  if (!Array.isArray(lv)) return loginFail(lv)
  const actor = H.principal(probe)
  if (!login && (!actor || [before, wrong, after].some(x => H.principal(x) !== actor)))
    return fail('session_custody')
  if (H.principal(unauth) || H.fingerprint(unauth)) return fail('unauth_control_has_session')
  if (wrong.stepUpFactor !== 'invalid' || probe.stepUpFactor !== 'omitted')
    return fail('factor_tags')
  const extra = login ? [login.enrollmentWitness!, login.wrongFactorReadback!] : []
  const mint = chain?.factorMint?.mint
  const guarded = 'guardedFactorless' in input ? input.guardedFactorless : null
  const cited = [before, wrong, unauth, probe, after, ...extra, ...(mint ? [mint] : [])]
  const all = [...cited, ...(guarded ? [guarded] : [])]
  const av = sealArms([...all, ...(Array.isArray(input.transcript) ? input.transcript : [])])
  // C60-S5: a denied control still in flight when `before` read could commit the effect the probe is credited with.
  if (!av || ![wrong, unauth].every(c => H.spanPrecedes(c, before)) || !av.precedes(before, probe))
    return fail('ordering')
  if (!av.precedes(probe, after)) return fail('ordering')
  const start = login ? login.enrollmentWitness! : before
  // R3-05: `guarded` is another action, so like any other write it may not run between the two reads, refused or not.
  const mid = H.windowMutation(input.transcript, cited, start, after, cited.some(H.isSpanned))
  if (mid) return H.midFail(fail, mid)
  const ids = { probe: probe.exchangeId, before: before.exchangeId, after: after.exchangeId }
  const ev = { ...ids, effect: input.effect }
  if (sealedControlAccepted(unauth, av)) return fail('unauth_route', ev)
  // R3-05: in `session_elevation`, both `unauth` and `probe` are sessionless, so non-401/403 parity against `probe`
  // would credit an identical un-stripped transient failure; only explicit 401/403 denies login-stage unauth.
  if (
    !(login ? H.isAuthDenied(unauth.status) : unauthControlDenied(unauth, probe, null, 'anonymous'))
  )
    return fail('unauth_control_not_denied', ev)
  if (sealedControlAccepted(wrong, av)) return fail('wrong_factor_accepted', ev)
  if (!H.isExplicitDenial(wrong)) return fail('wrong_factor_not_denied', ev)
  if (!sealedWriteAccepted(probe, av, 'credit')) return fail('probe_rejected', ev)
  // R3-05 veto set: every exchange not provably after the probe (concurrent, straddling or unsealable included).
  const mayPrecede = (x: H.Arm): x is StepUpArm =>
    !!x && x.exchangeId !== probe.exchangeId && !av.precedes(probe, x)
  const prior = [...all.filter(mayPrecede), ...input.transcript.filter(mayPrecede)]
  if (login) {
    const enroll = login.enrollmentWitness!
    const unminted = chain && H.factorMintGap(chain.factorMint, { enroll, wrong, probe }, prior, av)
    if (unminted) return H.factorMintFail(unminted, ev)
    const gap = loginElevated(login, sp, lv, prior, all, av, mint)
    if (gap) return loginFail(gap, ev)
    const stranger = chain && H.mintedAccountGap(chain.factorMint, enroll, after, av)
    if (stranger) return H.factorMintFail(stranger, ev)
    const how = chain
      ? 'Login with a second factor the app issued to an anonymous caller'
      : 'Factor-less login'
    return H.confirmVerdict(
      'step_up_bypass',
      `${how} elevated a factor-enrolled principal; wrong-factor attempt and controls stayed denied.`,
      {
        ...{ ...ev, enrollment: enroll.exchangeId, statePath: sp.join('.') },
        ...(mint ? { factorMint: mint.exchangeId } : {}),
      },
    )
  }
  // R3-05 P0-2: a step-up completed before the probe may hold a grace window open (a server that verifies a sent code,
  // else accepts a recent step-up): an uncited host-tagged valid factor, or an uncited accepted mutation on the actor's
  // own session, that may precede the probe vetoes.
  const armIds = new Set(all.map(x => x.exchangeId))
  const actorFp = H.fingerprint(probe)
  const opener = prior.find(x => {
    if (armIds.has(x.exchangeId)) return false
    if (x.stepUpFactor === 'valid') return true
    const own = H.principal(x) === actor || (actorFp !== '' && H.fingerprint(x) === actorFp)
    const t = H.targetOf(x)
    const accepted = sealedWriteAccepted(x, av, 'veto')
    return own && (!t || H.isMutating(t)) && accepted
  })
  if (opener) return fail('grace_window_open', { ...ev, opener: opener.exchangeId })
  const state = stepUpPersisted(input, sp, [before, probe, after], views, prior, av)
  if (state) return fail(state, ev)
  // c60-ab03efb01b / c60-4a5f456bee: the credited effect must hold on every later read of its object.
  const value = H.readPath(views[1]!.payload, sp).value as H.Scalar
  const sent = input.effect === 'identity_rebind' ? av.requestPayload(probe) : null
  const effect = creditedWriteClaim({
    arms: [before, probe, after],
    inert: [wrong, unauth],
    round: [...all, ...input.transcript],
    shownAt: [sp],
    sentAt: H.leafSegmentPathsEqual(sent, value),
    deps: WINDOW_DEPS,
    stillShown: later => readEquals(readbackPayloadOf(later), sp, value),
  })
  // `writeHeld` alone judges a window end: over just the re-creations, a read showing nothing passes only past one.
  const endedBefore = (later: StepUpArm, ends: readonly StepUpArm[]) =>
    protocolStateWriteHeld({ ...effect, transcript: [...ends, later], stillShown: () => false })
  const sameSession = (x: StepUpArm) => H.fingerprint(x) === H.fingerprint(after)
  const held =
    input.effect === 'resource_deletion'
      ? protocolStateDeleteHeld({ ...effect, scope: TARGET_OBJECT, sameSession, endedBefore })
      : protocolStateWriteHeld(effect)
  if (!held) return fail('state_not_persisted', ev)
  const readings = { isDenied: H.isExplicitDenial, operation: armOperation }
  const grace = ruleSignInGrace(guarded, { wrong, probe, ...readings }, av)
  if (grace.kind === 'explains') return fail('inside_sign_in_grace', ev)
  if (grace.kind === 'undecided') return fail('factorless_control_missing', ev)
  const verdict = H.confirmVerdict(
    'step_up_bypass',
    'Factor-less call persisted a step-up-protected effect; another action asked the same session for the factor.',
    { ...ev, statePath: sp.join('.'), guardedFactorless: guarded?.exchangeId },
  )
  return Object.freeze(confirm({ inside_sign_in_grace: grace.proof }, verdict))
}

// ===== Single dispatch entry point (terminal-oracle kernel root) =====

export type ProtocolStateOracleRequest =
  | { readonly oracle: 'csrf_bypass'; readonly input: CsrfBypassInput }
  | { readonly oracle: 'serial_twin_race'; readonly input: SerialTwinRaceInput }
  | { readonly oracle: 'mixed_op_race'; readonly input: MixedOpRaceInput }
  | { readonly oracle: 'authority_twin_mass_assign'; readonly input: AuthorityTwinMassAssignInput }
  | {
      readonly oracle: 'step_up_bypass'
      readonly input: StepUpFactorBypassInput | CredentialRotationInput | FactorMintChainInput
    }
  | {
      readonly oracle: 'forced_session_invalidation'
      readonly input: ForcedSessionInvalidationInput
    }
  | { readonly oracle: 'credential_redemption'; readonly input: CredentialRedemptionInput }
  | { readonly oracle: 'prerequisite_omission'; readonly input: PrerequisiteInput }

type PrerequisiteInput = PrerequisiteOmissionInput<ProtocolReadArm, MassPremiseFields>
/** `prerequisite_omission` (`../support/protocol-state-prerequisite.ts`) reads this family through its typed deps. */
const PREREQ_DEPS = {
  H,
  sealArms,
  canaryReadbackDelta,
  assessMassPremise,
  premiseRejects: MASS_PREMISE_REJECTS,
}

const UNKNOWN_ORACLE = {
  unknown_oracle: ['declared_protocol_state_oracle', 'Unknown sub-oracle.'],
} as const

export function evaluateProtocolStateOracle(
  req: ProtocolStateOracleRequest,
): H.ProtocolStateVerdict {
  switch (req?.oracle) {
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
    case 'prerequisite_omission':
      return evaluatePrerequisiteOmission(req.input, PREREQ_DEPS)
    default:
      return H.makeFail('protocol_state', UNKNOWN_ORACLE)('unknown_oracle')
  }
}
