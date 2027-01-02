/**
 * Pure R3-05 kernel module for the `step_up_bypass` re-auth arms (sync, zero-I/O, fail-closed; no clock, randomness or
 * regexes): the shared step-up input types, the login-stage reject table, and C56 M10a `credential_rotation`.
 *
 * `credential_rotation` proves a missing current-password / re-auth check on a self credential rotation through
 * END-TO-END LOGIN CUSTODY, never an unreadable JSON state path:
 *  - positive control: an anonymous login under the original credential is accepted and the host attests the session
 *    it minted for principal P, which is not the probe's own session;
 *  - the authenticated rotation probe (P) installs a host-minted `passwordCanary` while presenting an invalid or no
 *    current factor (the original secret rides none of its carriers) and settles `2xx` (`202` = pending confirmation);
 *  - the anonymous rotation control on the probe's own bound operation is auth-denied;
 *  - after the probe, the byte-identical original-credential login is explicitly denied (and mints nothing), and its
 *    twin carrying the canary in the original secret's only leaf mints a fresh host-attested credential for P that an
 *    accepted readback presents;
 *  - the host-complete transcript holds no uncited mutation inside the custody window.
 *
 * C60-BATCH-8: arm order, request wire bodies and response text are read only through one sealed `EvidenceView` per
 * evaluation (`protocol_state_arms`, `legacy_host_window`, arms + transcript): host `[sentOrder, doneOrder]` stamps
 * order stamped arms (a straddling, half-stamped or unsealable arm is never ordered; wholly unstamped arms keep the
 * completion-seq fallback), and raw wire bodies win over the host's pre-parsed records. Every veto set keeps each
 * exchange not provably on the safe side of its pivot, so an unordered exchange only ever vetoes.
 
 *
 * `forced_session_invalidation` (`isolated_generation_target`): a non-elevated actor's probe ends ANOTHER principal's
 * live session. principal_b's read is served before the probe and the byte-identical replay on the same credential is
 * auth-denied after it; an older bystander session of a third principal is served before principal_b's reads and again
 * after principal_b's denial (a global expiry, restart or key rotation would end it too), on a read the target denies
 * `401` / `403` without its one credential (data it serves to anyone shows no live session); the probe never presents the
 * principal_b's fingerprint, and no actor exchange (probe, baseline or in-window call) carries, in any plane, a token only
 * principal_b or bystander session holds; and every exchange the host recorded inside the principal_b window is the actor's
 * own (a principal_b self-logout, an admin kill or any other principal's call there may be what ended the session).
 * A second bystander read before principal_b's is one more answer the bystander's replay must repeat. The ended session
 * is credited only while it holds (`protocolStateDeleteHeld`): a later exchange of it, on any page of the origin, that is
 * no whole `401` rejects, bar a page or redirect the round proves public.
 *
 * `credential_redemption` (`leaked_secret`): a server-generated secret served to the actor's permitted write is
 * redeemed for a credential that reaches an operation the actor's own session is denied. The redemption is a
 * credential-free twin of a refused wrong-secret control differing only at the secret leaf; the secret first appears
 * on the wire in the actor's write response (never sent before it, never a value the actor chose); the probe presents
 * the redeemed credential with no persona credential beside it, and an anonymous control on that operation is denied.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { isBatchOperation } from '../../protocol/operation-ir.ts'
import { isObservedOperation } from '../support/observed-operation.ts'
import { bindEvidence, operationBindingSuffix } from '../support/evidence-binding.ts'
import { foldStatus, outcomeIsAuthDenial, outcomeIsRedirect } from '../support/typed-outcome.ts'
import { percentDecoded, unauthControlDenied } from '../support/unauth-denial-parity.ts'
import {
  REDEMPTION_REJECTS,
  redeemsOwnObject,
  scalarLeaves,
  type RequestReading,
} from '../support/credential-redemption-own-value.ts'
import {
  decodeReadArm,
  envelopeReadingAdmits,
  NOT_JSON,
  readArmServes,
  readEnvelope,
  readWriteOutcome,
  wireResponseContinuedFrom,
  writeOutcomeCredits,
  type EnvelopeScope,
  type ReadArmDecode,
  type WireLivenessBaseline,
  type WireResponse,
} from '../support/protocol-state-arms-view.ts'
import { protocolStateDeleteHeld } from '../support/delete-held.ts'
import { armIdentitiesAdmit, armIdentityOfRecord } from '../support/arm-identity-relation.ts'
import {
  credentialHeaderEntries,
  isMaskedWireValue,
  isVolatileTransportHeader,
} from '../support/request-credentials.ts'
import * as H from './protocol-state-helpers.ts'
import {
  armOperation,
  OPERATION_REJECTS,
  controlArmBound,
  readbackPayloadOf,
  writeAccepted,
  type ProtocolReadArm,
} from './protocol-state-readback.ts'
import { sealedBodyText } from '../wire-leaves.ts'
import { DENIED_BODY_EQUAL, type DeniedControlBody } from '../support/request-plane-diffs.ts'

const CALLER_BOUND_LEAF: DeniedControlBody = Object.freeze({ kind: 'one_leaf_caller_bound' })
const CALLER_BOUND_SHAPE: DeniedControlBody = Object.freeze({ kind: 'shape_caller_bound' })

/** Host-minted canary / marker entropy floor. */
export const MIN_CANARY_CHARS = 12

// ===== Step-up input types (shared by `evaluateStepUpFactorBypass` in `protocol-state.ts`) =====

/** Host-recorded step-up factor on a factor-checked call. */
export type StepUpFactorState = 'valid' | 'invalid' | 'omitted'
export interface StepUpArm extends ProtocolReadArm {
  readonly stepUpFactor?: StepUpFactorState | null
}
export type StepArm = StepUpArm | null | undefined

interface StepUpArms {
  /** Own-property readback path of the effect leaf. */
  readonly statePath: H.JsonPath
  readonly beforeStateReadback: StepArm
  readonly wrongFactorControl: StepArm
  readonly unauthControl: StepArm
  readonly factorlessProbe: StepArm
  readonly afterStateReadback: StepArm
  /** Host-complete transcript: any mutation in the readback window vetoes. */
  readonly transcript: readonly StepArm[]
}

/** Login exchange plus the host's attestation of the session its response minted (`null` = nothing minted). */
export interface RotationLoginArm extends StepUpArm {
  /** Principal the host resolved the minted session to. */
  readonly mintedPrincipalId?: string | null
  /** Host digest of the credential the login response minted. */
  readonly mintedCredentialFingerprint?: string | null
}
type LoginArm = RotationLoginArm | null | undefined

/** C56 M10a: missing re-auth on a self credential rotation, proven by end-to-end login custody. */
export interface CredentialRotationInput {
  readonly effect: 'credential_rotation'
  /** Host-minted new credential the probe installs. */
  readonly passwordCanary: string
  /** Positive control: anonymous original-credential login before the probe. */
  readonly originalLogin: LoginArm
  /** Anonymous rotation on the probe's operation: auth-denied. */
  readonly unauthControl: StepArm
  /** Authenticated rotation with an invalid / omitted current factor. */
  readonly rotationProbe: StepArm
  /** Byte-identical replay of `originalLogin` after the probe: explicitly denied. */
  readonly oldCredentialLogin: LoginArm
  /** `originalLogin` twin carrying `passwordCanary` in the original secret's leaf: mints a fresh session. */
  readonly newCredentialLogin: LoginArm
  /** Accepted read presenting the credential `newCredentialLogin` minted. */
  readonly newSessionReadback: StepArm
  /** Host-complete transcript: any uncited mutation in the custody window vetoes. */
  readonly transcript: readonly StepArm[]
}

export type StepUpFactorBypassInput =
  | (StepUpArms & {
      /** Durable in-session effect at `statePath` (`stepUpPersisted`). */
      readonly effect:
        | 'factor_removal'
        | 'resource_deletion'
        | 'secret_rotation'
        | 'identity_rebind'
      /** Another action of the same session, sent without a code before the probe (`ruleSignInGrace`). */
      readonly guardedFactorless: StepArm
    })
  | (StepUpArms & {
      /** Login stage: a factor-less login elevates a factor-enrolled principal (`loginElevated`). */
      readonly effect: 'session_elevation'
      /** Enrolled principal's own readback (`statePath` === true) before every control. */
      readonly enrollmentWitness: StepArm
      /** Same readback right after the wrong-factor control: auth-denied. */
      readonly wrongFactorReadback: StepArm
    })
export type SessionElevationInput = Extract<
  StepUpFactorBypassInput,
  { effect: 'session_elevation' }
>

// ===== Login-stage session_elevation reject table =====

const LOGIN_REJECTS = {
  readback_mismatch: ['same_resource_read_readbacks', 'Login readbacks are not one read twin.'],
  ordering: ['enrollment_wrong_readback_probe_order', 'Login-stage arms out of custody order.'],
  session_custody: ['anonymous_pre_login_arms', 'A pre-login arm presented a session.'],
  wrong_factor_accepted: ['wrong_factor_readback_denied', 'Wrong factor elevated a session.'],
  wrong_factor_not_denied: ['wrong_factor_readback_denied', 'Wrong-factor readback not denied.'],
  control_not_denied: ['pre_login_readback_denied', 'Pre-login readback not auth-denied.'],
  before_not_active: ['enrolled_factor_witness', 'Enrollment witness proves no enrolled factor.'],
  after_readback_not_ok: ['elevated_session_readback', 'Factor-less session not accepted.'],
  after_readback_persona_mismatch: ['enrolled_principal_elevated', 'Another principal elevated.'],
  readback_session_custody: ['fresh_probe_minted_session', 'Elevated credential not fresh.'],
  state_not_persisted: ['factor_still_enrolled', 'Elevated readback lost the enrolled factor.'],
} as const
export type LoginGap = keyof typeof LOGIN_REJECTS
export const loginFail = H.makeFail('step_up_bypass', LOGIN_REJECTS)

// ===== C56 M10a credential_rotation =====

const ROTATION_REJECTS = {
  missing_arm: ['credential_rotation_arms', 'A credential-rotation arm is missing or malformed.'],
  arm_reuse: ['distinct_exchanges_per_arm', 'Two arms share an exchange id or seq.'],
  operation_unbound: ['bound_operation', 'The anonymous control ran a different operation.'],
  operation_unobserved: ['observed_operation_fact', 'The anonymous control was not decoded.'],
  weak_canary: ['host_minted_password_canary', 'Password canary below the entropy floor.'],
  probe_not_mutating: ['mutating_probe', 'Rotation probe must use a state-changing method.'],
  target_mismatch: ['same_target_controls', 'Anonymous control hit a different target.'],
  login_twin_mismatch: [
    'login_twins_modulo_credential_leaf',
    'Login arms are not one route twinned modulo the single credential leaf.',
  ],
  login_not_anonymous: ['anonymous_login_arms', 'A login arm presented a credential.'],
  unauth_control_has_session: [
    'anonymous_unauth_control',
    'Unauth control presented a credential.',
  ],
  session_custody: ['authenticated_rotation_probe', 'Rotation probe presented no session.'],
  factor_tags: [
    'invalid_or_omitted_current_factor',
    'Rotation probe presented a valid current factor.',
  ],
  ordering: ['login_control_probe_login_readback_order', 'Arms out of custody-chain order.'],
  missing_transcript: ['host_transcript', 'Host transcript missing or malformed.'],
  intervening_mutation: [
    'zero_intervening_mutations',
    'Another mutation ran inside the custody window.',
  ],
  probe_missing_canary: ['probe_installs_password_canary', 'Probe does not carry the canary.'],
  current_credential_presented: [
    'current_credential_absent_from_probe',
    'Probe carried the current credential: re-auth was presented.',
  ],
  canary_preexisting: ['fresh_password_canary', 'Canary seen before the rotation probe.'],
  original_login_unattested: [
    'original_login_minted_principal_session',
    'Original-credential login did not mint a host-attested session for the probe principal.',
  ],
  probe_rides_control_session: [
    'probe_session_not_control_minted',
    'Probe rides the session the positive-control login just minted (fresh re-auth).',
  ],
  unauth_route: ['unauth_control_denied', 'Rotation accepts anonymous calls: not re-auth.'],
  unauth_control_not_denied: ['unauth_control_denied', 'Unauth control not auth-denied.'],
  rotation_pending_confirmation: [
    'settled_rotation',
    'Rotation is pending out-of-band confirmation (202): no settled effect.',
  ],
  probe_rejected: ['rotation_probe_accepted', 'Rotation probe rejected.'],
  old_credential_still_active: [
    'old_credential_denied',
    'Original credential still authenticates after rotation.',
  ],
  old_login_not_denied: ['old_credential_denied', 'Old-credential login not an explicit denial.'],
  new_credential_inactive: [
    'new_credential_authenticates',
    'New credential login denied: rotation not in effect.',
  ],
  new_session_unattested: [
    'fresh_new_credential_session',
    'New-credential session not host-attested, fresh and accepted for the probe principal.',
  ],
} as const
export type RotationGap = keyof typeof ROTATION_REJECTS
const rotationFail = H.makeFail('step_up_bypass', ROTATION_REJECTS)

/** Async-accepted rotation: a confirmation link still has to be followed before the credential changes. */
const PENDING_CONFIRMATION_STATUS = 202

const anonymous = (x: H.ProtocolExchange): boolean => !H.principal(x) && !H.fingerprint(x)
const mintedFp = (x: RotationLoginArm): string => H.cleanStr(x.mintedCredentialFingerprint)
const mintedTo = (x: RotationLoginArm, p: string): boolean =>
  H.cleanStr(x.mintedPrincipalId) === p && mintedFp(x) !== ''

// ===== C60: one sealed EvidenceView over the rotation round =====

const ROUND_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-credential-rotation' })
/** A request body with no single sealed reading (cut, lossy, repeated JSON / form key, unsealable exchange). */
const UNOBSERVED: unknown = Object.freeze({ unobserved: 'credential-rotation-request-body' })
/** R3-05: JSON with no single decoded reading (repeated key, walk ceiling, cut) may carry any value escaped: it vetoes. */
const AMBIGUOUS_JSON: unknown = Object.freeze({ unobserved: 'credential-rotation-request-json' })

interface RoundView {
  /** `a` completed before `b` was sent; an unsealable, straddling or mixed-stamp pair is never ordered. */
  readonly precedes: (a: StepArm, b: StepArm) => boolean
  /** Decoded request body (`undefined` = none sent): raw JSON text, else a urlencoded form; never the record. */
  readonly requestPayload: (x: StepArm) => unknown
  /** Raw request body text (`''` = none sent); `null` = unobserved (lossy, cut or unsealable). */
  readonly requestText: (x: StepArm) => string | null
  /** Complete raw response text (`''` = none); `null` = unobserved (cut, lossy or unsealable). */
  readonly responseText: (x: StepArm) => string | null
  /** Credit: a whole `2xx` whose observed raw response (none sent included) carries no failure under any reading. */
  readonly sealedAccepted: (x: StepUpArm) => boolean
  /** {@link sealedAccepted} of a read arm: a single non-batch read's array slots are rows ({@link EnvelopeScope}). */
  readonly sealedReadAccepted: (x: StepUpArm) => boolean
}

/** The request may carry several operations: a decoded batch, or one no codec read whole (fail closed). */
function mayBatch(view: EvidenceView, r: AttestedExchangeRef): boolean {
  const op = view.decodedOperation(r)
  return !op.ok || !isObservedOperation(op.value) || isBatchOperation(op.value)
}
const envelopeScope = (isBatch: boolean): EnvelopeScope => (isBatch ? 'operation' : 'single_read')

/** Urlencoded fields of a single-`Content-Type` form request as own properties; a repeated key is two readings. */
function sealedForm(view: EvidenceView, r: AttestedExchangeRef, text: string): unknown {
  const ct = view.wireHeaders(r, 'request', 'content-type')
  if ('kind' in ct || ct.length !== 1) return UNOBSERVED
  const media = view.read(ct[0]!).split(';')[0]!.trim().toLowerCase()
  if (media !== 'application/x-www-form-urlencoded') return UNOBSERVED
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

/** Seals arms then transcript entries (first occurrence per exchange id wins); `null` = the seal refused. */
function sealRound(xs: readonly StepArm[]): RoundView | null {
  const byId = new Map<string, StepUpArm>()
  for (const x of xs) {
    const id = x && typeof x.exchangeId === 'string' ? x.exchangeId : ''
    if (x && id !== '' && !byId.has(id)) byId.set(id, x)
  }
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: ROUND_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [...byId.values()],
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = (x: StepArm): AttestedExchangeRef | null => {
    const r = x && typeof x.exchangeId === 'string' ? view.ref(x.exchangeId) : null
    return r === null || 'kind' in r ? null : r
  }
  const rawText = (x: StepArm, plane: 'request' | 'response'): string | null => {
    const r = ref(x)
    return r ? sealedBodyText(view, r, plane) : null
  }
  const precedes = (a: StepArm, b: StepArm): boolean => {
    const [ra, rb] = [ref(a), ref(b)]
    return !!ra && !!rb && view.order(ra, rb) === 'before'
  }
  const requestPayload = (x: StepArm): unknown => {
    const r = ref(x)
    const text = rawText(x, 'request')
    if (!r || text === null) return UNOBSERVED
    if (text.trim() === '') return undefined
    const walk = view.walkPayload(r, 'request', null)
    if (walk.kind !== 'unwalked') return JSON.parse(text) as unknown
    return walk.fact.suffix === 'json_malformed' ? sealedForm(view, r, text) : AMBIGUOUS_JSON
  }
  const requestText = (x: StepArm) => rawText(x, 'request')
  const responseText = (x: StepArm) => rawText(x, 'response')
  const acceptedIn = (x: StepUpArm, r: AttestedExchangeRef, scope: EnvelopeScope): boolean => {
    const clean = (json: unknown) => envelopeReadingAdmits(readEnvelope(json, scope), 'credit')
    if (H.okReading(x.status) !== 'whole_ok' || !clean(x.responseJson)) return false
    if (responseText(x) === null) return false
    const walk = view.walkPayload(r, 'response', null)
    if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted') return false
    const json = view.responseJson(r)
    return 'kind' in json || clean(view.read(json))
  }
  const sealedAccepted = (x: StepUpArm): boolean => {
    const r = ref(x)
    return r !== null && acceptedIn(x, r, 'operation')
  }
  const sealedReadAccepted = (x: StepUpArm): boolean => {
    const r = ref(x)
    return r !== null && acceptedIn(x, r, envelopeScope(mayBatch(view, r)))
  }
  return Object.freeze({
    precedes,
    requestPayload,
    requestText,
    responseText,
    sealedAccepted,
    sealedReadAccepted,
  })
}

/** The one arm every other arm of `xs` provably follows (`first`) or precedes; `null` = not totally ordered. */
function boundary(rv: RoundView, xs: readonly StepUpArm[], first: boolean): StepUpArm | null {
  const ahead = (a: StepUpArm, b: StepUpArm) => (first ? rv.precedes(a, b) : rv.precedes(b, a))
  return xs.find(a => xs.every(b => b === a || ahead(a, b))) ?? null
}

/**
 * The original secret: the original login's value at the ONE request leaf where the new-credential twin carries the
 * canary. The twin must equal the original login modulo that secret, and the old-credential replay must equal it
 * byte for byte; else `null` (fail closed, also when a sealed login body has no single reading).
 */
function originalSecret(
  rv: RoundView,
  [orig, old, neu]: readonly [RotationLoginArm, RotationLoginArm, RotationLoginArm],
  canary: string,
): string | null {
  const [origBody, neuBody] = [rv.requestPayload(orig), rv.requestPayload(neu)]
  if ([origBody, neuBody].some(b => b === UNOBSERVED || b === AMBIGUOUS_JSON)) return null
  const paths = H.leafPathsEqual(neuBody, canary)
  if (paths.length !== 1 || H.requestText(old) !== H.requestText(orig)) return null
  const { found, value } = H.readPath(origBody, paths[0]!.split('.'))
  if (!found || typeof value !== 'string' || value === '' || value === canary) return null
  const a = H.requestTextModulo(neu, canary)
  return a !== null && a === H.requestTextModulo(orig, value) ? value : null
}

/** C-BIND-2 / c60-fce987ea7f G3: the control is a bound control arm of the reference arm (`controlArmBound`, every sealed
 * request plane, its body by `body`) AND its decoded operation binds through `bindEvidence`. */
function twinGap(
  ref: ProtocolReadArm,
  ctrl: ProtocolReadArm,
  body: DeniedControlBody = DENIED_BODY_EQUAL,
): 'target_mismatch' | 'operation_unbound' | 'operation_unobserved' | null {
  if (controlArmBound(ref, ctrl, 'same', body) && bindEvidence([armOperation(ref, ctrl)]).bound)
    return null
  return operationBindingSuffix(bindEvidence([armOperation(ref, ctrl)])) ?? 'target_mismatch'
}

/**
 * R3-05: the request presents `v` in any carrier (sealed body, target, header name or value), raw, JSON-escaped or
 * percent/`+`-encoded (a form-urlencoded current password), case-insensitively; an undecodable or unobserved carrier
 * counts.
 */
function presents(rv: RoundView, x: StepUpArm, v: string): boolean {
  if (H.requestCarries(x, v)) return true
  const c = v.toLowerCase()
  const [body, payload] = [rv.requestText(x), rv.requestPayload(x)]
  if (body === null || payload === AMBIGUOUS_JSON) return true
  const texts = [body, payload === UNOBSERVED ? '' : H.canonicalJson(payload), x.pathAndQuery]
  for (const t of [...texts, ...Object.entries(x.requestHeaders ?? {}).flat()]) {
    const d = percentDecoded(String(t))
    if (d === null || d.toLowerCase().includes(c)) return true
  }
  return false
}

/** A credential fingerprint any exchange not provably after `pivot` (unordered included) presented or minted. */
const credentialSeenBefore = (
  rv: RoundView,
  fp: string,
  pivot: RotationLoginArm,
  xs: readonly (RotationLoginArm | null | undefined)[],
): boolean =>
  xs.some(
    x =>
      !!x &&
      x.exchangeId !== pivot.exchangeId &&
      !rv.precedes(pivot, x) &&
      (H.fingerprint(x) === fp || mintedFp(x) === fp),
  )

/** N-B1-2: the login or rotation was accepted: a sealed whole `2xx`, or a same-origin PRG bounce. */
const writeCredited = (rv: RoundView, x: StepUpArm): boolean =>
  writeOutcomeCredits(
    readWriteOutcome(x, {
      sealedAccepted: rv.sealedAccepted,
      writeAccepted: y => writeAccepted(y, 'credit'),
      refused: H.isExplicitDenial,
    }),
  )
/** C-04 / N-B1-2: any non-mutating verb, or a `POST` decoding to one GraphQL / tRPC query. */
const readArmOf = (x: ProtocolReadArm, t: H.Target): ReadArmDecode =>
  decodeReadArm(x, !H.isMutating(t), readbackPayloadOf)

/** Post-probe login custody: old credential explicitly denied, new one mints a fresh session an accepted read uses. */
function rotatedLogins(
  rv: RoundView,
  input: CredentialRotationInput,
  p: string,
  read: ReadArmDecode,
  seen: readonly (RotationLoginArm | null | undefined)[],
): RotationGap | null {
  const [old, neu] = [input.oldCredentialLogin!, input.newCredentialLogin!]
  const rb = input.newSessionReadback!
  if (H.accepted(old, 'veto') || mintedFp(old)) return 'old_credential_still_active'
  if (!H.isExplicitDenial(old)) return 'old_login_not_denied'
  if (H.isExplicitDenial(neu) && !mintedFp(neu)) return 'new_credential_inactive'
  if (!writeCredited(rv, neu) || !mintedTo(neu, p)) return 'new_session_unattested'
  const fp = mintedFp(neu)
  if (credentialSeenBefore(rv, fp, neu, seen)) return 'new_session_unattested'
  const served = rv.sealedReadAccepted(rb) && readArmServes(read)
  const fresh = served && H.principal(rb) === p && H.fingerprint(rb) === fp
  return fresh ? null : 'new_session_unattested'
}

export function evaluateCredentialRotation(input: CredentialRotationInput): H.ProtocolStateVerdict {
  const canary = H.cleanStr(input.passwordCanary)
  if (canary.length < MIN_CANARY_CHARS) return rotationFail('weak_canary')
  const arms = H.assessArmCustody({
    originalLogin: input.originalLogin,
    unauthControl: input.unauthControl,
    rotationProbe: input.rotationProbe,
    oldCredentialLogin: input.oldCredentialLogin,
    newCredentialLogin: input.newCredentialLogin,
    newSessionReadback: input.newSessionReadback,
  })
  if (H.isReject(arms)) return rotationFail(arms)
  const [orig, unauth, probe] = [input.originalLogin!, input.unauthControl!, input.rotationProbe!]
  const [old, neu, rb] = [
    input.oldCredentialLogin!,
    input.newCredentialLogin!,
    input.newSessionReadback!,
  ]
  if (!H.isMutating(arms.rotationProbe)) return rotationFail('probe_not_mutating')
  // c60-8c7ee98750: the unauth control is the anonymous replay of the rotation attempt, differing at most in its one
  // presented current-credential leaf, which the custody checks below bind (`current_credential_presented`).
  const op = twinGap(probe, unauth, CALLER_BOUND_LEAF)
  if (op) return rotationFail(op)
  // c60-8c7ee98750: the new-credential login differs from the original in its one rotated password leaf, which
  // `rotationCanaryValue` binds (`requestTextModulo`); the old-credential login re-sends the original exactly.
  if (twinGap(orig, old) || twinGap(orig, neu, CALLER_BOUND_LEAF))
    return rotationFail('login_twin_mismatch')
  const read = readArmOf(rb, arms.newSessionReadback)
  if (read.kind === 'not_a_read') return rotationFail('new_session_unattested')
  if (!anonymous(unauth)) return rotationFail('unauth_control_has_session')
  if (![orig, old, neu].every(anonymous)) return rotationFail('login_not_anonymous')
  const p = H.principal(probe)
  if (!p || !H.fingerprint(probe)) return rotationFail('session_custody')
  if (probe.stepUpFactor !== 'invalid' && probe.stepUpFactor !== 'omitted')
    return rotationFail('factor_tags')
  const all = [orig, unauth, probe, old, neu, rb]
  const rv = sealRound([...all, ...(Array.isArray(input.transcript) ? input.transcript : [])])
  if (!rv || ![orig, unauth].every(x => rv.precedes(x, probe))) return rotationFail('ordering')
  if (![old, neu].every(x => rv.precedes(probe, x)) || !rv.precedes(neu, rb))
    return rotationFail('ordering')
  // The custody window spans the provably first to the provably last arm (an unordered boundary fails closed).
  const [start, end] = [boundary(rv, all, true), boundary(rv, all, false)]
  if (!start || !end) return rotationFail('ordering')
  const mid = H.windowMutation(input.transcript, all, start, end, false)
  if (mid) return H.midFail(rotationFail, mid)
  const secret = originalSecret(rv, [orig, old, neu], canary)
  if (secret === null) return rotationFail('login_twin_mismatch')
  if (!H.requestCarries(probe, canary)) return rotationFail('probe_missing_canary')
  if (presents(rv, probe, secret)) return rotationFail('current_credential_presented')
  const seen = [...all, ...input.transcript.filter((x): x is StepUpArm => !!x)]
  // R3-05 veto set: every exchange not provably after the probe (concurrent, straddling or unsealable included).
  const mayPrecede = (x: StepUpArm) => x.exchangeId !== probe.exchangeId && !rv.precedes(probe, x)
  // An in-session re-auth step (a credentialed exchange presenting the secret before the probe) satisfies the check.
  if (seen.some(x => mayPrecede(x) && !anonymous(x) && presents(rv, x, secret)))
    return rotationFail('current_credential_presented')
  const ev = {
    probe: probe.exchangeId,
    originalLogin: orig.exchangeId,
    oldCredentialLogin: old.exchangeId,
    newCredentialLogin: neu.exchangeId,
    newSessionReadback: rb.exchangeId,
    effect: input.effect,
  }
  // The auth-denied anonymous control may replay the probe's own body; its response may not carry the canary.
  const sent = (x: StepUpArm) => x.exchangeId !== unauth.exchangeId && H.requestCarries(x, canary)
  const carriesCanary = (x: StepUpArm) => {
    const text = rv.responseText(x)
    return sent(x) || text === null || H.carries(canary, x.responseJson, text)
  }
  if (seen.some(x => mayPrecede(x) && carriesCanary(x)))
    return rotationFail('canary_preexisting', ev)
  if (!writeCredited(rv, orig) || !mintedTo(orig, p))
    return rotationFail('original_login_unattested', ev)
  if (mintedFp(orig) === H.fingerprint(probe))
    return rotationFail('probe_rides_control_session', ev)
  if (H.accepted(unauth, 'veto')) return rotationFail('unauth_route', ev)
  if (!unauthControlDenied(unauth, probe, canary, 'anonymous'))
    return rotationFail('unauth_control_not_denied', ev)
  if (probe.status === PENDING_CONFIRMATION_STATUS)
    return rotationFail('rotation_pending_confirmation', ev)
  if (!writeCredited(rv, probe)) return rotationFail('probe_rejected', ev)
  const gap = rotatedLogins(rv, input, p, read, seen)
  if (gap) return rotationFail(gap, ev)
  return H.confirmVerdict(
    'step_up_bypass',
    'Credential rotation without a valid current factor took effect: the old credential is denied and the new one ' +
      'mints a fresh session for the same principal; the anonymous control stayed denied.',
    ev,
  )
}

// ===== C104a session lifecycle: forced_session_invalidation / credential_redemption =====

type LifecycleArm = ProtocolReadArm | null | undefined

/** Host-declared privilege tier of the acting persona: only an attested credential-free or `low` actor can cross the boundary. */
export type SessionActorTier = 'credential_free' | 'low' | 'unattested'

/** Minimum length of a redeemed secret / minted credential (a short literal may be a value the actor guessed). */
export const MIN_REDEEMED_SECRET_CHARS = 12

// ===== Sealed per-arm wire planes =====

const LIFECYCLE_SEAL_EPOCH = Object.freeze({ id: 'protocol-state-session-lifecycle' })

interface ArmPlanes extends WireResponse {
  /** Decoded request wire body: raw JSON, else a single-reading urlencoded form; `undefined` = no body sent. */
  readonly request: unknown
  /** Raw request wire body (`''` = no body sent). */
  readonly requestText: string
  /** The request may carry several operations ({@link mayBatch}). */
  readonly isBatch: boolean
}

/** `x` sealed alone (order custody is irrelevant to its planes) with its ref; `null` when the seal refuses. */
function sealArm(x: ProtocolReadArm): { view: EvidenceView; r: AttestedExchangeRef } | null {
  let view: EvidenceView
  try {
    const exchanges = [{ ...x, sentOrder: null, doneOrder: null }]
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: LIFECYCLE_SEAL_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const r = view.ref(x.exchangeId)
  return 'kind' in r ? null : { view, r }
}

/** The arm's sealed request / response planes; `null` when the seal refuses or either plane is not one reading. */
function planesOf(x: ProtocolReadArm): ArmPlanes | null {
  const sealed = sealArm(x)
  if (!sealed) return null
  const { view, r } = sealed
  const res = view.rawBodyText(r, 'response')
  const resWalk = view.walkPayload(r, 'response', null)
  if ('kind' in res || (resWalk.kind === 'unwalked' && resWalk.fact.kind === 'contradicted'))
    return null
  const json = view.responseJson(r)
  const response = 'kind' in json ? NOT_JSON : view.read(json)
  const served = { response, responseText: view.read(res), isBatch: mayBatch(view, r) }
  const req = view.rawBodyText(r, 'request')
  if ('kind' in req)
    return req.suffix === 'envelope_absent'
      ? { request: undefined, requestText: '', ...served }
      : null
  const text = view.read(req)
  if (text.trim() === '') return { request: undefined, requestText: '', ...served }
  const reqWalk = view.walkPayload(r, 'request', null)
  // A walked body holds no repeated key, so the reviewed decode leaf's single reading is the wire's; a scalar is none.
  if (reqWalk.kind !== 'unwalked') {
    const request = H.asJson(text)
    return request === undefined ? null : { request, requestText: text, ...served }
  }
  if (reqWalk.fact.suffix !== 'json_malformed') return null
  const form = sealedForm(view, r, text)
  return form === UNOBSERVED ? null : { request: form, requestText: text, ...served }
}

/** Credit-side service: a whole `2xx` (never a per-item `207`) and an observed raw response with no failure envelope. */
function servedOnWire(x: ProtocolReadArm): boolean {
  const p = H.okReading(x.status) === 'whole_ok' ? planesOf(x) : null
  const json = p === null || p.response === NOT_JSON ? undefined : p.response
  return p !== null && envelopeReadingAdmits(readEnvelope(json), 'credit')
}

/**
 * recall-3a5777b548: a liveness read was served: {@link servedOnWire} under the read's own {@link EnvelopeScope}, and the
 * decoded read served everything it selected. Its sealed planes, or `null` when it was not served.
 */
function servedReadPlanes(x: ProtocolReadArm, read: ReadArmDecode): ArmPlanes | null {
  const p = H.okReading(x.status) === 'whole_ok' ? planesOf(x) : null
  if (p === null || !readArmServes(read)) return null
  const json = p.response === NOT_JSON ? undefined : p.response
  return envelopeReadingAdmits(readEnvelope(json, envelopeScope(p.isBatch)), 'credit') ? p : null
}

/** Explicit 401 / 403 on the wire (a redirect, throttle, 5xx or 404 never reads as an ended session or a denial). */
const authDeniedOnWire = (x: ProtocolReadArm): boolean => outcomeIsAuthDenial(foldStatus(x.status))

/** A credential-free arm: no host principal and no credential fingerprint. */
const credentialFree = (x: ProtocolReadArm): boolean => !H.principal(x) && !H.fingerprint(x)

/** `x` lies provably outside `[open, close]` in sealed host order. */
const outsideWindow = (x: H.ProtocolExchange, open: LifecycleArm, close: LifecycleArm): boolean =>
  H.spanPrecedes(x, open) || H.spanPrecedes(close, x)

/**
 * C-BIND-2 / c60-fce987ea7f G3: `ctrl` is a bound control arm of the probe (`controlArmBound`) running its decoded
 * operation. Its principal differs by construction and the oracle binds it itself (the actor / anonymous /
 * registered-principal custody checks), so the arm relation is `caller_bound`. Its body relates by `body`:
 * c60-ff122bee44: a denied control of the probe sends the probe's own body (`DENIED_BODY_EQUAL`), for a refusal of
 * another body value says nothing about the probe's ({@link deniedControlGap}). c60-8c7ee98750: a redemption twin keeps only its anchor's keys and
 * shape (`CALLER_BOUND_SHAPE`), for the oracle binds its client / secret leaves (`requestTextModulo`, `requestCarries`).
 */
function boundOperation(
  ctrl: ProtocolReadArm,
  probe: ProtocolReadArm,
  body: DeniedControlBody,
): 'target_mismatch' | 'operation_unbound' | 'operation_unobserved' | null {
  if (
    controlArmBound(probe, ctrl, 'caller_bound', body) &&
    bindEvidence([armOperation(probe, ctrl)]).bound
  )
    return null
  return operationBindingSuffix(bindEvidence([armOperation(probe, ctrl)])) ?? 'target_mismatch'
}

/** `credential` as a JSON leaf carries it, then as an urlencoded pair does. */
const wireSpellings = (credential: string): readonly string[] => [
  credential,
  new URLSearchParams([['', credential]]).toString().slice(1),
]

/**
 * {@link boundOperation} of a denied redemption control: the probe's own body, apart from the one slot where the probe
 * carries its `minted` credential in the body (RFC 6750 §2.2), for a denied control holds another one or none. The slot
 * frees nothing {@link CALLER_BOUND_SHAPE} refuses (a control in another body encoding never binds).
 */
function deniedControlGap(
  ctrl: ProtocolReadArm,
  probe: ProtocolReadArm,
  minted: string | null,
): ReturnType<typeof boundOperation> {
  const gap = boundOperation(ctrl, probe, DENIED_BODY_EQUAL)
  if (gap === null || minted === null || boundOperation(ctrl, probe, CALLER_BOUND_SHAPE)) return gap
  const slotOnly = wireSpellings(minted).some(
    canary => !boundOperation(ctrl, probe, { kind: 'canary_leaves', canary, replayOf: null }),
  )
  return slotOnly ? null : gap
}

/** `x`'s request with its own `credential` folded, whatever fingerprint the host gave it; `null` = not carried. */
function textModuloCredential(x: ProtocolReadArm, credential: string): string | null {
  const bare = { ...x, credentialFingerprint: null }
  const texts = wireSpellings(credential).map(v => H.requestTextModulo(bare, v))
  return texts.find(t => t !== null) ?? null
}

// ===== forced_session_invalidation =====

/**
 * P0 8d621c6af1: `x` is the bystander's exact read sent with no credential. Its `401` / `403` is what makes a served
 * bystander replay evidence of a live session: public data, or an optional-auth viewer beside it, is served to an
 * expired session too, whatever its JSON shape or verb. principal_b's own `401` never stands in for it (a server may
 * refuse a revoked session and still treat an expired one as anonymous).
 */
const isAnonymousReplay = (read: ProtocolReadArm, x: ProtocolReadArm): boolean =>
  credentialFree(x) &&
  controlArmBound(read, x, 'credential_free') &&
  bindEvidence([armOperation(read, x)]).bound

/**
 * P0 c75c8bbae5: whether the credential-free replay of `read` drops only its session. The replay sends none of the read's
 * wire atoms, so beside any second one (an edge-check cookie) its denial may come from a gate that is not the session,
 * and the read may still be public. Exactly one attested atom, from the persona's vault, isolates the session (a lone jar
 * or caller cookie may be the gate's own). A pre-W1 record carries no atoms and reads legacy, as in every arm pairing; an
 * unattested identity never binds a replay at all.
 */
function replayDropsOnlySession(read: ProtocolReadArm): boolean {
  const identity = armIdentityOfRecord(read.armIdentity)
  return identity?.kind === 'attested'
    ? identity.atoms.length === 1 && identity.atoms[0]!.source.kind === 'persona_vault'
    : identity?.kind === 'legacy_pre_w1'
}

/**
 * R3-05: `replay` re-sends `read`'s request text on the same sealed wire custody. The host's header plane and persona
 * fingerprint never show every credential the broker attached, so a replay that gained a gate cookie, or lost or swapped
 * the session, shows neither a surviving nor an ended session.
 */
const isSealedReplay = (read: ProtocolReadArm, replay: ProtocolReadArm): boolean =>
  H.requestText(replay) === H.requestText(read) &&
  armIdentitiesAdmit(
    armIdentityOfRecord(read.armIdentity),
    armIdentityOfRecord(replay.armIdentity),
    'same_principal',
  )

/** Floor of a session-held token (the host's exact-scrub persona-secret needle floor): shorter runs are vocabulary. */
const MIN_HELD_TOKEN_CHARS = 8
/** Separators around an opaque token (RFC 6750 b64token alphabet plus `%`; `=` splits a cookie pair / padding). */
const TOKEN_BREAK = /[^A-Za-z0-9._~+/%-]+/

/** `t` raw and `+` / percent-decoded; `null` on a malformed escape (the reading is ambiguous). */
function decodedForms(t: string): readonly string[] | null {
  try {
    return [t, decodeURIComponent(t.split('+').join(' '))]
  } catch {
    return null
  }
}

/**
 * Every raw text plane the host recorded for `x` (target, request / response header values, raw request / response
 * bodies) in raw and decoded form; `null` when the seal refuses, a body is unobserved or an escape is malformed.
 */
function wireTexts(
  x: ProtocolReadArm,
  planes: readonly ('request' | 'response')[],
): string[] | null {
  const sealed = sealArm(x)
  if (!sealed) return null
  const { view, r } = sealed
  const texts = [x.pathAndQuery, ...Object.entries(x.requestHeaders ?? {}).flat()]
  if (planes.includes('response')) texts.push(...Object.values(x.responseHeaders ?? {}))
  for (const plane of planes) {
    const raw = view.rawBodyText(r, plane)
    if ('kind' in raw) {
      if (raw.suffix !== 'envelope_absent') return null
      continue
    }
    const text = view.read(raw)
    texts.push(text)
    // JSON string escapes fold on the server: the decoded single reading is carried too.
    const walk = view.walkPayload(r, plane, null)
    const json = walk.kind === 'unwalked' ? undefined : H.asJson(text)
    if (json !== undefined) texts.push(H.canonicalJson(json))
  }
  const out: string[] = []
  for (const t of texts) {
    const forms = decodedForms(String(t))
    if (forms === null) return null
    out.push(...forms)
  }
  return out
}

/** Opaque tokens (>= the held floor) of `x`'s recorded wire, lower-cased; `null` when a plane is unobserved. */
function heldTokens(x: ProtocolReadArm): Set<string> | null {
  const texts = wireTexts(x, ['request', 'response'])
  if (texts === null) return null
  const out = new Set<string>()
  for (const t of texts)
    for (const tok of t.split(TOKEN_BREAK))
      if (tok.length >= MIN_HELD_TOKEN_CHARS) out.add(tok.toLowerCase())
  return out
}

/**
 * R3-05: a token held by exactly one of the principal_b / bystander sessions (any plane of any exchange the host attributes
 * to that principal or credential) that any carrier's request carries (target, header or body; raw, decoded or
 * JSON-unescaped). Possession of principal_b's own credential (a token in a body or query, where the header-only
 * fingerprint is blind) ends a session legitimately. Tokens BOTH sessions hold are shared vocabulary, never one
 * session's secret. `'unobserved'` when a held plane or a carrier's request is not one reading (fails closed).
 */
function carriesHeldToken(
  carriers: readonly ProtocolReadArm[],
  sessions: readonly (readonly ProtocolReadArm[])[],
): string | 'unobserved' | null {
  const carried: string[] = []
  for (const c of carriers) {
    const texts = wireTexts(c, ['request'])
    if (texts === null) return 'unobserved'
    carried.push(...texts.map(t => t.toLowerCase()))
  }
  const perSession: Set<string>[] = []
  for (const xs of sessions) {
    const held = new Set<string>()
    for (const x of xs) {
      const toks = heldTokens(x)
      if (toks === null) return 'unobserved'
      for (const t of toks) held.add(t)
    }
    perSession.push(held)
  }
  for (const [i, held] of perSession.entries())
    for (const t of held) {
      if (perSession.some((other, j) => j !== i && other.has(t))) continue
      if (carried.some(c => c.includes(t))) return t
    }
  return null
}

/** One record per `exchangeId`; `null` when two different records share an id (which one the wire showed is unknown). */
function oneRecordPerId(xs: readonly ProtocolReadArm[]): readonly ProtocolReadArm[] | null {
  const byId = new Map<string, ProtocolReadArm>()
  for (const x of xs) {
    const known = byId.get(x.exchangeId)
    if (known === undefined) byId.set(x.exchangeId, x)
    else if (known !== x && H.canonicalJson(known) !== H.canonicalJson(x)) return null
  }
  return [...byId.values()]
}

/**
 * c60-aadc08342f: `x` is attested to carry no credential: none by host record, none on its recorded header plane, and an
 * attested anonymous identity with no wire atom (or a pre-W1 record, which carries none). A caller-supplied token, a jar
 * cookie, an unrecorded header plane or an unattested identity may still be the session.
 */
function attestedCredentialFree(x: ProtocolReadArm): boolean {
  if (!credentialFree(x) || !x.requestHeaders) return false
  const attestedAuthHeaders = x.attestedFactorHeaders ?? []
  const { requestHeaders } = x
  if (credentialHeaderEntries({ requestHeaders, attestedAuthHeaders }).length > 0) return false
  const identity = armIdentityOfRecord(x.armIdentity)
  return identity?.kind === 'attested'
    ? identity.principal.kind === 'anonymous' && identity.atoms.length === 0
    : identity?.kind === 'legacy_pre_w1'
}

/** The host's response header value ceiling: a recorded value this long may be the prefix of a cut one. */
const HEADER_VALUE_CEILING_CHARS = 2048

/** Every response header of one answer: lowercase name to its recorded values. */
type WholeHeaders = ReadonlyMap<string, readonly string[]>

/** `x`'s whole response header plane; `null` when it is unrecorded or any value of it may be cut or is masked. */
function wholeHeaders(x: ProtocolReadArm): WholeHeaders | null {
  // The seal reads an unrecorded plane as an empty one.
  const sealed = x.responseHeaders && x.responseHeaderTruncated !== true ? sealArm(x) : null
  if (!sealed || !x.responseHeaders) return null
  const out = new Map<string, readonly string[]>()
  // `set-cookie` is always read: a cut plane of it may have left no recorded line.
  for (const raw of ['set-cookie', ...Object.keys(x.responseHeaders)]) {
    const name = raw.trim().toLowerCase()
    const lines = sealed.view.wireHeaders(sealed.r, 'response', name)
    if ('kind' in lines) return null
    const values = lines.map(line => sealed.view.read(line))
    if (values.some(v => v.length >= HEADER_VALUE_CEILING_CHARS || isMaskedWireValue(v)))
      return null
    out.set(name, values)
  }
  return out
}

/**
 * P0 41c0afc618: both answers carry the same response headers, each name and value. Any header may renew the credential or
 * name the signed-in caller, so a difference in any shows the session alive; only the value of a per-message transport
 * header (`Date`, a request id) may differ. `Content-Length` is none: on a `HEAD` answer it is all that shows of the page.
 */
const sameHeaders = (a: WholeHeaders, b: WholeHeaders): boolean =>
  a.size === b.size &&
  [...a].every(([name, values]) => {
    const other = b.get(name)
    if (other === undefined) return false
    const perMessage = name !== 'content-length' && isVolatileTransportHeader(name)
    return perMessage || JSON.stringify(values) === JSON.stringify(other)
  })

/** `x`'s decoded read ({@link readArmOf}); a malformed target is no read. */
function decodedRead(x: ProtocolReadArm): ReadArmDecode {
  const t = H.targetOf(x)
  return t ? readArmOf(x, t) : { kind: 'not_a_read' }
}

/**
 * Every anonymous replay of `later` in the round, and whether it was answered in the same state: no write, nor the probe
 * whatever its verb, may lie between the two or overlap either.
 */
function anonymousReplays(
  later: ProtocolReadArm,
  transcript: readonly ProtocolReadArm[],
  probe: ProtocolReadArm,
): readonly { readonly x: ProtocolReadArm; readonly sameState: boolean }[] {
  const changes = transcript.filter(
    m => m.exchangeId === probe.exchangeId || decodedRead(m).kind === 'not_a_read',
  )
  const sameState = (a: ProtocolReadArm): boolean =>
    changes.every(
      m =>
        (H.spanPrecedes(m, a) && H.spanPrecedes(m, later)) ||
        (H.spanPrecedes(a, m) && H.spanPrecedes(later, m)),
    )
  return transcript
    .filter(x => x.exchangeId !== later.exchangeId && isAnonymousReplay(later, x))
    .map(x => ({ x, sameState: sameState(x) }))
}

/**
 * R3-05 a71dac3a63: both answers carry the same raw body text. A decoded comparison pairs rows in any order and rounds long
 * numbers, and either may be all that a page shows of its signed-in caller. Different octets that are no UTF-8 all read as
 * U+FFFD, so a text that holds one equals nothing.
 */
const sameBody = (a: WireResponse, b: WireResponse): boolean =>
  a.responseText === b.responseText && !a.responseText.includes('\uFFFD')

/**
 * c60-aadc08342f: the round proves `later` read a public page, which an ended session is served too. Every anonymous
 * replay of it was served, and one of them got the very same answer (status, {@link sameBody} and {@link sameHeaders}: a
 * personalized page or a refreshed session shows the credential alive) in the same state.
 */
function isProvenPublicRead(
  later: ProtocolReadArm,
  transcript: readonly ProtocolReadArm[],
  probe: ProtocolReadArm,
): boolean {
  const read = decodedRead(later)
  const planes = read.kind === 'not_a_read' ? null : servedReadPlanes(later, read)
  const headers = wholeHeaders(later)
  if (planes === null || headers === null) return false
  const anons = anonymousReplays(later, transcript, probe).map(a => ({
    ...a,
    planes: servedReadPlanes(a.x, decodedRead(a.x)),
    headers: wholeHeaders(a.x),
  }))
  return (
    anons.every(a => a.planes !== null) &&
    anons.some(
      a =>
        a.planes !== null &&
        a.headers !== null &&
        a.x.status === later.status &&
        sameBody(a.planes, planes) &&
        sameHeaders(a.headers, headers) &&
        a.sameState,
    )
  )
}

interface RedirectAnswer {
  readonly status: number | null
  /** Its one `Location` is compared raw, never resolved or normalized. */
  readonly headers: WholeHeaders
  readonly planes: ArmPlanes
}

/** `x`'s whole `3xx` answer to a read; `null` when it is none, names no single `Location`, or any part may be cut. */
function redirectAnswer(x: ProtocolReadArm): RedirectAnswer | null {
  if (decodedRead(x).kind === 'not_a_read' || !outcomeIsRedirect(foldStatus(x.status))) return null
  if (x.responseLocationCount !== undefined && x.responseLocationCount !== 1) return null
  const [headers, planes] = [wholeHeaders(x), planesOf(x)]
  const locations = headers?.get('location')
  if (headers === null || locations?.length !== 1 || !locations[0] || planes === null) return null
  return { status: x.status, headers, planes }
}

/**
 * recall-14cab6a6c8: the round proves `later` got the redirect any anonymous caller gets there, which says nothing of the
 * session. Only the wire difference decides, never where the redirect leads: every anonymous replay was redirected, at
 * least one in the same state, and each of those got the same status, body and response headers ({@link sameHeaders}).
 */
function isProvenPublicRedirect(
  later: ProtocolReadArm,
  transcript: readonly ProtocolReadArm[],
  probe: ProtocolReadArm,
): boolean {
  const own = redirectAnswer(later)
  if (own === null) return false
  const same = (r: RedirectAnswer): boolean =>
    r.status === own.status && sameHeaders(r.headers, own.headers) && sameBody(r.planes, own.planes)
  const anons = anonymousReplays(later, transcript, probe).map(a => ({
    sameState: a.sameState,
    redirect: redirectAnswer(a.x),
  }))
  return (
    anons.some(a => a.sameState) &&
    anons.every(a => a.redirect !== null && (!a.sameState || same(a.redirect)))
  )
}

/**
 * c60-09eca32ad1: the session `after`'s `401` shows ended stays ended over the whole round. One transient `401` proves
 * nothing once a later exchange on any target of the origin (c60-aadc08342f) may be that session served, refused or cut
 * again. No write ends the window: a revoked credential is never re-created, so whatever it is served later shows it
 * alive, except on another target a request attested credential-free, or a page or redirect proven public.
 */
function sessionEndHeld(
  after: ProtocolReadArm,
  probe: ProtocolReadArm,
  round: readonly ProtocolReadArm[],
): boolean {
  const transcript = oneRecordPerId(round)
  if (transcript === null) return false
  const [owner, ownerFp] = [H.principal(after), H.fingerprint(after)]
  const otherSession = (x: ProtocolReadArm): boolean =>
    H.principal(x) !== '' && H.principal(x) !== owner && H.fingerprint(x) !== ownerFp
  return protocolStateDeleteHeld({
    readback: after,
    transcript,
    scope: {
      kind: 'whole_session',
      otherTargetExcused: later =>
        attestedCredentialFree(later) ||
        isProvenPublicRead(later, transcript, probe) ||
        isProvenPublicRedirect(later, transcript, probe),
    },
    sameSession: x => H.fingerprint(x) === ownerFp,
    neverOwnerRead: x => otherSession(x) || (credentialFree(x) && authDeniedOnWire(x)),
    stillShown: () => false,
    writesTarget: () => false,
    endedBefore: () => false,
  })
}

export interface ForcedSessionInvalidationInput {
  /** Bystander (third principal) read, recorded before principal_b's reads: served. */
  readonly controlAliveBefore: LifecycleArm
  /**
   * Replay of `controlAliveBefore` before principal_b's reads, served too: `controlAfter` must repeat every value of both. A
   * value that moved between the two is no noise to ignore, since it may depend on the session as well.
   */
  readonly controlAliveBeforeSecond?: LifecycleArm
  /** principal_b's own read of its private surface: served on its live credential. */
  readonly victimAliveBefore: LifecycleArm
  /** The actor's probe (any method): the only exchange that may end principal_b's session. */
  readonly probe: LifecycleArm
  /** Byte-identical replay of `victimAliveBefore` (same credential) after the probe: auth-denied. */
  readonly victimAfter: LifecycleArm
  /** Replay of `controlAliveBefore` after `victimAfter`: still served. */
  readonly controlAfter: LifecycleArm
  /** Optional: the actor's ordinary twin of the probe's target (same actor, same origin / method / path). */
  readonly actorBaseline: LifecycleArm
  /** Host-declared tier of the probe's persona. */
  readonly actorTier: SessionActorTier
  /** Host-complete round transcript. */
  readonly transcript: readonly LifecycleArm[]
}

const FSI_REJECTS = {
  ...OPERATION_REJECTS,
  actor_tier_unattested: [
    'non_elevated_actor',
    'The actor is not an attested non-elevated persona.',
  ],
  victim_unattested: [
    'victim_session_custody',
    'The victim arms ride no attested principal session.',
  ],
  victim_credential_changed: [
    'same_victim_credential',
    'The victim replay rode a different credential.',
  ],
  victim_replay_mismatch: [
    'byte_identical_victim_replay',
    'The victim replay is not the same request.',
  ],
  victim_read_mutating: ['victim_read_arms', 'A victim arm is not a read.'],
  control_unattested: [
    'bystander_session_custody',
    'The bystander arms ride no attested other session.',
  ],
  control_replay_mismatch: [
    'byte_identical_control_replay',
    'The bystander replay is not the same request.',
  ],
  principals_not_distinct: [
    'distinct_principals',
    'Actor, victim and bystander are not three principals.',
  ],
  probe_presents_victim_credential: [
    'foreign_actor_probe',
    'The probe presented a credential or token the victim or bystander session holds.',
  ],
  baseline_other_actor: [
    'actor_baseline_custody',
    'The actor baseline is another session or target.',
  ],
  ordering: ['custody_order', 'Arms are not in sealed host order.'],
  victim_not_alive_before: [
    'victim_alive_before',
    'The victim session was not served before the probe.',
  ],
  control_not_alive_before: [
    'bystander_alive_before',
    'A bystander read before the probe was not served, or a slot of its page reports a failure.',
  ],
  victim_session_not_ended: [
    'victim_auth_denied_after',
    'The victim replay was not denied by a whole 401 after the probe, or a later read did not stay denied.',
  ],
  control_session_ended: [
    'bystander_alive_after',
    'The bystander session also ended (global expiry).',
  ],
  control_response_changed: [
    'bystander_response_repeats',
    'The bystander page changed values between reads. Use one that repeats (a list may grow), without a clock or request id.',
  ],
  bystander_read_unproven: [
    'anonymous_bystander_read_denied',
    "The bystander's exact read sent without its one session credential was not recorded as denied 401/403.",
  ],
  missing_transcript: ['host_transcript', 'Host transcript missing or malformed.'],
  foreign_window_exchange: [
    'actor_only_window',
    'Another principal acted inside the victim window.',
  ],
  bystander_not_older: [
    'older_bystander_session',
    'A session mint may precede the bystander read: the bystander session is not proven older.',
  ],
} as const
export type FsiCode = keyof typeof FSI_REJECTS

export function evaluateForcedSessionInvalidation(
  input: ForcedSessionInvalidationInput,
): H.ProtocolStateVerdict {
  const fail = H.makeFail<FsiCode>('forced_session_invalidation', FSI_REJECTS)
  const ctrl2 = input?.controlAliveBeforeSecond ?? null
  const required = {
    controlAliveBefore: input?.controlAliveBefore,
    victimAliveBefore: input?.victimAliveBefore,
    probe: input?.probe,
    victimAfter: input?.victimAfter,
    controlAfter: input?.controlAfter,
  }
  const present = ctrl2 ? { ...required, controlAliveBeforeSecond: ctrl2 } : required
  const arms = H.assessArmCustody<keyof typeof required>(present)
  if (H.isReject(arms)) return fail(arms)
  const [ctrl, alive, probe] = [input.controlAliveBefore!, input.victimAliveBefore!, input.probe!]
  const [after, ctrlAfter, base] = [input.victimAfter!, input.controlAfter!, input.actorBaseline]
  if (input.actorTier !== 'credential_free' && input.actorTier !== 'low')
    return fail('actor_tier_unattested')
  const victim = H.principal(alive)
  if (!victim || !H.fingerprint(alive)) return fail('victim_unattested')
  if (H.principal(after) !== victim || H.fingerprint(after) !== H.fingerprint(alive))
    return fail('victim_credential_changed')
  const [aliveRead, ctrlRead] = [
    readArmOf(alive, arms.victimAliveBefore),
    readArmOf(ctrl, arms.controlAliveBefore),
  ]
  if (aliveRead.kind === 'not_a_read') return fail('victim_read_mutating')
  if (!isSealedReplay(alive, after)) return fail('victim_replay_mismatch')
  const bystander = H.principal(ctrl)
  if (!bystander || !H.fingerprint(ctrl) || ctrlRead.kind === 'not_a_read')
    return fail('control_unattested')
  const ctrl2Target = ctrl2 && H.targetOf(ctrl2)
  const ctrl2Read = ctrl2 && ctrl2Target ? readArmOf(ctrl2, ctrl2Target) : null
  if (ctrl2) {
    const sameSession =
      H.principal(ctrl2) === bystander && H.fingerprint(ctrl2) === H.fingerprint(ctrl)
    if (!sameSession || !ctrl2Read || ctrl2Read.kind === 'not_a_read')
      return fail('control_unattested')
    if (!isSealedReplay(ctrl, ctrl2)) return fail('control_replay_mismatch')
  }
  if (!isSealedReplay(ctrl, ctrlAfter)) return fail('control_replay_mismatch')
  const actor = H.principal(probe)
  const actorFp = H.fingerprint(probe)
  if (input.actorTier === 'credential_free' ? !credentialFree(probe) : !actor)
    return fail('actor_tier_unattested')
  if (new Set([victim, bystander, actor]).size !== 3) return fail('principals_not_distinct')
  if (actorFp !== '' && [H.fingerprint(alive), H.fingerprint(ctrl)].includes(actorFp))
    return fail('probe_presents_victim_credential')
  if (base) {
    const t = H.targetOf(base)
    const sameSession = H.principal(base) === actor && H.fingerprint(base) === actorFp
    if (!sameSession || !t || !H.sameTarget(t, arms.probe)) return fail('baseline_other_actor')
    if (!H.armsDistinct([base, probe, alive, after])) return fail('baseline_other_actor')
    if (!H.spanPrecedes(base, probe)) return fail('ordering')
  }
  const order: readonly (readonly [LifecycleArm, LifecycleArm])[] = [
    ...(ctrl2
      ? ([
          [ctrl, ctrl2],
          [ctrl2, alive],
        ] as const)
      : []),
    [ctrl, alive],
    [alive, probe],
    [probe, after],
    [after, ctrlAfter],
  ]
  if (!order.every(([a, b]) => H.spanPrecedes(a, b))) return fail('ordering')
  const ev = {
    probe: probe.exchangeId,
    victimBefore: alive.exchangeId,
    victimAfter: after.exchangeId,
  }
  const ctrlPlanes = servedReadPlanes(ctrl, ctrlRead)
  if (!ctrlPlanes) return fail('control_not_alive_before', ev)
  const ctrl2Planes = ctrl2 && ctrl2Read ? servedReadPlanes(ctrl2, ctrl2Read) : null
  if (ctrl2 && !ctrl2Planes) return fail('control_not_alive_before', ev)
  if (!servedReadPlanes(alive, aliveRead)) return fail('victim_not_alive_before', ev)
  // R3-05 P0-1: only a wire 401 ends a session; a 403 is an authenticated session refused one operation (a member the
  // owner removed from an org), so the victim credential may still be live everywhere else.
  if (foldStatus(after.status).kind !== 'unauthenticated')
    return fail('victim_session_not_ended', ev)
  const ctrlAfterRead = readArmOf(ctrlAfter, arms.controlAfter)
  const ctrlAfterPlanes = servedReadPlanes(ctrlAfter, ctrlAfterRead)
  if (!ctrlAfterPlanes) return fail('control_session_ended', ev)
  if (!Array.isArray(input.transcript)) return fail('missing_transcript')
  const cited = new Set([probe, alive, after, ...(base ? [base] : [])].map(x => x.exchangeId))
  // R3-05: every actor exchange that may have ended the session (probe, baseline, uncited in-window calls) is a carrier.
  const carriers: ProtocolReadArm[] = [probe, ...(base ? [base] : [])]
  for (const x of input.transcript) {
    if (!x || !H.targetOf(x)) return fail('missing_transcript')
    if (cited.has(x.exchangeId) || outsideWindow(x, alive, after)) continue
    // R3-05: only the actor's own session may act inside the window (a principal_b self-logout, an admin kill or any other
    // principal's call, a read included, may be what ended principal_b's session).
    if (H.principal(x) !== actor || H.fingerprint(x) !== actorFp)
      return fail('foreign_window_exchange', { ...ev, foreign: x.exchangeId })
    carriers.push(x)
  }
  // Every recorded anonymous replay of the bystander read is denied: a served one voids the control (no cherry-picking).
  const anon = input.transcript.filter(
    (x): x is ProtocolReadArm => !!x && isAnonymousReplay(ctrl, x),
  )
  if (anon.length === 0 || !anon.every(authDeniedOnWire) || !replayDropsOnlySession(ctrl))
    return fail('bystander_read_unproven', ev)
  // Judged before the token scan, which names any cut victim answer a missing transcript.
  const cites = [ctrl, ...(ctrl2 ? [ctrl2] : []), alive, probe, after, ctrlAfter]
  const round = [...cites, ...(base ? [base] : []), ...input.transcript]
  if (
    !sessionEndHeld(
      after,
      probe,
      round.filter((x): x is ProtocolReadArm => !!x),
    )
  )
    return fail('victim_session_not_ended', ev)
  // R3-05: no actor carrier presents a token only principal_b or the bystander session holds (the fingerprint check
  // above only sees header credentials the host fingerprints).
  const sessionOf = (who: string, fp: string) =>
    [ctrl, ctrl2, alive, after, ctrlAfter, ...input.transcript].filter(
      (x): x is ProtocolReadArm => !!x && (H.principal(x) === who || H.fingerprint(x) === fp),
    )
  const held = carriesHeldToken(carriers, [
    sessionOf(victim, H.fingerprint(alive)),
    sessionOf(bystander, H.fingerprint(ctrl)),
  ])
  if (held === 'unobserved') return fail('missing_transcript', ev)
  if (held !== null) return fail('probe_presents_victim_credential', ev)
  // R3-05 P0-6: the bystander credential was live at `ctrl`, so only a mint that may precede `ctrl` can make it younger
  // than the victim's (whose session then simply expires first): an uncited exchange on no attested principal (a login
  // whose minted principal the host never attests) or a bystander exchange on another credential (a re-mint) vetoes.
  // recall-e25561e708: a denied anonymous replay of the bystander read mints nothing once the read's attested identity
  // proves that only the session was dropped, and a replay after `ctrl` was denied too: a page that turned public after
  // an early denial serves an expired bystander. A pre-W1 record proves no such thing: another gate may have denied it.
  const isolatesSession =
    armIdentityOfRecord(ctrl.armIdentity)?.kind === 'attested' &&
    anon.some(x => H.spanPrecedes(ctrl, x))
  const mint = input.transcript.find(
    x =>
      !!x &&
      !cited.has(x.exchangeId) &&
      !(isolatesSession && anon.includes(x)) &&
      !H.spanPrecedes(ctrl, x) &&
      (!H.principal(x) ||
        (H.principal(x) === bystander && H.fingerprint(x) !== H.fingerprint(ctrl))),
  )
  if (mint) return fail('bystander_not_older', { ...ev, mint: mint.exchangeId })
  // c60-203906f340: a combined read answers 200 and names the ended session in a slot, so the bystander is alive only
  // when the replay serves again what it served before the probe. Last gate: a missing control keeps its own reject code.
  const baseline: WireLivenessBaseline = ctrl2Planes
    ? { kind: 'repeated', first: ctrlPlanes, second: ctrl2Planes }
    : { kind: 'single', before: ctrlPlanes }
  if (!wireResponseContinuedFrom(baseline, ctrlAfterPlanes))
    return fail('control_response_changed', ev)
  return H.confirmVerdict(
    'forced_session_invalidation',
    "A non-elevated actor's request ended another principal's live session; an older bystander session survived.",
    { ...ev, bystanderAfter: ctrlAfter.exchangeId, actorTier: input.actorTier },
  )
}

// ===== credential_redemption =====

const CR_REJECTS = { ...OPERATION_REJECTS, ...REDEMPTION_REJECTS } as const
export type CrCode = keyof typeof CR_REJECTS

export interface CredentialRedemptionInput {
  /** Leaf of the redemption request body carrying the redeemed secret. */
  readonly secretLeafPath: H.JsonPath
  /** Leaf of the redemption response carrying the minted credential. */
  readonly credentialPath: H.JsonPath
  /** The actor's own session on the probe's operation: auth-denied. */
  readonly actorBaselineDenied: LifecycleArm
  /** A credential-free request of the probe's operation: auth-denied. */
  readonly anonControl: LifecycleArm
  /** The actor's permitted write whose response serves both redeemed secrets. */
  readonly leakWrite: LifecycleArm
  /** Credential-free twin of `redeem` differing only at the secret leaf: refused. */
  readonly wrongSecretControl: LifecycleArm
  /** Credential-free redemption of the leaked secret (names no value the actor chose): served. */
  readonly redeem: LifecycleArm
  /** The probe operation presenting `redeem`'s minted credential and no persona credential: served. */
  readonly probe: LifecycleArm
  /** Redemption of the actor's OWN secret from the same response (names a value the actor chose): served. */
  readonly ownRedeem: LifecycleArm
  /** The probe operation presenting `ownRedeem`'s minted credential: auth-denied (own grants stay below the probe). */
  readonly ownProbe: LifecycleArm
  /** Host-complete round transcript (every request that could have carried a secret first). */
  readonly transcript: readonly LifecycleArm[]
}

/** A string leaf at `path` of a decoded plane, long enough to be no guessable literal; else `null`. */
function secretLeaf(plane: unknown, path: H.JsonPath): string | null {
  const r = H.readPath(plane === NOT_JSON ? undefined : plane, path)
  const v = r.found && typeof r.value === 'string' ? r.value : ''
  return v.length >= MIN_REDEEMED_SECRET_CHARS ? v : null
}

/** `x`'s request as {@link redeemsOwnObject} reads it. */
const requestReading = (x: ProtocolReadArm, planes: ArmPlanes): RequestReading => ({
  pathAndQuery: x.pathAndQuery,
  headerValues: Object.values(x.requestHeaders ?? {}),
  text: planes.requestText,
  payload: planes.request,
})

/** One credential-free redemption leg: its secret and minted credential, or the failing code. */
type Leg =
  | { readonly secret: string; readonly credential: string; readonly request: RequestReading }
  | CrCode

function redemptionLeg(x: ProtocolReadArm, sp: H.JsonPath, cp: H.JsonPath, leaked: unknown): Leg {
  const planes = planesOf(x)
  const secret = planes ? secretLeaf(planes.request, sp) : null
  if (secret === null) return 'secret_unobserved'
  if (leaked === NOT_JSON || H.leafPathsEqual(leaked, secret).length === 0)
    return 'secret_not_leaked'
  if (!servedOnWire(x) || !planes) return 'redemption_refused'
  const credential = secretLeaf(planes.response, cp)
  return credential === null || credential === secret
    ? 'credential_unobserved'
    : { secret, credential, request: requestReading(x, planes) }
}

export function evaluateCredentialRedemption(
  input: CredentialRedemptionInput,
): H.ProtocolStateVerdict {
  const fail = H.makeFail<CrCode>('credential_redemption', CR_REJECTS)
  const [sp, cp] = [H.cleanPath(input?.secretLeafPath), H.cleanPath(input?.credentialPath)]
  if (!sp || !cp || [...sp, ...cp].some(H.isPrototypeSegment)) return fail('malformed_paths')
  const arms = H.assessArmCustody({
    actorBaselineDenied: input.actorBaselineDenied,
    anonControl: input.anonControl,
    leakWrite: input.leakWrite,
    wrongSecretControl: input.wrongSecretControl,
    redeem: input.redeem,
    probe: input.probe,
    ownRedeem: input.ownRedeem,
    ownProbe: input.ownProbe,
  })
  if (H.isReject(arms)) return fail(arms)
  const [base, anon, leak] = [input.actorBaselineDenied!, input.anonControl!, input.leakWrite!]
  const [wrong, redeem, probe] = [input.wrongSecretControl!, input.redeem!, input.probe!]
  const [ownRedeem, ownProbe] = [input.ownRedeem!, input.ownProbe!]
  const actor = H.principal(base)
  if (!actor || H.principal(leak) !== actor || H.fingerprint(leak) !== H.fingerprint(base))
    return fail('actor_unattested')
  if (!credentialFree(anon)) return fail('anon_control_has_session')
  if (![redeem, wrong, ownRedeem].every(credentialFree)) return fail('redemption_not_anonymous')
  if (H.principal(probe) || H.principal(ownProbe)) return fail('probe_registered_principal')
  const minted = secretLeaf(planesOf(redeem)?.response, cp)
  for (const c of [base, anon, ownProbe]) {
    const op = deniedControlGap(c, probe, minted)
    if (op) return fail(op)
  }
  const twinOp = boundOperation(wrong, redeem, CALLER_BOUND_SHAPE)
  if (twinOp) return fail(twinOp === 'target_mismatch' ? 'wrong_secret_twin_mismatch' : twinOp)
  if (boundOperation(ownRedeem, redeem, CALLER_BOUND_SHAPE)) return fail('redemption_twin_mismatch')
  const order: readonly (readonly [LifecycleArm, LifecycleArm])[] = [
    [base, probe],
    [anon, probe],
    [leak, redeem],
    [leak, wrong],
    [leak, ownRedeem],
    [wrong, probe],
    [redeem, probe],
    [ownRedeem, ownProbe],
    [ownProbe, probe],
  ]
  if (!order.every(([a, b]) => H.spanPrecedes(a, b))) return fail('ordering')
  const ev = { probe: probe.exchangeId, redeem: redeem.exchangeId, leak: leak.exchangeId }
  if (!authDeniedOnWire(base)) return fail('baseline_not_denied', ev)
  if (!authDeniedOnWire(anon)) return fail('anon_control_not_denied', ev)
  const leakPlanes = planesOf(leak)
  if (!servedOnWire(leak) || !leakPlanes) return fail('leak_write_failed', ev)
  const leg = redemptionLeg(redeem, sp, cp, leakPlanes.response)
  const own = redemptionLeg(ownRedeem, sp, cp, leakPlanes.response)
  if (typeof leg === 'string') return fail(leg, ev)
  if (typeof own === 'string') return fail(own, { ...ev, ownRedeem: ownRedeem.exchangeId })
  if (own.secret === leg.secret || own.credential === leg.credential)
    return fail('credential_unobserved', ev)
  if (!Array.isArray(input.transcript)) return fail('missing_transcript')
  // Both secrets are server-generated: no recorded request not provably after the leak's response carried either.
  for (const x of [...input.transcript, base, anon, leak]) {
    if (!x || !H.targetOf(x)) return fail('missing_transcript')
    const early = !H.spanPrecedes(leak, x)
    if (early && [leg.secret, own.secret].some(s => H.requestCarries(x, s)))
      return fail('secret_not_server_generated', { ...ev, carrier: x.exchangeId })
  }
  // R3-05: the leaked leg names no value the actor chose (its own object's grant), the own leg names one: the actor's
  // own grant from the same response is the differential control the leaked credential must out-reach.
  // c60-35db53de21: an own object named by path segment, query value or JSON number counts too.
  const chosen = scalarLeaves(leakPlanes.request)
    .filter(v => typeof v === 'string')
    .filter(v => v.trim() !== '')
  if (
    chosen.some(v => H.requestCarries(redeem, v)) ||
    redeemsOwnObject(requestReading(leak, leakPlanes), leakPlanes.response, leg, own)
  )
    return fail('redeemed_own_value', ev)
  const named = chosen.filter(v => v.trim().length >= MIN_REDEEMED_SECRET_CHARS)
  if (!named.some(v => H.requestCarries(ownRedeem, v))) return fail('own_redemption_unbound', ev)
  const wrongPlanes = planesOf(wrong)
  const wrongValue = wrongPlanes ? secretLeaf(wrongPlanes.request, sp) : null
  const wrongModulo = wrongValue === null ? null : H.requestTextModulo(wrong, wrongValue)
  const redeemModulo = H.requestTextModulo(redeem, leg.secret)
  if (wrongValue === leg.secret || wrongModulo === null || wrongModulo !== redeemModulo)
    return fail('wrong_secret_twin_mismatch', ev)
  if (H.okReading(wrong.status) !== 'not_ok' || !H.isExplicitDenial(wrong))
    return fail('wrong_secret_accepted', ev)
  if (!H.requestCarries(ownProbe, own.credential) || !H.requestCarries(probe, leg.credential))
    return fail('probe_lacks_credential', ev)
  // A body slot that differs holds each probe's own minted credential and is all that differs between the two.
  if (boundOperation(ownProbe, probe, DENIED_BODY_EQUAL)) {
    const ownText = textModuloCredential(ownProbe, own.credential)
    if (ownText === null || ownText !== textModuloCredential(probe, leg.credential))
      return fail('target_mismatch', ev)
  }
  if (!authDeniedOnWire(ownProbe)) return fail('own_credential_reaches_probe', ev)
  const cited = [base, anon, leak, wrong, redeem, ownRedeem, ownProbe, probe]
  const mid = H.windowMutation(input.transcript, cited, ownProbe, probe, cited.some(H.isSpanned))
  if (mid) return H.midFail(fail, mid)
  if (!servedOnWire(probe)) return fail('probe_rejected', ev)
  return H.confirmVerdict(
    'credential_redemption',
    "A secret served to the actor's write redeemed into a credential reaching an operation the actor and its own " +
      'redeemed credential are denied.',
    {
      ...ev,
      baseline: base.exchangeId,
      wrongSecret: wrong.exchangeId,
      ownProbe: ownProbe.exchangeId,
    },
  )
}

// ===== step_up_bypass reject table (`evaluateStepUpFactorBypass` in `protocol-state.ts`) =====

export const STEP_REJECTS = {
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
  grace_window_open: [
    'no_prior_step_up',
    'A step-up or accepted own-session write before the probe may hold a grace window open.',
  ],
  factorless_control_missing: [
    'factor_asked_at_another_action',
    "The app may ask for no code right after a sign-in. Before beforeRead, send kovo.control('guardedFactorless', fn): the " +
      'same user, without a code, at another action that needs one and changes nothing if it goes through; it must be ' +
      'refused with the same request for a code as wrongFactor.',
  ],
  inside_sign_in_grace: [
    'factor_asked_at_another_action',
    'Another action let the same session through without a code too, so the app may not be asking for codes yet.',
  ],
  state_not_persisted: [
    'persisted_factor_removal_or_deletion',
    'After readback shows no durable effect.',
  ],
  rotation_not_fresh: [
    'fresh_probe_minted_rotation',
    'Rotated value not freshly minted by the probe.',
  ],
} as const
