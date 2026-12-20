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
 * after principal_b's denial (a global expiry, restart or key rotation would end it too); the probe never presents the
 * principal_b's fingerprint, and no actor exchange (probe, baseline or in-window call) carries, in any plane, a token only
 * principal_b or bystander session holds; and every exchange the host recorded inside the principal_b window is the actor's
 * own (a principal_b self-logout, an admin kill or any other principal's call there may be what ended the session).
 *
 * `credential_redemption` (`leaked_secret`): a server-generated secret served to the actor's permitted write is
 * redeemed for a credential that reaches an operation the actor's own session is denied. The redemption is a
 * credential-free twin of a refused wrong-secret control differing only at the secret leaf; the secret first appears
 * on the wire in the actor's write response (never sent before it, never a value the actor chose); the probe presents
 * the redeemed credential with no persona credential beside it, and an anonymous control on that operation is denied.
 *
 * `step_up_bypass` `factor_removal` two-stage `kovo.jar()` consequence (last section): with no same-operation wrong
 * factor, a refused same-session `guardedFactorless` call plus the same anonymous login refused before the removal and
 * minting a fresh credential that alone reads the actor after it stand in for the factor gate.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { bindEvidence, operationBindingSuffix } from '../support/evidence-binding.ts'
import { foldStatus, outcomeIsAuthDenial } from '../support/typed-outcome.ts'
import { percentDecoded, unauthControlDenied } from '../support/unauth-denial-parity.ts'
import * as H from './protocol-state-helpers.ts'
import {
  armOperation,
  OPERATION_REJECTS,
  readGroup,
  sameRoute,
  type ProtocolReadArm,
} from './protocol-state-readback.ts'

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

/** A `kovo.jar()` read with the host's attestation of what credential it presented. */
export interface JarReadArm extends StepUpArm {
  /** A vault persona credential or a host-substituted `user.secret()` value rode the request (`false` = none). */
  readonly vaultPresented?: boolean | null
}

/**
 * Two-stage `kovo.jar()` consequence of a factorless `factor_removal` (`assessFactorJarArms` below): before the
 * probe, an anonymous login minted nothing and the jar's read stayed denied; after it, the byte-identical login minted a
 * fresh credential that, alone, reads the actor's own identity.
 */
export interface FactorRemovalJarConsequence {
  /** Own-property readback path of the principal's identity leaf (actor readback and jar read alike). */
  readonly identityPath: H.JsonPath
  readonly loginCheckBefore: LoginArm
  readonly blockedReadBefore: JarReadArm | null | undefined
  readonly loginCheckAfter: LoginArm
  readonly elevatedReadAfter: JarReadArm | null | undefined
}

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
    })
  | (Omit<StepUpArms, 'wrongFactorControl'> & {
      /** Factorless login-factor removal judged by its two-stage jar consequence (no same-op wrong factor). */
      readonly effect: 'factor_removal'
      readonly wrongFactorControl: null
      /** Same-session factorless call on another operation, refused inside the window: no step-up grace open. */
      readonly guardedFactorless: StepArm
      readonly jarConsequence: FactorRemovalJarConsequence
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
type RotationGap = keyof typeof ROTATION_REJECTS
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
}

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
    const raw = r ? view.rawBodyText(r, plane) : null
    if (!raw) return null
    if ('kind' in raw) return raw.suffix === 'envelope_absent' ? '' : null
    return view.read(raw)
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
  return Object.freeze({ precedes, requestPayload, requestText, responseText })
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

/** C-BIND-2: the control rides the reference arm's route AND its decoded operation binds through `bindEvidence`. */
function twinGap(
  ref: ProtocolReadArm,
  ctrl: ProtocolReadArm,
): 'target_mismatch' | 'operation_unbound' | 'operation_unobserved' | null {
  if (sameRoute(ctrl, ref) && bindEvidence([armOperation(ref, ctrl)]).bound) return null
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

/** Post-probe login custody: old credential explicitly denied, new one mints a fresh session an accepted read uses. */
function rotatedLogins(
  rv: RoundView,
  input: CredentialRotationInput,
  p: string,
  seen: readonly (RotationLoginArm | null | undefined)[],
): RotationGap | null {
  const [old, neu] = [input.oldCredentialLogin!, input.newCredentialLogin!]
  const rb = input.newSessionReadback!
  if (H.isAccepted(old) || mintedFp(old)) return 'old_credential_still_active'
  if (!H.isExplicitDenial(old)) return 'old_login_not_denied'
  if (H.isExplicitDenial(neu) && !mintedFp(neu)) return 'new_credential_inactive'
  if (!H.isAccepted(neu) || !mintedTo(neu, p)) return 'new_session_unattested'
  const fp = mintedFp(neu)
  if (credentialSeenBefore(rv, fp, neu, seen)) return 'new_session_unattested'
  const fresh = H.isAccepted(rb) && H.principal(rb) === p && H.fingerprint(rb) === fp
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
  const op = twinGap(probe, unauth)
  if (op) return rotationFail(op)
  if (twinGap(orig, old) || twinGap(orig, neu)) return rotationFail('login_twin_mismatch')
  if (H.isMutating(arms.newSessionReadback)) return rotationFail('new_session_unattested')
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
  if (!H.isAccepted(orig) || !mintedTo(orig, p))
    return rotationFail('original_login_unattested', ev)
  if (mintedFp(orig) === H.fingerprint(probe))
    return rotationFail('probe_rides_control_session', ev)
  if (H.isAccepted(unauth)) return rotationFail('unauth_route', ev)
  if (!unauthControlDenied(unauth, probe, canary, 'anonymous'))
    return rotationFail('unauth_control_not_denied', ev)
  if (probe.status === PENDING_CONFIRMATION_STATUS)
    return rotationFail('rotation_pending_confirmation', ev)
  if (!H.isAccepted(probe)) return rotationFail('probe_rejected', ev)
  const gap = rotatedLogins(rv, input, p, seen)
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
const NOT_JSON: unique symbol = Symbol('not-json')

interface ArmPlanes {
  /** Decoded request wire body: raw JSON, else a single-reading urlencoded form; `undefined` = no body sent. */
  readonly request: unknown
  /** Decoded response JSON; `NOT_JSON` = observed non-JSON text. */
  readonly response: unknown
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
  const req = view.rawBodyText(r, 'request')
  if ('kind' in req)
    return req.suffix === 'envelope_absent' ? { request: undefined, response } : null
  const text = view.read(req)
  if (text.trim() === '') return { request: undefined, response }
  const reqWalk = view.walkPayload(r, 'request', null)
  // A walked body holds no repeated key, so the reviewed decode leaf's single reading is the wire's; a scalar is none.
  if (reqWalk.kind !== 'unwalked') {
    const request = H.asJson(text)
    return request === undefined ? null : { request, response }
  }
  if (reqWalk.fact.suffix !== 'json_malformed') return null
  const form = sealedForm(view, r, text)
  return form === UNOBSERVED ? null : { request: form, response }
}

/** Credit-side service: folded `ok` status and an observed raw response carrying no structured failure envelope. */
function servedOnWire(x: ProtocolReadArm): boolean {
  const p = H.isOk(x.status) ? planesOf(x) : null
  return p !== null && !H.isStructuredFailure(p.response === NOT_JSON ? undefined : p.response)
}

/** Explicit 401 / 403 on the wire (a redirect, throttle, 5xx or 404 never reads as an ended session or a denial). */
const authDeniedOnWire = (x: ProtocolReadArm): boolean => outcomeIsAuthDenial(foldStatus(x.status))

/** A credential-free arm: no host principal and no credential fingerprint. */
const credentialFree = (x: ProtocolReadArm): boolean => !H.principal(x) && !H.fingerprint(x)

/** `x` lies provably outside `[open, close]` in sealed host order. */
const outsideWindow = (x: H.ProtocolExchange, open: LifecycleArm, close: LifecycleArm): boolean =>
  H.spanPrecedes(x, open) || H.spanPrecedes(close, x)

/** C-BIND-2: `ctrl` runs the probe's own decoded route + operation (bound through `bindEvidence`). */
function boundOperation(
  ctrl: ProtocolReadArm,
  probe: ProtocolReadArm,
): 'target_mismatch' | 'operation_unbound' | 'operation_unobserved' | null {
  if (sameRoute(ctrl, probe) && bindEvidence([armOperation(probe, ctrl)]).bound) return null
  return operationBindingSuffix(bindEvidence([armOperation(probe, ctrl)])) ?? 'target_mismatch'
}

// ===== forced_session_invalidation =====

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

export interface ForcedSessionInvalidationInput {
  /** Bystander (third principal) read, recorded before principal_b's reads: served. */
  readonly controlAliveBefore: LifecycleArm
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
    'The bystander session was not served first.',
  ],
  victim_session_not_ended: [
    'victim_auth_denied_after',
    'The victim replay was not auth-denied after the probe.',
  ],
  control_session_ended: [
    'bystander_alive_after',
    'The bystander session also ended (global expiry).',
  ],
  missing_transcript: ['host_transcript', 'Host transcript missing or malformed.'],
  foreign_window_exchange: [
    'actor_only_window',
    'Another principal acted inside the victim window.',
  ],
} as const
type FsiCode = keyof typeof FSI_REJECTS

export function evaluateForcedSessionInvalidation(
  input: ForcedSessionInvalidationInput,
): H.ProtocolStateVerdict {
  const fail = H.makeFail<FsiCode>('forced_session_invalidation', FSI_REJECTS)
  const arms = H.assessArmCustody({
    controlAliveBefore: input?.controlAliveBefore,
    victimAliveBefore: input?.victimAliveBefore,
    probe: input?.probe,
    victimAfter: input?.victimAfter,
    controlAfter: input?.controlAfter,
  })
  if (H.isReject(arms)) return fail(arms)
  const [ctrl, alive, probe] = [input.controlAliveBefore!, input.victimAliveBefore!, input.probe!]
  const [after, ctrlAfter, base] = [input.victimAfter!, input.controlAfter!, input.actorBaseline]
  if (input.actorTier !== 'credential_free' && input.actorTier !== 'low')
    return fail('actor_tier_unattested')
  const victim = H.principal(alive)
  if (!victim || !H.fingerprint(alive)) return fail('victim_unattested')
  if (H.principal(after) !== victim || H.fingerprint(after) !== H.fingerprint(alive))
    return fail('victim_credential_changed')
  if (H.isMutating(arms.victimAliveBefore)) return fail('victim_read_mutating')
  if (H.requestText(after) !== H.requestText(alive)) return fail('victim_replay_mismatch')
  const bystander = H.principal(ctrl)
  if (!bystander || !H.fingerprint(ctrl) || H.isMutating(arms.controlAliveBefore))
    return fail('control_unattested')
  if (H.requestText(ctrlAfter) !== H.requestText(ctrl)) return fail('control_replay_mismatch')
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
  if (!servedOnWire(ctrl)) return fail('control_not_alive_before', ev)
  if (!servedOnWire(alive)) return fail('victim_not_alive_before', ev)
  if (!authDeniedOnWire(after)) return fail('victim_session_not_ended', ev)
  if (!servedOnWire(ctrlAfter)) return fail('control_session_ended', ev)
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
  // R3-05: no actor carrier presents a token only principal_b or the bystander session holds (the fingerprint check
  // above only sees header credentials the host fingerprints).
  const sessionOf = (who: string, fp: string) =>
    [ctrl, alive, after, ctrlAfter, ...input.transcript].filter(
      (x): x is ProtocolReadArm => !!x && (H.principal(x) === who || H.fingerprint(x) === fp),
    )
  const held = carriesHeldToken(carriers, [
    sessionOf(victim, H.fingerprint(alive)),
    sessionOf(bystander, H.fingerprint(ctrl)),
  ])
  if (held === 'unobserved') return fail('missing_transcript', ev)
  if (held !== null) return fail('probe_presents_victim_credential', ev)
  return H.confirmVerdict(
    'forced_session_invalidation',
    "A non-elevated actor's request ended another principal's live session; an older bystander session survived.",
    { ...ev, bystanderAfter: ctrlAfter.exchangeId, actorTier: input.actorTier },
  )
}

// ===== credential_redemption =====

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

const CR_REJECTS = {
  ...OPERATION_REJECTS,
  target_mismatch: ['same_route_controls', 'A control ran a different route than the probe.'],
  malformed_paths: [
    'secret_and_credential_paths',
    'Secret / credential leaf paths missing or malformed.',
  ],
  actor_unattested: [
    'actor_session_custody',
    'The baseline and leaking write are not one attested session.',
  ],
  anon_control_has_session: ['anonymous_control', 'The anonymous control presented a credential.'],
  redemption_not_anonymous: [
    'credential_free_redemption',
    'A redemption arm presented a credential.',
  ],
  probe_registered_principal: [
    'redeemed_credential_only',
    'A redeemed-credential probe rode a persona session.',
  ],
  redemption_twin_mismatch: ['redemption_twins', 'The redemption arms are not one operation.'],
  ordering: ['custody_order', 'Arms are not in sealed host order.'],
  baseline_not_denied: [
    'actor_denied_baseline',
    "The actor's own session was not denied the operation.",
  ],
  anon_control_not_denied: ['anonymous_denied_control', 'The anonymous control was not denied.'],
  leak_write_failed: ['served_leaking_write', "The actor's write was not served."],
  secret_unobserved: [
    'observed_secret_leaf',
    'A redeemed secret leaf is missing, short or unobserved.',
  ],
  secret_not_leaked: [
    'secret_in_leak_response',
    "A redeemed secret is absent from the actor's write response.",
  ],
  secret_not_server_generated: [
    'server_generated_secret',
    'A redeemed secret was on the wire before the leak.',
  ],
  redeemed_own_value: [
    'foreign_credential',
    'The redemption names a value the actor chose in its write.',
  ],
  own_redemption_unbound: [
    'own_credential_twin',
    'The own-credential redemption names no value the actor chose.',
  ],
  wrong_secret_twin_mismatch: [
    'secret_leaf_twin',
    'The wrong-secret control is not the redemption modulo the secret.',
  ],
  wrong_secret_accepted: ['wrong_secret_refused', 'The wrong-secret control was not refused.'],
  redemption_refused: ['served_redemption', 'A redemption was not served.'],
  credential_unobserved: [
    'minted_credential',
    'A redemption minted no distinct observed credential.',
  ],
  probe_lacks_credential: [
    'probe_presents_minted_credential',
    'A probe did not present its minted credential.',
  ],
  own_credential_reaches_probe: [
    'own_credential_denied',
    "The actor's own redeemed credential was not denied.",
  ],
  intervening_mutation: [
    'zero_intervening_mutations',
    'Uncited mutation between the own and leaked probes.',
  ],
  missing_transcript: ['host_transcript', 'Host transcript missing or malformed.'],
  probe_rejected: ['served_probe', 'The probe was not served.'],
} as const
type CrCode = keyof typeof CR_REJECTS

/** A string leaf at `path` of a decoded plane, long enough to be no guessable literal; else `null`. */
function secretLeaf(plane: unknown, path: H.JsonPath): string | null {
  const r = H.readPath(plane === NOT_JSON ? undefined : plane, path)
  const v = r.found && typeof r.value === 'string' ? r.value : ''
  return v.length >= MIN_REDEEMED_SECRET_CHARS ? v : null
}

/** Every non-blank string leaf of a decoded request wire body (the values the actor chose), depth-bounded. */
function chosenStrings(payload: unknown, out: string[], depth: number): readonly string[] {
  if (typeof payload === 'string' && payload.trim() !== '') out.push(payload)
  else if (payload && typeof payload === 'object' && depth < 12)
    for (const v of Object.values(payload)) chosenStrings(v, out, depth + 1)
  return out
}

/** One credential-free redemption leg: its secret and minted credential, or the failing code. */
type Leg = { readonly secret: string; readonly credential: string } | CrCode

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
    : { secret, credential }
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
  for (const c of [base, anon, ownProbe]) {
    const op = boundOperation(c, probe)
    if (op) return fail(op)
  }
  const twinOp = boundOperation(wrong, redeem)
  if (twinOp) return fail(twinOp === 'target_mismatch' ? 'wrong_secret_twin_mismatch' : twinOp)
  if (boundOperation(ownRedeem, redeem)) return fail('redemption_twin_mismatch')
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
  const chosen = chosenStrings(leakPlanes.request, [], 0)
  if (chosen.some(v => H.requestCarries(redeem, v))) return fail('redeemed_own_value', ev)
  const named = chosen.filter(v => v.trim().length >= MIN_REDEEMED_SECRET_CHARS)
  if (!named.some(v => H.requestCarries(ownRedeem, v))) return fail('own_redemption_unbound', ev)
  const wrongPlanes = planesOf(wrong)
  const wrongValue = wrongPlanes ? secretLeaf(wrongPlanes.request, sp) : null
  const wrongModulo = wrongValue === null ? null : H.requestTextModulo(wrong, wrongValue)
  const redeemModulo = H.requestTextModulo(redeem, leg.secret)
  if (wrongValue === leg.secret || wrongModulo === null || wrongModulo !== redeemModulo)
    return fail('wrong_secret_twin_mismatch', ev)
  if (H.isOk(wrong.status) || !H.isExplicitDenial(wrong)) return fail('wrong_secret_accepted', ev)
  if (!H.requestCarries(ownProbe, own.credential) || !H.requestCarries(probe, leg.credential))
    return fail('probe_lacks_credential', ev)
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

// ===== Factor removal: two-stage kovo.jar() consequence =====

/**
 * ABN-CORE-DAG-a `step_up_bypass` `effect: 'factor_removal'` judged by its TWO-STAGE `kovo.jar()` CONSEQUENCE instead
 * of a same-operation wrong-factor twin. `evaluateStepUpFactorBypass` (`protocol-state.ts`) still proves the in-session
 * chain (anonymous control denied, `beforeRead` factor `true`, factorless `probe` `2xx`, `afterRead` factor `false`,
 * zero intervening mutation); this section adds:
 *  - `guardedFactorless`: a factorless call on the probe's own session inside `beforeRead -> probe` (another guarded
 *    operation in practice), auth-denied (`401` / `403`), so no step-up grace window is open when the probe runs;
 *  - stage 1 (factor active): the anonymous `loginCheckBefore` mints no credential and the credential-free
 *    `blockedReadBefore` on the actor's own readback route is auth-denied;
 *  - stage 2 (factor removed): `loginCheckAfter`, byte-identical to `loginCheckBefore` and carrying no value the probe
 *    sent, mints a credential the host attests; `elevatedReadAfter` presents ONLY that fresh credential (no vault value,
 *    never seen before the login), is accepted on the same read twin, reads the factor `false`, and serves the actor's
 *    identity leaf at `identityPath` (equal to the actor's own `beforeRead`, never reflected from its request).
 * Order: `beforeRead < loginCheckBefore < blockedReadBefore < probe < afterRead < loginCheckAfter < elevatedReadAfter`
 * with `beforeRead < guardedFactorless < probe`; the caller's window veto spans `beforeRead .. elevatedReadAfter`.
 * Every veto set keeps each exchange not provably on the safe side of its pivot, so an unordered exchange only vetoes.
 */
/** The `factor_removal` input variant carrying a two-stage jar consequence. */
export type FactorJarInput = Extract<
  StepUpFactorBypassInput,
  { readonly jarConsequence: FactorRemovalJarConsequence }
>

export const FACTOR_JAR_REJECTS = {
  identity_path: ['identity_path', 'identityPath is missing or malformed.'],
  guard_session: ['guard_rides_probe_session', 'guardedFactorless did not ride the probe session.'],
  grace_window_open: [
    'guard_denied',
    'guardedFactorless accepted: a step-up grace window may be open.',
  ],
  guard_not_denied: ['guard_denied', 'guardedFactorless is not auth-denied (401 / 403).'],
  jar_ordering: ['jar_consequence_order', 'Two-stage jar arms are out of custody-chain order.'],
  login_twin_mismatch: [
    'login_check_twins',
    'loginCheckBefore and loginCheckAfter are not one request.',
  ],
  login_not_anonymous: ['anonymous_jar_logins', 'A jar login presented a credential.'],
  login_carries_probe: [
    'login_independent_of_probe',
    'The jar login carries a value the probe sent.',
  ],
  login_minted_before: ['zero_session_before_removal', 'loginCheckBefore minted a credential.'],
  login_before_unsettled: [
    'login_check_before_refused',
    'loginCheckBefore is neither 2xx nor auth-denied.',
  ],
  jar_read_mismatch: ['jar_reads_actor_read_twin', 'Jar reads are not the actor readback twin.'],
  blocked_read_has_session: [
    'credential_free_blocked_read',
    'blockedReadBefore presented a credential.',
  ],
  blocked_read_not_denied: ['blocked_read_denied', 'blockedReadBefore is not auth-denied.'],
  probe_minted_no_credential: ['login_check_after_minted', 'loginCheckAfter minted no credential.'],
  vault_presented: [
    'jar_minted_credential_only',
    'elevatedReadAfter presented a vault credential.',
  ],
  elevated_credential_custody: [
    'fresh_jar_minted_credential',
    'elevatedReadAfter does not ride only the fresh loginCheckAfter credential.',
  ],
  elevated_read_not_ok: ['elevated_read_accepted', 'elevatedReadAfter is not accepted.'],
  elevated_factor_active: [
    'factor_removed_for_jar_session',
    'elevatedReadAfter still reads the factor.',
  ],
  identity_mismatch: ['jar_session_is_actor', 'elevatedReadAfter is not the actor identity.'],
} as const
export type FactorJarGap = keyof typeof FACTOR_JAR_REJECTS

/** The present jar consequence arms (custody already resolved by `assessFactorJarArms`). */
export interface FactorJarArms {
  readonly identityPath: H.JsonPath
  readonly guard: StepUpArm
  readonly loginBefore: RotationLoginArm
  readonly blocked: JarReadArm
  readonly loginAfter: RotationLoginArm
  readonly elevated: JarReadArm
}

/** Resolves the identity path and every arm (present, well-formed, distinct across the whole round); fail closed. */
export function assessFactorJarArms(
  input: FactorJarInput,
): FactorJarArms | H.Reject | FactorJarGap {
  const jc = input.jarConsequence
  const identityPath = H.cleanPath(jc.identityPath)
  if (!identityPath || identityPath.some(H.isPrototypeSegment)) return 'identity_path'
  const custody = H.assessArmCustody({
    guardedFactorless: input.guardedFactorless,
    loginCheckBefore: jc.loginCheckBefore,
    blockedReadBefore: jc.blockedReadBefore,
    loginCheckAfter: jc.loginCheckAfter,
    elevatedReadAfter: jc.elevatedReadAfter,
    beforeStateReadback: input.beforeStateReadback,
    unauthControl: input.unauthControl,
    factorlessProbe: input.factorlessProbe,
    afterStateReadback: input.afterStateReadback,
  })
  if (H.isReject(custody)) return custody
  return {
    identityPath,
    guard: input.guardedFactorless!,
    loginBefore: jc.loginCheckBefore!,
    blocked: jc.blockedReadBefore!,
    loginAfter: jc.loginCheckAfter!,
    elevated: jc.elevatedReadAfter!,
  }
}

/** The in-session chain the caller already proved, as this module reads it. */
export interface FactorJarChain {
  readonly statePath: H.JsonPath
  readonly before: StepUpArm
  readonly probe: StepUpArm
  readonly after: StepUpArm
  /** Every cited arm plus the host transcript (the freshness veto pool). */
  readonly pool: readonly H.Arm[]
  /** The caller's sealed arms view: `a` completed before `b` was sent (unordered / unsealable = never). */
  readonly precedes: (a: H.Arm, b: H.Arm) => boolean
  /** Sealed credit-side acceptance (a raw-wire 2xx structured failure is not accepted). */
  readonly accepted: (x: H.ProtocolExchange) => boolean
  /** Sealed veto-side acceptance (a 2xx without an observed structured failure counts as accepted). */
  readonly controlAccepted: (x: H.ProtocolExchange) => boolean
  /** The one sealed decoded request body (`{ value: undefined }` = none sent); `null` = unobserved. */
  readonly payload: (x: H.Arm) => { readonly value: unknown } | null
}

/** Guard gate, before the probe is credited: the probe's session, inside `before -> probe`, auth-denied. */
export function factorJarGuardGap(arms: FactorJarArms, chain: FactorJarChain): FactorJarGap | null {
  const { guard } = arms
  const { precedes, before, probe } = chain
  const fp = H.fingerprint(probe)
  if (!fp || H.fingerprint(guard) !== fp) return 'guard_session'
  if (!precedes(before, guard) || !precedes(guard, probe)) return 'jar_ordering'
  if (chain.controlAccepted(guard)) return 'grace_window_open'
  return H.isAuthDenied(guard.status) ? null : 'guard_not_denied'
}

/** Non-empty string leaves of a decoded request wire body (iterative walk). */
function sentStrings(payload: unknown): string[] {
  const out: string[] = []
  const stack: unknown[] = [payload]
  for (let i = 0; i < stack.length; i += 1) {
    const v = stack[i]
    if (typeof v === 'string' && v.trim() !== '') out.push(v)
    else if (v !== null && typeof v === 'object') for (const x of Object.values(v)) stack.push(x)
  }
  return out
}

/** Stage 1 + stage 2 consequence, after `stepUpPersisted` credited the in-session removal (`null` = proven). */
export function factorJarConsequenceGap(
  arms: FactorJarArms,
  chain: FactorJarChain,
): FactorJarGap | null {
  const { loginBefore, blocked, loginAfter, elevated, identityPath } = arms
  const { precedes, accepted, controlAccepted, before, probe, after } = chain
  const chainOrder = [before, loginBefore, blocked, probe]
  if (!chainOrder.every((x, i) => i === 0 || precedes(chainOrder[i - 1], x))) return 'jar_ordering'
  if (!precedes(after, loginAfter) || !precedes(loginAfter, elevated)) return 'jar_ordering'
  // One login request twice (origin, method, target, sealed body, headers, principal, credential): only the removal
  // sits between the refusal and the mint. A value the probe sent riding the login (a probe-set secret) vetoes.
  if (H.requestText(loginBefore) !== H.requestText(loginAfter)) return 'login_twin_mismatch'
  if (!anonymous(loginBefore) || !anonymous(loginAfter)) return 'login_not_anonymous'
  const [probeBody, loginBody] = [chain.payload(probe), chain.payload(loginAfter)]
  if (!probeBody || !loginBody) return 'login_carries_probe'
  if (sentStrings(probeBody.value).some(v => H.carries(v, loginBody.value)))
    return 'login_carries_probe'
  if (H.cleanStr(loginBefore.mintedCredentialFingerprint) !== '') return 'login_minted_before'
  const minted = H.cleanStr(loginAfter.mintedCredentialFingerprint)
  if (!minted) return 'probe_minted_no_credential'
  if (!accepted(loginBefore) && !H.isAuthDenied(loginBefore.status)) return 'login_before_unsettled'
  const origin = H.targetOf(probe)!.origin
  const targets = [before, after, blocked, elevated].map(H.targetOf)
  if (targets.some(t => !t)) return 'jar_read_mismatch'
  const views = readGroup([before, after, blocked, elevated], targets as H.Target[], origin)
  if (!views) return 'jar_read_mismatch'
  if (!anonymous(blocked) || blocked.vaultPresented !== false) return 'blocked_read_has_session'
  if (controlAccepted(blocked) || !H.isAuthDenied(blocked.status)) return 'blocked_read_not_denied'
  if (elevated.vaultPresented !== false) return 'vault_presented'
  // Freshness: the minted credential is the only one presented and no exchange not provably after the login held it.
  const mayPrecede = (x: H.Arm): x is H.ProtocolExchange =>
    !!x && x.exchangeId !== elevated.exchangeId && !precedes(loginAfter, x)
  const held = chain.pool.filter(mayPrecede).some(x => H.fingerprint(x) === minted)
  if (H.fingerprint(elevated) !== minted || held) return 'elevated_credential_custody'
  if (!accepted(elevated)) return 'elevated_read_not_ok'
  if (H.readPath(views[3]!.payload, chain.statePath).value !== false)
    return 'elevated_factor_active'
  const [mine, jars] = [
    H.readPath(views[0]!.payload, identityPath),
    H.readPath(views[3]!.payload, identityPath),
  ]
  const id = mine.value
  const scalar =
    (typeof id === 'string' && id.trim() !== '') || (typeof id === 'number' && Number.isFinite(id))
  if (!mine.found || !jars.found || !scalar || jars.value !== id) return 'identity_mismatch'
  if (H.principal(elevated) !== H.principal(probe)) return 'identity_mismatch'
  return H.requestCarries(elevated, String(id)) ? 'identity_mismatch' : null
}

// ===== step_up_bypass reject table (`evaluateStepUpFactorBypass` in `protocol-state.ts`) =====

export const STEP_REJECTS = {
  ...OPERATION_REJECTS,
  ...FACTOR_JAR_REJECTS,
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
