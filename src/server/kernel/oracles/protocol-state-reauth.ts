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
 */
import { bindEvidence, operationBindingSuffix } from '../support/evidence-binding.ts'
import * as H from './protocol-state-helpers.ts'
import { armOperation, sameRoute, type ProtocolReadArm } from './protocol-state-readback.ts'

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

/**
 * The original secret: the original login's value at the ONE request leaf where the new-credential twin carries the
 * canary. The twin must equal the original login modulo that secret, and the old-credential replay must equal it
 * byte for byte; else `null` (fail closed).
 */
function originalSecret(
  orig: RotationLoginArm,
  old: RotationLoginArm,
  neu: RotationLoginArm,
  canary: string,
): string | null {
  const paths = H.leafPathsEqual(neu.requestJson, canary)
  if (paths.length !== 1 || H.requestText(old) !== H.requestText(orig)) return null
  const { found, value } = H.readPath(orig.requestJson, paths[0]!.split('.'))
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

const HEX = '0123456789abcdefABCDEF'
const isHex = (c: string | undefined): boolean => !!c && c.length === 1 && HEX.includes(c)
/**
 * Percent/`+`-decoded text: each maximal run of `%XX` triplets decodes as UTF-8 and a stray `%` stays literal (so a
 * benign `50%` never vetoes); `null` when a run is not valid UTF-8 (the caller fails closed).
 */
function percentDecoded(t: string): string | null {
  let out = ''
  for (let i = 0; i < t.length;) {
    let j = i
    while (t[j] === '%' && isHex(t[j + 1]) && isHex(t[j + 2])) j += 3
    if (j === i) {
      out += t[i] === '+' ? ' ' : t[i]
      i += 1
      continue
    }
    try {
      out += decodeURIComponent(t.slice(i, j))
    } catch {
      return null
    }
    i = j
  }
  return out
}
/**
 * R3-05: the request presents `v` in any carrier (body, target, header name or value), raw, JSON-escaped or
 * percent/`+`-encoded (a form-urlencoded current password), case-insensitively; an undecodable carrier counts.
 */
function presents(x: StepUpArm, v: string): boolean {
  if (H.requestCarries(x, v)) return true
  const c = v.toLowerCase()
  const body = typeof x.requestJson === 'string' ? x.requestJson : H.canonicalJson(x.requestJson)
  const texts = [body, H.canonicalJson(x.requestJson), x.pathAndQuery]
  for (const t of [...texts, ...Object.entries(x.requestHeaders ?? {}).flat()]) {
    const d = percentDecoded(String(t))
    if (d === null || d.toLowerCase().includes(c)) return true
  }
  return false
}

/** A credential fingerprint any exchange presented or minted before `seq`. */
const credentialSeenBefore = (
  fp: string,
  seq: number,
  xs: readonly (RotationLoginArm | null | undefined)[],
): boolean => xs.some(x => !!x && x.seq < seq && (H.fingerprint(x) === fp || mintedFp(x) === fp))

/** Post-probe login custody: old credential explicitly denied, new one mints a fresh session an accepted read uses. */
function rotatedLogins(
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
  if (credentialSeenBefore(fp, neu.seq, seen)) return 'new_session_unattested'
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
  const pre = [orig, unauth].every(x => x.seq < probe.seq)
  if (!pre || [old, neu].some(x => x.seq <= probe.seq) || rb.seq <= neu.seq)
    return rotationFail('ordering')
  const all = [orig, unauth, probe, old, neu, rb]
  const bySeq = [...all].sort((a, b) => a.seq - b.seq)
  const mid = H.windowMutation(input.transcript, all, bySeq[0]!, bySeq.at(-1)!, false)
  if (mid) return H.midFail(rotationFail, mid)
  const secret = originalSecret(orig, old, neu, canary)
  if (secret === null) return rotationFail('login_twin_mismatch')
  if (!H.requestCarries(probe, canary)) return rotationFail('probe_missing_canary')
  if (presents(probe, secret)) return rotationFail('current_credential_presented')
  const seen = [...all, ...input.transcript.filter((x): x is StepUpArm => !!x)]
  // An in-session re-auth step (a credentialed exchange presenting the secret before the probe) satisfies the check.
  if (seen.some(x => x.seq < probe.seq && !anonymous(x) && presents(x, secret)))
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
  const carriesCanary = (x: StepUpArm) =>
    sent(x) || H.carries(canary, x.responseJson, x.responseBody)
  if (seen.some(x => x.seq < probe.seq && carriesCanary(x)))
    return rotationFail('canary_preexisting', ev)
  if (!H.isAccepted(orig) || !mintedTo(orig, p))
    return rotationFail('original_login_unattested', ev)
  if (mintedFp(orig) === H.fingerprint(probe))
    return rotationFail('probe_rides_control_session', ev)
  if (H.isAccepted(unauth)) return rotationFail('unauth_route', ev)
  if (!H.isAuthDenied(unauth.status)) return rotationFail('unauth_control_not_denied', ev)
  if (probe.status === PENDING_CONFIRMATION_STATUS)
    return rotationFail('rotation_pending_confirmation', ev)
  if (!H.isAccepted(probe)) return rotationFail('probe_rejected', ev)
  const gap = rotatedLogins(input, p, seen)
  if (gap) return rotationFail(gap, ev)
  return H.confirmVerdict(
    'step_up_bypass',
    'Credential rotation without a valid current factor took effect: the old credential is denied and the new one ' +
      'mints a fresh session for the same principal; the anonymous control stayed denied.',
    ev,
  )
}
