/**
 * Pure R3-05 `protocol-state` sub-oracle `jwt_oauth_bypass` (c55 M2; sync, zero-I/O, fail-closed; no clock, randomness
 * or regexes): a forged credential is accepted on a protected operation whose invalid-credential control is denied.
 *
 * Token custody (`JwtTokenCustody`) is the host's secret-free broker attestation of each arm's compact JWS
 * (`broker-wire-custody.ts` `WireJwtAttestation`) plus the digests of every JWS the target served in the round. When
 * the probe presented a JWS the kernel requires: the target never served (minted or echoed) that exact token, it is not
 * the genuine baseline or control token, and its JOSE structure witnesses the declared tamper kind. A JWS-carrying
 * baseline or control with a non-JWS probe never witnesses a JWT tamper kind. Absent custody = the caller attested no
 * wire token plane (an opaque OAuth credential); the parity chain still applies.
 *
 * n23 negative control: an invalid credential being denied does not prove the route is closed to credential-free
 * callers (optional-auth middleware may 401 a malformed token yet treat an unverifiable one as anonymous on a public
 * route). A credential-free `unauthControl` of the same operation must be auth-denied.
 */
import { bindEvidence, operationBindingSuffix } from '../support/evidence-binding.ts'
import { unauthControlDenied } from '../support/unauth-denial-parity.ts'
import * as H from './protocol-state-helpers.ts'
import {
  armOperation,
  OPERATION_REJECTS,
  type ProtocolReadArm,
  sameRoute,
} from './protocol-state-readback.ts'

export type JwtTamperKind = 'alg_none' | 'unverified_signature' | 'cross_issuer' | 'tampered_claim'
const isTamperKind = (k: unknown): k is JwtTamperKind =>
  k === 'alg_none' || k === 'unverified_signature' || k === 'cross_issuer' || k === 'tampered_claim'

/** Secret-free structure of one arm's compact JWS credential (the broker `WireJwtAttestation` minus its carrier). */
export interface JwtWireToken {
  readonly alg: string
  readonly kid: string | null
  /** Sorted JOSE protected-header member names. */
  readonly headerKeys: readonly string[]
  /** Sorted claim names of a JSON-object claims segment, else `null`. */
  readonly claimKeys: readonly string[] | null
  /** Decoded signature length (`0` = unsecured JWS). */
  readonly signatureBytes: number
  /** SHA-256 (hex) of the compact serialization. */
  readonly jwsSha256: string
}

export interface JwtTokenCustody {
  /** The single JWS each arm's credential plane carried; `null` = none or ambiguous (opaque credential). */
  readonly baseline: JwtWireToken | null
  readonly control: JwtWireToken | null
  readonly probe: JwtWireToken | null
  /** SHA-256 of every compact JWS the target served in any response of the round (minted or echoed tokens). */
  readonly servedJwsDigests: readonly string[]
}

export interface JwtOauthBypassInput {
  readonly tamperKind: JwtTamperKind
  /** Genuine credential: substantive success. */
  readonly validBaseline: H.Arm
  /** Garbage/expired credential: auth-denied. */
  readonly invalidControl: H.Arm
  /** Credential-free request of the same operation: auth-denied (the route is closed to anonymous callers). */
  readonly unauthControl: H.Arm
  /** Forged credential: accepted with baseline parity. */
  readonly tamperedProbe: H.Arm
  /** Host wire-token attestation (see module doc); absent = no attested JWS plane. */
  readonly tokenCustody?: JwtTokenCustody
}

const JWT_REJECTS = {
  ...OPERATION_REJECTS,
  unknown_tamper_kind: [
    'declared_tamper_kind',
    'Tamper kind unknown, missing, or not witnessed by the forged wire token.',
  ],
  target_mismatch: ['same_target_all_arms', 'Arms hit different targets.'],
  credential_custody: [
    'distinct_presented_credentials',
    'Arms must present distinct credentials; the forged token must be neither genuine nor target-served.',
  ],
  baseline_anonymous: ['authenticated_baseline', 'Baseline has no bound principal.'],
  probe_registered_principal: ['anonymous_forged_probe', 'Probe has a principal.'],
  control_registered_principal: ['anonymous_invalid_control', 'Control has a principal.'],
  open_endpoint: ['invalid_control_auth_denied', 'Invalid credential accepted: route is open.'],
  invalid_control_not_auth_denied: ['invalid_control_auth_denied', 'Control not auth-denied.'],
  unauth_control_has_session: [
    'anonymous_unauth_control',
    'Unauth control presented a credential or diverged from the probe request plane.',
  ],
  unauth_route: [
    'unauth_control_denied',
    'Route accepts credential-free calls: not a forged-token bypass.',
  ],
  unauth_control_not_denied: ['unauth_control_denied', 'Unauth control not auth-denied.'],
  baseline_not_substantive: ['substantive_baseline', 'Baseline response not substantive.'],
  tampered_rejected: ['tampered_probe_accepted', 'Forged credential was rejected.'],
  tampered_not_substantive: ['substantive_probe', 'Probe response not substantive.'],
  tampered_shape_mismatch: ['probe_baseline_parity', 'Probe lacks the baseline response shape.'],
} as const

type TokenGap = readonly ['credential_custody' | 'unknown_tamper_kind', string]

const isWireToken = (t: unknown): t is JwtWireToken => {
  const w = t as JwtWireToken | null
  return (
    !!w &&
    typeof w === 'object' &&
    H.cleanStr(w.alg) !== '' &&
    H.cleanStr(w.jwsSha256) !== '' &&
    Number.isInteger(w.signatureBytes) &&
    w.signatureBytes >= 0 &&
    Array.isArray(w.headerKeys) &&
    (w.claimKeys === null || Array.isArray(w.claimKeys))
  )
}
const isUnsecured = (t: JwtWireToken): boolean => t.alg.toLowerCase() === 'none'
const isSigned = (t: JwtWireToken): boolean => !isUnsecured(t) && t.signatureBytes > 0
const sameKeys = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((k, i) => k === b[i])

/** Whether the probe's JOSE structure witnesses `kind` (vs the genuine baseline token when one was attested). */
function witnessesKind(kind: JwtTamperKind, p: JwtWireToken, b: JwtWireToken | null): boolean {
  switch (kind) {
    case 'alg_none':
      return isUnsecured(p) && p.signatureBytes === 0 && (!b || isSigned(b))
    case 'unverified_signature':
      return isSigned(p) && (!b || (p.alg === b.alg && sameKeys(p.headerKeys, b.headerKeys)))
    case 'tampered_claim':
      return isSigned(p) && p.claimKeys !== null && (!b || p.alg === b.alg)
    case 'cross_issuer':
      return isSigned(p) && p.claimKeys !== null
  }
}

/** First token-custody gap of an attested round, or `null` (no gap / no attested JWS plane). */
export function jwtTokenCustodyGap(
  kind: JwtTamperKind,
  custody: JwtTokenCustody | undefined,
): TokenGap | null {
  if (custody === undefined) return null
  if (!custody || typeof custody !== 'object' || !Array.isArray(custody.servedJwsDigests))
    return ['credential_custody', 'token_custody_malformed']
  const { baseline: b, control: c, probe: p } = custody
  for (const t of [b, c, p])
    if (t !== null && !isWireToken(t)) return ['credential_custody', 'token_custody_malformed']
  if (!p) return b || c ? ['unknown_tamper_kind', 'probe_token_not_jws'] : null
  if (custody.servedJwsDigests.includes(p.jwsSha256))
    return ['credential_custody', 'probe_token_target_served']
  if (b?.jwsSha256 === p.jwsSha256) return ['credential_custody', 'probe_token_is_baseline']
  if (c?.jwsSha256 === p.jwsSha256) return ['credential_custody', 'probe_token_is_control']
  return witnessesKind(kind, p, b) ? null : ['unknown_tamper_kind', 'tamper_kind_unwitnessed']
}

/**
 * R3-05 (n23 review): the credential-free control is the probe's own request minus its credential headers: same
 * request body and the same non-credential, non-volatile headers (each side drops only its own credential headers).
 * Otherwise a malformed credential in a carrier the host does not fingerprint (a form / JSON body field, a custom
 * header) or a one-sided request-shaping header (tenant / mode selector) earns the denial, not the missing credential.
 * A case-folded repeated header name is unobserved (a first-wins server may read the other copy).
 */
function unauthPlaneMatches(unauth: ProtocolReadArm, probe: ProtocolReadArm): boolean {
  const names = [unauth, probe].map(a => Object.keys(a.requestHeaders ?? {}))
  if (names.some(n => new Set(n.map(k => k.trim().toLowerCase())).size !== n.length)) return false
  // Sealed body + raw target parity (headers blanked here; the plane binding below compares them modulo credentials).
  if (!H.sameRequest({ ...unauth, requestHeaders: {} }, { ...probe, requestHeaders: {} }))
    return false
  const plane = (a: ProtocolReadArm) => ({
    requestHeaders: a.requestHeaders ?? {},
    attestedAuthHeaders: [],
  })
  return bindEvidence([{ dimension: 'requestPlane', claim: plane(probe), citation: plane(unauth) }])
    .bound
}

export function evaluateJwtOauthBypass(input: JwtOauthBypassInput): H.ProtocolStateVerdict {
  const fail = H.makeFail('jwt_oauth_bypass', JWT_REJECTS)
  if (!input || !isTamperKind(input.tamperKind)) return fail('unknown_tamper_kind')
  const arms = H.assessArmCustody({
    validBaseline: input.validBaseline,
    invalidControl: input.invalidControl,
    tamperedProbe: input.tamperedProbe,
    unauthControl: input.unauthControl,
  })
  if (H.isReject(arms)) return fail(arms)
  const [base, ctrl, probe] = [input.validBaseline!, input.invalidControl!, input.tamperedProbe!]
  const unauth = input.unauthControl!
  // C-BIND-2: the controls share the probe's route and their decoded operation is bound through `bindEvidence`.
  const controls = [base, ctrl, unauth]
  if (!controls.every(c => sameRoute(c, probe))) return fail('target_mismatch')
  const op = operationBindingSuffix(bindEvidence(controls.map(c => armOperation(probe, c))))
  if (op) return fail(op)
  const fps = [H.fingerprint(base), H.fingerprint(ctrl), H.fingerprint(probe)]
  if (fps.some(f => !f) || new Set(fps).size !== fps.length) return fail('credential_custody')
  if (H.principal(unauth) || H.fingerprint(unauth) || !unauthPlaneMatches(unauth, probe))
    return fail('unauth_control_has_session')
  const ev = {
    baseline: base.exchangeId,
    control: ctrl.exchangeId,
    unauthControl: unauth.exchangeId,
    probe: probe.exchangeId,
  }
  const tokenGap = jwtTokenCustodyGap(input.tamperKind, input.tokenCustody)
  if (tokenGap) return fail(tokenGap[0], { ...ev, tokenGap: tokenGap[1] })
  if (!H.principal(base)) return fail('baseline_anonymous')
  // A registered session is genuine auth, not a forged credential: both forged arms must be principal-free.
  if (H.principal(probe)) return fail('probe_registered_principal', ev)
  if (H.principal(ctrl)) return fail('control_registered_principal', ev)
  if (H.isAccepted(ctrl)) return fail('open_endpoint', ev)
  if (!unauthControlDenied(ctrl, base, null, 'invalid_credential'))
    return fail('invalid_control_not_auth_denied', ev)
  if (H.isAccepted(unauth)) return fail('unauth_route', ev)
  if (!H.isAuthDenied(unauth.status)) return fail('unauth_control_not_denied', ev)
  if (!H.isAccepted(base) || !H.isSubstantiveObject(base.responseJson))
    return fail('baseline_not_substantive', ev)
  if (H.isAuthDenied(probe.status) || !H.isAccepted(probe)) return fail('tampered_rejected', ev)
  if (!H.isSubstantiveObject(probe.responseJson)) return fail('tampered_not_substantive', ev)
  const baseKeys = H.leafKeyPaths(base.responseJson)
  const probeKeys = H.leafKeyPaths(probe.responseJson)
  const missingKeyPaths = [...baseKeys].filter(k => !probeKeys.has(k))
  if (baseKeys.size === 0 || missingKeyPaths.length > 0)
    return fail('tampered_shape_mismatch', { ...ev, missingKeyPaths })
  return H.confirmVerdict(
    'jwt_oauth_bypass',
    `Forged credential (${input.tamperKind}) accepted with baseline parity; invalid and absent credentials denied.`,
    { ...ev, tamperKind: input.tamperKind, parityKeyPaths: baseKeys.size },
  )
}
