/**
 * C95 K2-W2: auth-lifecycle Wave-2 causal adapters (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). Same contract as `./non-authz-causal-adapter.ts`: family gates only veto, and the only confirm is an
 * `evaluateCausalProof` discharge of the composed `authn` spec on the same sealed projection.
 *
 *  - `temporal_revocation` (composes, `authn`): a total `RevocationEffectWitness` shows the revocation took effect on
 *    the wire (the revoked grant G0 served an operation before the revoke and is wire-denied the same request after
 *    it), strictly before the post-revoke replay (`effectWitness < postRevokeReplay`: an async revocation still in
 *    flight never confirms). The replay is not the revoking issuer's own kept session, and a re-login after the
 *    revoke mints a sibling grant G1 != G0 (a re-issued G0 is a live credential). Only then does the adapter hand the
 *    evaluator the `credential_custody` standing `revoked_grant` (C104a W1): the evaluator re-derives from the replay's
 *    sealed broker wire custody that G0 is host-issued and re-checks G0's wire-denied effect arm on its exact atoms.
 *    P2-2A6 parity (legacy `RevocationKind`, GEN10-W2 `freshLoginDenied`, self-service G0): a credential revocation
 *    takes effect as a `401` (a `403` shows G0 lost a grant, never that it stopped authenticating), a re-login the wire
 *    refuses is an account lock (`fresh_login_denied`) no sibling grant witnesses, and a revoke issued under G0's own
 *    persona must be G0 itself (a sibling session of the same persona revoking G0 is neither self-service nor revoker).
 *    2B-Pre-4k: a `read_replay_post_revoke` effect replays G0's own whole read, served to G0 strictly before the revoke
 *    (`own_read_after_revoke`: data first served after it was never G0's pre-revoke grant), under every gate above.
 *    2B-Pre-4k2 `RevocationScope` (JUDGE-TEMPORAL-REVOCATION-KINDS): `credential_revoke` is a strict 401 (GEN10-W2: the
 *    G0-minting login refused after the revoke on `password_reset` / `account_disable`, an id-free effect path on the
 *    latter); `grant_or_share_revoke` takes 401 / 403 / 404 beside a pre-grant 403 / 404 of the replay's own request
 *    < the revoker's grant write < `servedBefore`, the target's ids named by grant, revoke and replay, and no `DELETE`
 *    of the target (G0 stays authenticated, so a sibling route any user may call never shows the grant unenforced).
 *  - `jwt_oauth_bypass` (composes, `authn`): a host-forged wire JWT (`alg_confusion`, `alg_none`,
 *    `signature_stripped`, or a legacy `JwtTamperKind` whose JOSE structure the token witnesses) is the probe's SOLE credential atom in its declared carrier. Any other credential header
 *    (`ambient_credential_present`) or any extra atom in the carrier may be what the server authenticated. P2-2A6 parity
 *    (legacy `jwtTokenCustodyGap`, `invalidControl`): the forged JWS is none the target served (`servedJwsDigests`) and
 *    a host garbage token in the same carrier on the same request is auth-denied. A repeated header name (legacy
 *    `repeatsHeaderName`) fails fact-graph integrity before any adapter runs (QA-36471066E n1).
 *  - `mixed_op_race` (`effect_controlled`): >= 2 distinct sealed racers with lossless raw request bodies are exactly the
 *    leaf's burst slots and the cited twin arms its sequential slots; every slot outcome, whole readback document and
 *    (single winner) slot canary custody is read off the sealed wire, never taken from the leaf input. The leaf judges the race against its
 *    sequential single-winner twin (no principal boundary: the twin is the control). QA-36471066E n4: every tick, span,
 *    request text and read classification the leaf reads is its sealed exchange's own (host order stamps, request line).
 */
import { all, need } from '../../primitives/obligation-core.ts'
import { sha256Hex } from '../../support/oob-custody-trigger.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from '../../support/request-credentials.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
  type TypedOutcome,
} from '../../support/typed-outcome.ts'
import { boundedCanonicalEqual } from '../../support/bounded-json-walk.ts'
import { sealedRequestBody } from '../effects/oob-blind-exec-effect.ts'
import type {
  CanaryRaceSlot,
  MixedOpRaceEffectInput,
  RaceReadback,
  RaceRun,
  RaceSlot,
} from '../effects/event-plane-race-effect.ts'
import { probeCredentialCustodyOf } from '../credential-custody.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type DimensionBoundedEffect,
} from '../evaluator.ts'
import type { NegControl } from '../neg-control.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import {
  adapterMiss,
  armsForeign,
  assertNever,
  obligationGate,
  requestCarries,
  sealedArmById,
  servedOk,
  type CausalAdapterEvaluation,
  type CausalAdapterFail,
} from './non-authz-causal-adapter.ts'
import { sealedBodyText } from '../../wire-leaves.ts'
import { idTokens } from '../../support/object-binding-id-plane.ts'
import { requestPathSegments } from '../../support/object-address.ts'
import { asJson, repeatsJsonKey } from '../../support/json-leaves.ts'

const deniedOnWire = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const o = foldSealedOutcome(p.view, arm.ref)
  return o.kind === 'denied' && outcomeAdmits(o, 'denied', 'credit')
}

// ---- temporal_revocation ----

/** Total wire witness that a revocation took effect (no other arm credits). */
export type RevocationEffectWitness =
  /** G0 served `servedBefore` before the revoke and is wire-denied the same request (`deniedAfter`) after it. */
  | {
      readonly kind: 'served_then_denied'
      readonly servedBefore: CustodyArm
      readonly deniedAfter: CustodyArm
    }
  /** No effect witnessed yet (an async revocation still in flight). */
  | { readonly kind: 'revocation_pending' }

export interface TemporalRevocationEvidence {
  readonly family: 'temporal_revocation'
  /** The served revocation of grant G0. */
  readonly revoke: CustodyArm
  readonly effectWitness: RevocationEffectWitness
  /** The probe: G0's served replay after the revocation. */
  readonly postRevokeReplay: CustodyArm
  readonly revocationScope: RevocationScope<CustodyArm>
  readonly control: NegControl<'authn'>
  /** A write replay's effect, or (2B-Pre-4k) G0's own-data read replay. */
  readonly effect:
    | CausalEffect
    | Extract<DimensionBoundedEffect, { readonly kind: 'read_replay_post_revoke' }>
  readonly premises: readonly PremiseHandoff[]
}

/** Closed over `RevocationKind`; `loginRepeat`: re-login G1's served request; `freshLogin*`: one login (module doc). */
export type RevocationScope<A> =
  | {
      readonly kind: 'credential_revoke'
      readonly revocation: 'logout' | 'token_revoke'
      readonly loginRepeat: A | null
    }
  | {
      readonly kind: 'credential_revoke'
      readonly revocation: 'password_reset' | 'account_disable'
      readonly freshLoginGranted: A
      readonly freshLoginRejection: A
    }
  | {
      readonly kind: 'grant_or_share_revoke'
      readonly revocation: 'grant_revoke' | 'share_revoke'
      readonly preGrantControl: A
      readonly grantEvent: A
    }

/** The same scope with every cited arm mapped through `f` (the sealer cites ids; the adapter reads sealed arms). */
export function mapRevocationScope<A, B>(
  s: RevocationScope<A>,
  f: (a: A) => B,
): RevocationScope<B> {
  switch (s.revocation) {
    case 'logout':
    case 'token_revoke':
      return { ...s, loginRepeat: s.loginRepeat === null ? null : f(s.loginRepeat) }
    case 'password_reset':
    case 'account_disable':
      return {
        ...s,
        freshLoginGranted: f(s.freshLoginGranted),
        freshLoginRejection: f(s.freshLoginRejection),
      }
    case 'grant_revoke':
    case 'share_revoke':
      return { ...s, preGrantControl: f(s.preGrantControl), grantEvent: f(s.grantEvent) }
    default:
      return assertNever(s)
  }
}

const OWN_READ_BEFORE_REVOKE = need(
  { kind: 'before', a: 'own', b: 'revoke' },
  'own_read_after_revoke',
)

const SAME_REQUEST = ['origin', 'object', 'operation', 'principal', 'requestPlane'] as const
const REVOCATION = all(
  need({ kind: 'before', a: 'served', b: 'revoke' }, 'effect_baseline_after_revoke'),
  need({ kind: 'before', a: 'revoke', b: 'denied' }, 'effect_precedes_revoke'),
  need({ kind: 'before', a: 'denied', b: 'replay' }, 'replay_precedes_effect'),
  need({ kind: 'same', a: 'served', b: 'denied', axis: SAME_REQUEST }, 'effect_witness_unbound'),
  need(
    { kind: 'same', a: 'denied', b: 'replay', axis: ['principal'] },
    'effect_witness_other_grant',
  ),
  need(
    { kind: 'neg_control', a: 'replay', ctrl: 'revoke', dimension: 'principal' },
    'replay_is_issuer_session',
  ),
)

const LOGIN_REPEAT = all(
  need({ kind: 'before', a: 'revoke', b: 'login' }, 'login_repeat_precedes_revoke'),
  need(
    { kind: 'neg_control', a: 'replay', ctrl: 'login', dimension: 'principal' },
    'sibling_grant_reissued',
  ),
)

const LOGIN_AXES = ['origin', 'object', 'operation', 'requestPlane'] as const
const FRESH_LOGIN = all(
  need({ kind: 'same', a: 'granted', b: 'refused', axis: LOGIN_AXES }, 'fresh_login_not_bound'),
  need({ kind: 'before', a: 'granted', b: 'served' }, 'fresh_login_after_baseline'),
  need({ kind: 'before', a: 'revoke', b: 'refused' }, 'fresh_login_refusal_precedes_revoke'),
  need({ kind: 'before', a: 'refused', b: 'replay' }, 'replay_precedes_fresh_login_refusal'),
)

const ACCOUNT_SCOPED = need(
  { kind: 'same', a: 'served', b: 'replay', axis: ['origin', 'requestPlane'] },
  'revocation_effect_not_account_scoped',
)

const GRANT_WITNESS = all(
  // A 403 / 404 effect leaves G0 authenticated: only a replay of the very request the grant unlocked is unenforced.
  need({ kind: 'same', a: 'replay', b: 'pre', axis: SAME_REQUEST }, 'pre_grant_control_not_bound'),
  need({ kind: 'before', a: 'pre', b: 'grant' }, 'pre_grant_control_after_grant'),
  need({ kind: 'before', a: 'grant', b: 'served' }, 'grant_event_after_baseline'),
  need(
    { kind: 'same', a: 'revoke', b: 'grant', axis: ['origin', 'principal'] },
    'grant_event_not_bound',
  ),
)

type ServedThenDenied = Extract<RevocationEffectWitness, { readonly kind: 'served_then_denied' }>

function revocationGate(
  e: TemporalRevocationEvidence,
  w: ServedThenDenied,
  p: FactEvidenceProjection,
): CausalAdapterFail | null {
  const scopeArms: CustodyArm[] = []
  mapRevocationScope(e.revocationScope, a => scopeArms.push(a))
  const named = [e.revoke, e.postRevokeReplay, w.servedBefore, w.deniedAfter, ...scopeArms]
  const unowned = armsForeign(p, 'temporal_revocation', named, [])
  if (unowned !== null) return unowned
  const access = e.revocationScope.kind === 'grant_or_share_revoke'
  const effect = foldSealedOutcome(p.view, w.deniedAfter.ref)
  const refused =
    deniedOnWire(p, w.deniedAfter) || (access && outcomeAdmits(effect, 'not_found', 'credit'))
  if (!servedOk(p, e.revoke) || !servedOk(p, w.servedBefore) || !refused)
    return revocationMiss('revocation_effect_unwitnessed')
  if (!access && effect.kind === 'denied' && effect.outcome.kind === 'forbidden')
    return revocationMiss('revocation_effect_authz_only')
  const arms = {
    served: w.servedBefore.fact.exchangeId,
    revoke: e.revoke.fact.exchangeId,
    denied: w.deniedAfter.fact.exchangeId,
    replay: e.postRevokeReplay.fact.exchangeId,
  }
  return (
    obligationGate(p, REVOCATION, { arms, groups: {} }, 'causal_boundary_uncontrolled') ??
    scopeGate(p, e, w, arms) ??
    selfServiceGate(p, e.revoke, w.servedBefore)
  )
}

const servedWrite = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  return servedOk(p, arm) && op.ok && !op.value.isReadOperation
}

const revocationMiss = (reason: string): CausalAdapterFail =>
  adapterMiss(
    'causal_boundary_uncontrolled',
    'temporal_revocation',
    reason,
    'witness_revocation_effect',
  )

/** The scope's own witnesses (module doc): re-login, fresh-login rejection, account scope, or grant witnesses. */
function scopeGate(
  p: FactEvidenceProjection,
  e: TemporalRevocationEvidence,
  w: ServedThenDenied,
  arms: Readonly<Record<'served' | 'revoke' | 'denied' | 'replay', string>>,
): CausalAdapterFail | null {
  const s = e.revocationScope
  const code = 'causal_boundary_uncontrolled'
  switch (s.revocation) {
    case 'logout':
    case 'token_revoke': {
      const login = s.loginRepeat
      if (login === null) return null
      if (!servedOk(p, login))
        return revocationMiss(
          deniedOnWire(p, login) ? 'fresh_login_denied' : 'sibling_grant_unserved',
        )
      return obligationGate(
        p,
        LOGIN_REPEAT,
        { arms: { ...arms, login: login.fact.exchangeId }, groups: {} },
        code,
      )
    }
    case 'password_reset':
    case 'account_disable': {
      const [granted, denied] = [s.freshLoginGranted, s.freshLoginRejection]
      const g0 = w.servedBefore.fact.wireAuthCustody?.wireCredentialAtoms.map(a => a.valueHmac)
      const mints = granted.fact.wireAuthCustody?.setCookieTransitions.some(
        t => t.kind === 'minted' && g0?.includes(t.valueHmac),
      )
      if (!servedWrite(p, granted) || mints !== true)
        return revocationMiss('fresh_login_granted_not_minting')
      if (!deniedOnWire(p, denied)) return revocationMiss('fresh_login_still_granted')
      const login = { ...arms, granted: granted.fact.exchangeId, refused: denied.fact.exchangeId }
      const bound = obligationGate(p, FRESH_LOGIN, { arms: login, groups: {} }, code)
      if (bound !== null || s.revocation === 'password_reset') return bound
      return idTokens(w.servedBefore.fact.pathAndQuery).length === 0
        ? obligationGate(p, ACCOUNT_SCOPED, { arms, groups: {} }, code)
        : revocationMiss('revocation_effect_not_account_scoped')
    }
    case 'grant_revoke':
    case 'share_revoke': {
      const witness = {
        ...arms,
        pre: s.preGrantControl.fact.exchangeId,
        grant: s.grantEvent.fact.exchangeId,
      }
      return (
        grantGate(p, e, w, s) ??
        obligationGate(p, GRANT_WITNESS, { arms: witness, groups: {} }, code)
      )
    }
    default:
      return assertNever(s)
  }
}

/** Grant witnesses read off the wire: an authenticated pre-grant refusal, a served grant write, one bound resource. */
function grantGate(
  p: FactEvidenceProjection,
  e: TemporalRevocationEvidence,
  w: ServedThenDenied,
  s: Extract<RevocationScope<CustodyArm>, { readonly kind: 'grant_or_share_revoke' }>,
): CausalAdapterFail | null {
  const pre = foldSealedOutcome(p.view, s.preGrantControl.ref)
  const c = e.control
  const anon = foldSealedOutcome(p.view, (c.kind === 'anon_denied' ? c.ctrl : c.anonRead).ref)
  const forbidden =
    pre.kind === 'denied' &&
    pre.outcome.kind === 'forbidden' &&
    outcomeAdmits(pre, 'denied', 'credit')
  const likeAnon = 'outcome' in pre && 'outcome' in anon && pre.outcome.kind === anon.outcome.kind
  if (!(forbidden || outcomeAdmits(pre, 'not_found', 'credit')) || likeAnon)
    return revocationMiss('pre_grant_control_not_refused')
  if (!servedWrite(p, s.grantEvent)) return revocationMiss('grant_event_not_bound')
  const target = idTokens(w.servedBefore.fact.pathAndQuery)
  const naming = [s.grantEvent, e.revoke, e.postRevokeReplay].map(
    a => new Set(idTokens(requestLine(p, a) ?? '')),
  )
  if (target.length === 0 || !target.every(id => naming.every(n => n.has(id))))
    return revocationMiss('grant_resource_unbound')
  if (e.revoke.fact.method.toUpperCase() !== 'DELETE') return null
  const [rev, tgt] = [e.revoke, w.servedBefore].map(a => requestPathSegments(a.fact.pathAndQuery))
  const same = rev === null || rev?.join('/').toLowerCase() === tgt?.join('/').toLowerCase()
  return same ? revocationMiss('revocation_deleted_revoked_target') : null
}

/**
 * Legacy self-service G0 parity: once G0 is a host persona's grant, the revoke is issued by another attested persona
 * (a revoker; the revoke IS G0 is the `replay_is_issuer_session` veto above). A revoke under G0's own persona on
 * another credential, or one with no attested persona, binds the revocation to no credential.
 */
function selfServiceGate(
  p: FactEvidenceProjection,
  revoke: CustodyArm,
  servedBefore: CustodyArm,
): CausalAdapterFail | null {
  const g0 = probeCredentialCustodyOf(p, servedBefore)
  if (g0.kind !== 'host_issued') return null
  const issuer = probeCredentialCustodyOf(p, revoke)
  return issuer.kind === 'host_issued' && issuer.binding.personaHandle !== g0.binding.personaHandle
    ? null
    : adapterMiss(
        'causal_boundary_uncontrolled',
        'temporal_revocation',
        'revocation_event_not_bound_to_credential',
        'witness_revocation_effect',
      )
}

export function adaptTemporalRevocation(
  e: TemporalRevocationEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const w = e.effectWitness
  if (w.kind === 'revocation_pending')
    return adapterMiss(
      'causal_boundary_uncontrolled',
      'temporal_revocation',
      'revocation_effect_unwitnessed',
      'witness_revocation_effect',
    )
  const gated = revocationGate(e, w, p)
  if (gated !== null) return gated
  if (e.effect.kind === 'read_replay_post_revoke') {
    const arms = { own: e.effect.ownBefore.fact.exchangeId, revoke: e.revoke.fact.exchangeId }
    const late = obligationGate(
      p,
      OWN_READ_BEFORE_REVOKE,
      { arms, groups: {} },
      'causal_boundary_uncontrolled',
    )
    if (late !== null) return late
  }
  // C104a W1: G0 is host-issued; the evaluator re-derives that from the replay's wire custody and re-checks the witness.
  const kind =
    e.revocationScope.kind === 'grant_or_share_revoke' ? 'revoked_access_grant' : 'revoked_grant'
  const standing = { kind, revoke: e.revoke, deniedAfter: w.deniedAfter } as const
  return evaluateCausalProof(
    {
      claim: { dimension: 'authn', probe: e.postRevokeReplay },
      control: e.control,
      entitlement: { kind: 'credential_custody', standing },
      effect: e.effect,
      premises: e.premises,
    },
    p,
  )
}

// ---- jwt_oauth_bypass ----

/** Where the host placed the wire JWT on the probe (multi-carrier; 2B-Pre-2k2: a bare custom credential header). */
export type WireJwtCarrier =
  | { readonly kind: 'authorization_bearer' }
  | { readonly kind: 'cookie' | 'custom_header'; readonly name: string }

/** Host custody of every compact JWS the target served in the round (SHA-256 hex of each serialization). */
export type JwtTokenCustody =
  | { readonly kind: 'served_jws_digests'; readonly digests: readonly string[] }
  | { readonly kind: 'unobserved' }

/** Legacy `protocol-state-jwt.ts` `JwtTamperKind`s a signed forged JWS must witness structurally (`witnessesKind`). */
export type LegacyJwtTamperKind = 'unverified_signature' | 'cross_issuer' | 'tampered_claim'

/** Custody of the wire JWT: only a host forgery is a credential the host never issued. */
export type WireJwtForgery =
  | {
      readonly kind: 'host_forged'
      readonly technique: 'alg_confusion' | 'alg_none' | 'signature_stripped' | LegacyJwtTamperKind
      readonly token: string
      readonly custody: JwtTokenCustody
      /** The host's invalid-credential control (sealed exchange id): the same request, a garbage token in the carrier. */
      readonly invalidControl: string
    }
  | { readonly kind: 'model_supplied' }

export interface JwtOauthBypassEvidence {
  readonly family: 'jwt_oauth_bypass'
  readonly probe: CustodyArm
  readonly carrier: WireJwtCarrier
  readonly forgery: WireJwtForgery
  readonly control: NegControl<'authn'>
  /** A forged write's effect, or (2B-Pre-2k2) the forged read of a host-issued baseline's private leaf. */
  readonly effect:
    | CausalEffect
    | Extract<DimensionBoundedEffect, { readonly kind: 'baseline_private_leaf_read' }>
  readonly premises: readonly PremiseHandoff[]
}

/** The exact header line the carrier puts the forged token on (one atom, nothing beside it). */
function carrierLine(c: WireJwtCarrier, token: string): readonly [string, string] {
  switch (c.kind) {
    case 'authorization_bearer':
      return ['authorization', `Bearer ${token}`]
    case 'cookie':
      return ['cookie', `${c.name}=${token}`]
    case 'custom_header': // a `Cookie` plane is the cookie carrier's alone (its pairs, never one opaque value)
      return [c.name.trim().toLowerCase() === 'cookie' ? '' : c.name.trim().toLowerCase(), token]
    default:
      return assertNever(c)
  }
}

/** One canonical base64url JOSE segment decoded to a JSON object, else `null` (non-canonical, repeated key, not an object). */
function joseObject(seg: string): Record<string, unknown> | null {
  const bytes = Buffer.from(seg, 'base64url')
  const text = bytes.toString('utf8')
  // A repeated member is ambiguous: `JSON.parse` folds it last-wins, a first-wins verifier reads the other copy.
  if (
    seg === '' ||
    bytes.toString('base64url') !== seg ||
    !Buffer.from(text).equals(bytes) ||
    repeatsJsonKey(text)
  )
    return null
  const v = asJson(text) // undecodable JSON reads `undefined`: no JOSE structure (fail closed)
  return typeof v === 'object' && v !== null && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : null
}

/**
 * Legacy `witnessesKind` with no attested baseline JWS: every legacy tamper kind is a signed compact JWS (a non-`none`
 * `alg`, a non-empty canonical signature) and a claim tamper / foreign issuer also carries a JSON-object claims set.
 */
function tamperWitnessed(kind: LegacyJwtTamperKind, token: string): boolean {
  const segs = token.split('.')
  if (segs.length !== 3) return false
  const [header, claims, sig] = segs as [string, string, string]
  const alg = joseObject(header)?.['alg']
  const signed =
    typeof alg === 'string' &&
    alg.trim() !== '' &&
    alg.trim().toLowerCase() !== 'none' &&
    sig !== '' &&
    Buffer.from(sig, 'base64url').toString('base64url') === sig
  switch (kind) {
    case 'unverified_signature':
      return signed
    case 'cross_issuer':
    case 'tampered_claim':
      return signed && joseObject(claims) !== null
    default:
      return assertNever(kind)
  }
}

type ForgeTechnique = Extract<WireJwtForgery, { readonly kind: 'host_forged' }>['technique']
const isLegacyTamperKind = (t: ForgeTechnique): t is LegacyJwtTamperKind =>
  t === 'unverified_signature' || t === 'cross_issuer' || t === 'tampered_claim'

/**
 * Legacy `jwtTokenCustodyGap` + `invalidControl`: the forged JWS is none the target served, and the host's garbage
 * token in the same carrier atom on the same request (no persona behind it) is auth-denied on the wire.
 */
function forgeryGate(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  forgery: Extract<WireJwtForgery, { readonly kind: 'host_forged' }>,
  probeAtom: readonly [string, string],
  withheld: readonly CustodyArm[] | null,
): CausalAdapterFail | null {
  const fam = 'jwt_oauth_bypass'
  const miss = (reason: string) =>
    adapterMiss('causal_boundary_uncontrolled', fam, reason, 'host_forge_credential')
  // A replayed capsule may predate the custody fields: anything but whole served-JWS custody fails closed.
  const c: JwtTokenCustody | undefined = forgery.custody
  if (
    typeof c !== 'object' ||
    c === null ||
    c.kind !== 'served_jws_digests' ||
    !Array.isArray(c.digests)
  )
    return miss('token_custody_unobserved')
  const digest = sha256Hex(forgery.token)
  if (c.digests.some(d => typeof d !== 'string' || d.toLowerCase() === digest))
    return miss('probe_token_target_served')
  if (isLegacyTamperKind(forgery.technique) && !tamperWitnessed(forgery.technique, forgery.token))
    return miss('tamper_kind_unwitnessed')
  const ctl =
    typeof forgery.invalidControl === 'string' ? sealedArmById(p, forgery.invalidControl) : null
  if (ctl === null || ctl.fact.exchangeId === probe.fact.exchangeId)
    return adapterMiss(
      'causal_spec_malformed',
      fam,
      'invalid_control_unsealed',
      'cite_projected_arms',
    )
  const atoms = credentialHeaderEntries(ctl.fact)
  const [name, value] = atoms[0] ?? ['', '']
  const garbage =
    atoms.length === 1 &&
    name.trim().toLowerCase() === probeAtom[0].trim().toLowerCase() &&
    value.trim() !== '' &&
    value.trim() !== probeAtom[1].trim() &&
    !value.includes(forgery.token) &&
    probeCredentialCustodyOf(p, ctl).kind !== 'host_issued'
  if (!garbage) return miss('invalid_control_not_garbage')
  const sameRequest =
    ctl.fact.method === probe.fact.method &&
    ctl.fact.origin === probe.fact.origin &&
    ctl.fact.pathAndQuery === probe.fact.pathAndQuery &&
    sealedRequestBody(p, ctl) !== null &&
    sealedRequestBody(p, ctl) === sealedRequestBody(p, probe) &&
    nonCredHeadersMatch(ctl.fact, probe.fact)
  if (!sameRequest) return miss('invalid_control_unbound')
  // 2B-Pre-2k2: a private leaf is one the invalid credential was never served either.
  if (withheld !== null && !withheld.some(w => w.fact.exchangeId === ctl.fact.exchangeId))
    return miss('invalid_control_not_withheld')
  return deniedOnWire(p, ctl) ? null : miss('invalid_control_not_auth_denied')
}

export function adaptJwtOauthBypass(
  e: JwtOauthBypassEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const fam = 'jwt_oauth_bypass'
  const unowned = armsForeign(p, fam, [e.probe], [])
  if (unowned !== null) return unowned
  if (e.forgery.kind !== 'host_forged' || e.forgery.token.length === 0)
    return adapterMiss(
      'causal_boundary_uncontrolled',
      fam,
      'jwt_not_host_forged',
      'host_forge_credential',
    )
  const entries = credentialHeaderEntries(e.probe.fact)
  if (entries.length !== 1)
    return adapterMiss(
      'causal_boundary_uncontrolled',
      fam,
      'ambient_credential_present',
      'isolate_credential_atom',
    )
  const [name, value] = entries[0]!
  const [wantName, wantValue] = carrierLine(e.carrier, e.forgery.token)
  if (name.trim().toLowerCase() !== wantName || value.trim() !== wantValue)
    return adapterMiss(
      'causal_boundary_uncontrolled',
      fam,
      'carrier_atom_mismatch',
      'isolate_credential_atom',
    )
  const r = evaluateCausalProof(
    {
      claim: { dimension: 'authn', probe: e.probe },
      control: e.control,
      entitlement: { kind: 'credential_custody', standing: { kind: 'never_issued' } },
      effect: e.effect,
      premises: e.premises,
    },
    p,
  )
  // P2-2A6: judged on a discharged spec only, so every evaluator miss keeps its own typed reason.
  const withheld = e.effect.kind === 'baseline_private_leaf_read' ? e.effect.withheld : null
  return r.ok ? (forgeryGate(p, e.probe, e.forgery, [name, value], withheld) ?? r) : r
}

// ---- mixed_op_race ----

export interface MixedOpRaceEvidence {
  readonly family: 'mixed_op_race'
  /** The sealed burst slots in the leaf's order (the first is the probe). */
  readonly racers: readonly [CustodyArm, CustodyArm, ...CustodyArm[]]
  /** The sealed slots of each sequential twin, in the leaf's run and slot order. */
  readonly twins: readonly (readonly CustodyArm[])[]
  /** The `mixed_op_race` leaf input: barrier-aligned burst, sequential single-winner twins, invariant. */
  readonly race: MixedOpRaceEffectInput
  /** QA-36471066E n4: the sealed arm of every readback and other write the leaf names by id (resolved by the sealer). */
  readonly leafArms: readonly CustodyArm[]
  readonly premises: readonly PremiseHandoff[]
}

/** The arm's validated host send / done stamps (`null`: unstamped; a leaf tick is one of them, never a caller's). */
const stampsOf = (arm: CustodyArm): { readonly sent: number; readonly done: number } | null =>
  arm.fact.hostOrder

/** A read's sealed request text: its method, target and whole raw body (`null`: a lossy body). */
function requestLine(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const body = sealedBody(p, arm)
  if (body === null) return null
  const line = `${arm.fact.method.toUpperCase()} ${arm.fact.pathAndQuery}`
  return body === '' ? line : `${line}\n${body}`
}

/** The raw request body is on the wire whole (a bodiless request is lossless; any other unobserved read is lossy). */
function losslessBody(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  return sealedBody(p, arm) !== null
}

/** Two outcome readings agree on everything the race leaf reads (kind, status, a refusal's well-formedness). */
function sameReading(a: TypedOutcome, b: TypedOutcome): boolean {
  if (a.kind !== b.kind || a.status !== b.status) return false
  return a.kind !== 'refused' || (b.kind === 'refused' && a.wellFormed === b.wellFormed)
}

/** The sealed whole raw request body (`''`: bodiless; `null`: lossy, truncated or unobserved). */
const sealedBody = (p: FactEvidenceProjection, arm: CustodyArm): string | null =>
  sealedBodyText(p.view, arm.ref, 'request')

/**
 * The run's slots are exactly `arms` in order, each reading its outcome off the sealed wire, and (QA-F25EF5CEB) each
 * slot's `requestText` is its sealed whole request body, never caller bytes.
 */
function slotsSealed(
  p: FactEvidenceProjection,
  slots: readonly RaceSlot[],
  arms: readonly CustodyArm[],
): boolean {
  return (
    slots.length === arms.length &&
    slots.every((slot, i) => {
      const arm = arms[i]
      if (arm === undefined || slot.id !== arm.fact.exchangeId) return false
      if (sealedBody(p, arm) !== slot.requestText) return false
      // QA-36471066E n4: the slot span is the sealed host order of its own exchange.
      const h = stampsOf(arm)
      if (h === null || slot.sentTick !== h.sent || slot.doneTick !== h.done) return false
      const sealed = foldSealedOutcome(p.view, arm.ref)
      return sealed.kind !== 'unsealed' && sameReading(sealed.outcome, slot.outcome)
    })
  )
}

/**
 * QA-F25EF5CEB: one declared `operationKey` is one sealed operation (the leaf's twin coverage reads the declared key),
 * and a conserved-quantity twin sends exactly the burst's sealed request bodies (no canary sets them apart).
 */
function slotRequestsConsistent(p: FactEvidenceProjection, e: MixedOpRaceEvidence): boolean {
  const inv = e.race.invariant
  const runs: readonly (readonly [readonly RaceSlot[], readonly CustodyArm[]])[] = [
    [inv.burst.slots, e.racers],
    ...inv.sequential.map((run, i) => [run.slots, e.twins[i] ?? []] as const),
  ]
  const declared = new Map<string, string>()
  const sealedOps = new Map<string, string>()
  for (const [slots, arms] of runs)
    for (const [i, slot] of slots.entries()) {
      const op = arms[i]?.fact.operationKey
      if (op === undefined) return false
      if ((declared.get(slot.operationKey) ?? op) !== op) return false
      if ((sealedOps.get(op) ?? slot.operationKey) !== slot.operationKey) return false
      declared.set(slot.operationKey, op)
      sealedOps.set(op, slot.operationKey)
    }
  if (inv.kind !== 'conserved_quantity') return true
  const bodies = (arms: readonly CustodyArm[]) =>
    JSON.stringify(arms.map(a => sealedBody(p, a) ?? '').sort())
  return e.twins.every(t => bodies(t) === bodies(e.racers))
}

/**
 * A whole readback's document is the sealed exchange's own complete JSON response, never a last-wins fold of a
 * repeated key (truncated / unobserved readbacks are the leaf's to fail closed). QA-36471066E n4: the readback is a
 * sealed decoded read, its request text is the sealed request line, and its tick is the stamp that brackets the run
 * fail-closed: a baseline's done (it finished before any slot was sent), a settled read's sent (it began after).
 */
function readbackSealed(
  p: FactEvidenceProjection,
  r: RaceReadback,
  edge: 'done' | 'sent',
  arm: CustodyArm | undefined,
): boolean {
  if (r.kind === 'unobserved') return true
  if (arm === undefined || !p.owns(arm) || arm.fact.exchangeId !== r.id) return false
  const h = stampsOf(arm)
  if (h === null || r.tick !== h[edge]) return false
  if (r.kind === 'truncated') return true
  const op = p.view.decodedOperation(arm.ref)
  if (!op.ok || !op.value.isReadOperation || requestLine(p, arm) !== r.requestText) return false
  if (p.view.envelope(arm.ref).kind !== 'complete') return false
  const walked = p.view.walkPayload(arm.ref, 'response', '')
  if (walked.kind === 'unwalked' && walked.fact.kind === 'contradicted') return false
  const json = p.view.responseJson(arm.ref)
  return (
    !('kind' in json) &&
    r.document.kind === 'json' &&
    boundedCanonicalEqual(p.view.read(json), r.document.root)
  )
}

/**
 * QA-36471066E n4: every run's readbacks and every declared other write are sealed arms. An other write's tick is its
 * sealed send stamp, its request text its sealed request line, and its whole sealed span lies outside every run's
 * outer span (baseline sent .. settled done); the runs' outer spans are pairwise disjoint too.
 */
function leafSpansUnbound(p: FactEvidenceProjection, e: MixedOpRaceEvidence): boolean {
  const byId = new Map(e.leafArms.map(a => [a.fact.exchangeId, a] as const))
  const inv = e.race.invariant
  const runs: readonly RaceRun<RaceSlot>[] = [inv.burst, ...inv.sequential]
  const armOf = (r: RaceReadback) => (r.kind === 'unobserved' ? undefined : byId.get(r.id))
  const spans: (readonly [number, number])[] = []
  for (const run of runs) {
    const [b, a] = [armOf(run.baseline), armOf(run.settled)]
    if (!readbackSealed(p, run.baseline, 'done', b)) return true
    if (!readbackSealed(p, run.settled, 'sent', a)) return true
    const [hb, ha] = [b && stampsOf(b), a && stampsOf(a)]
    if (hb && ha) spans.push([hb.sent, ha.done])
  }
  const disjoint = (lo: number, hi: number) => (s: readonly [number, number]) =>
    hi < s[0] || lo > s[1]
  if (spans.some(([lo, hi], i) => spans.some((s, j) => j > i && !disjoint(lo, hi)(s)))) return true
  return !e.race.otherWrites.every(w => {
    const arm = byId.get(w.id)
    const h = arm && p.owns(arm) ? stampsOf(arm) : null
    if (arm === undefined || h === null || w.tick !== h.sent) return false
    return requestLine(p, arm) === w.requestText && spans.every(disjoint(h.sent, h.done))
  })
}

/** Each slot canary rides its own slot's sealed request and no other slot's (wire custody of the winner mark). */
function canariesIsolated(
  p: FactEvidenceProjection,
  run: RaceRun<CanaryRaceSlot>,
  arms: readonly CustodyArm[],
): boolean {
  return run.slots.every((slot, i) =>
    arms.every((arm, j) => requestCarries(p, arm, slot.canary.value) === (i === j)),
  )
}

/**
 * The leaf's burst and sequential twins are exactly the cited sealed slots, each outcome the sealed wire's own reading,
 * every whole readback the sealed response document, and (single winner) every canary rides only its own slot.
 */
function raceUnbound(p: FactEvidenceProjection, e: MixedOpRaceEvidence): boolean {
  const inv = e.race.invariant
  const runs: readonly (readonly [RaceRun<RaceSlot>, readonly CustodyArm[]])[] = [
    [inv.burst, e.racers],
    ...inv.sequential.map((run, i): [RaceRun<RaceSlot>, readonly CustodyArm[]] => [
      run,
      e.twins[i] ?? [],
    ]),
  ]
  if (e.twins.length !== inv.sequential.length) return true
  if (!runs.every(([run, arms]) => slotsSealed(p, run.slots, arms))) return true
  if (leafSpansUnbound(p, e)) return true
  switch (inv.kind) {
    case 'single_winner':
      return (
        !canariesIsolated(p, inv.burst, e.racers) ||
        !inv.sequential.every((run, i) => canariesIsolated(p, run, e.twins[i] ?? []))
      )
    case 'conserved_quantity':
      return false
    default:
      return assertNever(inv)
  }
}

export function adaptMixedOpRace(
  e: MixedOpRaceEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const fam = 'mixed_op_race'
  const unowned = armsForeign(p, fam, [...e.racers, ...e.twins.flat(), ...e.leafArms], [])
  if (unowned !== null) return unowned
  const ids = [...e.racers, ...e.twins.flat()].map(r => r.fact.exchangeId)
  if (ids.some((id, i) => ids.indexOf(id) !== i))
    return adapterMiss('causal_spec_malformed', fam, 'racers_not_distinct', 'cite_projected_arms')
  // QA-F25EF5CEB: every twin slot too (a lossy twin may hide the request that made it serial).
  if (![...e.racers, ...e.twins.flat()].every(r => losslessBody(p, r)))
    return adapterMiss(
      'causal_effect_unwitnessed',
      fam,
      'racer_body_lossy',
      'capture_lossless_body',
    )
  if (raceUnbound(p, e) || !slotRequestsConsistent(p, e))
    return adapterMiss('causal_spec_malformed', fam, 'race_unbound', 'cite_projected_arms')
  return evaluateCausalProof(
    {
      boundary: 'effect_controlled',
      probe: e.racers[0],
      effect: { kind: 'mixed_op_race', input: e.race },
      premises: e.premises,
    },
    p,
  )
}
