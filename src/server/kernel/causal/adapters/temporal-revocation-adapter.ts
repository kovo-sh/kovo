/**
 * 2B-Pre-4k3: the `temporal_revocation` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist), split out of `./auth-lifecycle-causal-adapter.ts` (which re-exports it and is never imported here).
 * Same contract as `./non-authz-causal-adapter.ts`: family gates only veto, and the only confirm is an
 * `evaluateCausalProof` discharge of the composed `authn` spec on the same sealed projection.
 *
 * A total `RevocationEffectWitness` shows the revocation took effect on the wire (the revoked grant G0 served an
 * operation before the revoke and is wire-denied the same request after it), strictly before the post-revoke replay
 * (`effectWitness < postRevokeReplay`: an async revocation still in flight never confirms). The replay is not the
 * revoking issuer's own kept session, and a re-login after the revoke mints a sibling grant G1 != G0 (a re-issued G0 is
 * a live credential). Only then does the adapter hand the evaluator the `credential_custody` standing `revoked_grant`
 * (C104a W1): the evaluator re-derives from the replay's sealed broker wire custody that G0 is host-issued and re-checks
 * G0's wire-denied effect arm on its exact atoms.
 *  - P2-2A6 parity (legacy `RevocationKind`, GEN10-W2 `freshLoginDenied`, self-service G0): a credential revocation
 *    takes effect as a `401` (a `403` shows G0 lost a grant, never that it stopped authenticating), a re-login the wire
 *    refuses is an account lock (`fresh_login_denied`) no sibling grant witnesses, and a revoke issued under G0's own
 *    persona must be G0 itself (a sibling session of the same persona revoking G0 is neither self-service nor revoker).
 *  - 2B-Pre-4k: a `read_replay_post_revoke` effect replays G0's own whole read, served to G0 strictly before the revoke
 *    (`own_read_after_revoke`: data first served after it was never G0's pre-revoke grant), under every gate above.
 *  - 2B-Pre-4k2 `RevocationScope` (JUDGE-TEMPORAL-REVOCATION-KINDS): `credential_revoke` is a strict 401 (GEN10-W2: the
 *    G0-minting login refused after the revoke on `password_reset` / `account_disable`, an id-free effect path on the
 *    latter); `grant_or_share_revoke` takes 401 / 403 / 404 beside a pre-grant 403 / 404 of the replay's own request
 *    < the revoker's grant write < `servedBefore`, the target's ids named by grant, revoke and replay, and no `DELETE`
 *    of the target (G0 stays authenticated, so a sibling route any user may call never shows the grant unenforced).
 *  - 2B-Pre-4k3 (legacy `temporal-revocation.ts` parity): the revoke is a served state-changing request read off the
 *    sealed wire by `revocationAck` (a substantive `2xx`, a bodiless `204`, or a same-origin non-login PRG
 *    `302` / `303`; never a login bounce, a redirect back to the request's own path, or a read). G0 may revoke ITSELF
 *    (the revoke carries exactly the replay's credential atoms) only on the self-service kinds `logout`,
 *    `token_revoke` and `password_reset`; `account_disable`, `grant_revoke` and `share_revoke` keep the strict
 *    `replay_is_issuer_session` veto (another principal is the revoker). The effect witness is unchanged on every kind.
 *  - 2B-Pre-4k4 (legacy FP parity): the anonymous control is decisive (never `404` / `5xx`) and host-placed strictly
 *    outside every revocation arm; a credential revocation's effect refuses another surface than the replay; a `3xx`
 *    effect is an account-scoped login challenge (`loginChallengeRedirect`); the fresh login mints G0's very cookie
 *    name and value; a malformed stamp on any arm is unordered (never `seq`-ordered). An empty-bodied `200` revoke
 *    (`empty_ok`) stands only on the `served_then_denied` obligations.
 *  - 2B-4 (sole temporal settlement; the legacy oracle is deleted): on `password_reset` / `account_disable` a read
 *    replay's fresh login is granted strictly before G0's own baseline read (`fresh_login_after_baseline`), and a
 *    denied-redirect effect lands on the anonymous control's auth sink (same origin, normalized path and protocol
 *    request kind, when the anonymous control is redirected too; `revocation_effect_redirect_unlike_anon`).
 *  - `c60-50098b58e6`: a read replay served, then refused on the same credential and surface strictly later in the
 *    sealed ledger (cited or not), was a stale copy of a revocation still propagating (`revocation_denied_after_replay`).
 *    `c60-dadd767f2b` / `c60-7737772b48` / `c60-da3d07e7d4`: one rule reads every refusal ({@link refusesRead}).
 */
import { all, evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import type { CodesOf } from '../../primitives/obligation-types.ts'
import {
  foldSealedOutcome,
  foldStatus,
  outcomeAdmits,
  responseMediaType,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import {
  hostOrderMalformed,
  probeCredentialCustodyOf,
  redirectEffectNotChallenge,
  revocationAck,
} from '../credential-custody.ts'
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
  servedOk,
  type CausalAdapterEvaluation,
  type CausalAdapterFail,
} from './non-authz-causal-adapter.ts'
import { sealedBodyText } from '../../wire-leaves.ts'
import { matchAuthWireSink } from '../../../core/http/auth-custody-facts.ts'
import {
  isSingleLocationUri,
  normalizedRedirectPath,
} from '../../support/redirect-target-grammar.ts'
import {
  credentialFreeDenial,
  mayRelate,
  OWNER_AXIS,
  TARGET_AXIS,
  wholeOkRead,
} from '../../support/delete-held.ts'
import { hasNoCredential } from '../../support/request-credentials.ts'
import { classifySessionBoundary } from '../../support/session-boundary.ts'
import { idTokens } from '../../support/shared-authz-bedrock.ts'
import { requestPathSegments } from '../../support/object-address.ts'

/** The arm is wire-denied as an attested credit (a wire `401` / `403` or an auth-sink redirect). */
export const deniedOnWire = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const o = foldSealedOutcome(p.view, arm.ref)
  return o.kind === 'denied' && outcomeAdmits(o, 'denied', 'credit')
}

/** A request's sealed text: its method, target and whole raw body (`null`: a lossy, truncated or unobserved body). */
export function requestLine(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const body = sealedBodyText(p.view, arm.ref, 'request')
  if (body === null) return null
  const line = `${arm.fact.method.toUpperCase()} ${arm.fact.pathAndQuery}`
  return body === '' ? line : `${line}\n${body}`
}

/** Total wire witness that a revocation took effect (no other arm credits). */
type RevocationEffectWitness =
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

/** The closed revocation kinds a round may name; anything else fails closed before a request is armed. */
export type RevocationKind = RevocationScope<unknown>['revocation']
export const REVOCATION_KINDS: readonly RevocationKind[] = Object.freeze([
  'logout',
  'password_reset',
  'token_revoke',
  'account_disable',
  'grant_revoke',
  'share_revoke',
])
export const isRevocationKind = (k: unknown): k is RevocationKind =>
  typeof k === 'string' && (REVOCATION_KINDS as readonly string[]).includes(k)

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
const EFFECT_BEFORE_REPLAY = [
  need({ kind: 'before', a: 'served', b: 'revoke' }, 'effect_baseline_after_revoke'),
  need({ kind: 'before', a: 'revoke', b: 'denied' }, 'effect_precedes_revoke'),
  need({ kind: 'before', a: 'denied', b: 'replay' }, 'replay_precedes_effect'),
  need({ kind: 'same', a: 'served', b: 'denied', axis: SAME_REQUEST }, 'effect_witness_unbound'),
  need(
    { kind: 'same', a: 'denied', b: 'replay', axis: ['principal'] },
    'effect_witness_other_grant',
  ),
] as const
const REVOCATION = all(
  ...EFFECT_BEFORE_REPLAY,
  need(
    { kind: 'neg_control', a: 'replay', ctrl: 'revoke', dimension: 'principal' },
    'replay_is_issuer_session',
  ),
)
/** A self-service revocation G0 issued itself: the issuer-session veto is the very shape it witnesses. */
const SELF_REVOCATION = all(...EFFECT_BEFORE_REPLAY)
/** The revoke carries exactly the replay's attested credential atoms (an unattested pair never binds). */
const SELF_ISSUED = need(
  { kind: 'same', a: 'revoke', b: 'replay', axis: ['principal'] },
  'revoke_not_self_issued',
)

/** Legacy `temporal-revocation.ts` self-service kinds, the only ones G0 may issue against itself. */
function selfServiceKind(s: RevocationScope<unknown>): boolean {
  switch (s.revocation) {
    case 'logout':
    case 'token_revoke':
    case 'password_reset':
      return true
    case 'account_disable':
    case 'grant_revoke':
    case 'share_revoke':
      return false
    default:
      return assertNever(s)
  }
}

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

/** GEN10-W2: the login minted G0 before G0's own replayed read was served (a later login re-issued a live G0). */
const FRESH_LOGIN_BEFORE_OWN = need(
  { kind: 'before', a: 'granted', b: 'own' },
  'fresh_login_after_baseline',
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
  const anon = e.control.kind === 'anon_denied' ? e.control.ctrl : e.control.anonRead
  const own = e.effect.kind === 'read_replay_post_revoke' ? [e.effect.ownBefore] : []
  if (hostOrderMalformed([...named, anon, ...own]))
    return revocationMiss('host_order_partially_stamped')
  const access = e.revocationScope.kind === 'grant_or_share_revoke'
  const effect = foldSealedOutcome(p.view, w.deniedAfter.ref)
  const refused =
    deniedOnWire(p, w.deniedAfter) || (access && outcomeAdmits(effect, 'not_found', 'credit'))
  // An `empty_ok` revoke stands only on the served_then_denied obligations below (EFFECT_BEFORE_REPLAY). Both effect
  // arms are idempotent reads (legacy `revocationEffectWitnessed`): a write's replay is refused for its own reasons (a
  // consumed / rotated token), never because the grant was revoked.
  if (
    revocationAck(p, e.revoke) === 'unserved' ||
    !servedOk(p, w.servedBefore) ||
    !refused ||
    !decodedRead(p, w.servedBefore) ||
    !decodedRead(p, w.deniedAfter)
  )
    return revocationMiss('revocation_effect_unwitnessed')
  if (!access && effect.kind === 'denied' && effect.outcome.kind === 'forbidden')
    return revocationMiss('revocation_effect_authz_only')
  if (redirectEffectNotChallenge(p, w.deniedAfter))
    return revocationMiss('revocation_effect_redirect_not_login_challenge')
  if (!redirectLikeAnon(p, w.deniedAfter, anon))
    return revocationMiss('revocation_effect_redirect_unlike_anon')
  if (!access && sameSurface(p, w.deniedAfter, e.postRevokeReplay))
    return revocationMiss('revocation_effect_on_replayed_surface')
  const anonMiss = anonControlGate(p, anon, [
    w.servedBefore,
    e.revoke,
    w.deniedAfter,
    e.postRevokeReplay,
    ...own,
  ])
  if (anonMiss !== null) return anonMiss
  const arms = {
    served: w.servedBefore.fact.exchangeId,
    revoke: e.revoke.fact.exchangeId,
    denied: w.deniedAfter.fact.exchangeId,
    replay: e.postRevokeReplay.fact.exchangeId,
  }
  const self = { arms: { revoke: arms.revoke, replay: arms.replay }, groups: {} }
  const selfIssued =
    selfServiceKind(e.revocationScope) && evaluateObligationTree(SELF_ISSUED, p.view, self).ok
  const tree = selfIssued ? SELF_REVOCATION : REVOCATION
  return (
    obligationGate(p, tree, { arms, groups: {} }, 'causal_boundary_uncontrolled') ??
    scopeGate(p, e, w, arms) ??
    (selfIssued ? null : selfServiceGate(p, e.revoke, w.servedBefore))
  )
}

/**
 * 2B-Pre-4k4 (legacy `same_surface_reuse`, `exchangeSurface`: origin, method, path and operation): a credential
 * revocation's effect is witnessed on ANOTHER surface than the replay (a refusal of the replayed operation itself, then
 * that operation served, is a flapping route, never a revoked grant). Distinct only when the sealed view wire-contradicts
 * any one of origin, object or operation (each bound alone); an unobserved dimension is never distinct (fail closed).
 */
function sameSurface(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  return !SURFACE_AXES.some(axis => {
    const bound = p.view.bind(b.ref, a.ref, [axis], { baseline: null })
    return 'kind' in bound && bound.kind === 'miss' && bound.fact.kind === 'contradicted'
  })
}
const SURFACE_AXES = ['origin', 'object', 'operation'] as const

/**
 * 2B-4 (legacy `redirectedLikeAnon`): when the anonymous control is itself redirected, a `3xx` effect refuses G0 only
 * by sending it to that very auth sink: the same origin and canonical target path, both a protocol challenge (an
 * OAuth2 authorization / SAML request) or both a page. A non-redirect anonymous control (`401`) binds no target and
 * leaves a `3xx` effect to `loginChallengeRedirect`; any non-redirect effect passes through.
 */
function redirectLikeAnon(
  p: FactEvidenceProjection,
  effect: CustodyArm,
  anon: CustodyArm,
): boolean {
  const redirected = (arm: CustodyArm) => {
    const o = foldSealedOutcome(p.view, arm.ref)
    return o.kind === 'denied' && o.outcome.kind === 'redirect'
  }
  if (!redirected(effect) || !redirected(anon)) return true
  const target = authSinkTarget(p, effect)
  return target !== null && target === authSinkTarget(p, anon)
}

/** The arm's one sealed `Location` as `<protocol|page>:<origin><canonical path>` (`null`: none, several, unread). */
function authSinkTarget(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const locs = p.view.wireHeaders(arm.ref, 'response', 'location')
  if ('kind' in locs || locs.length !== 1) return null
  const raw = p.view.read(locs[0]!).trim()
  const base = URL.parse(arm.fact.pathAndQuery, URL.parse(arm.fact.origin.trim()) ?? undefined)
  const target = isSingleLocationUri(raw) && base ? URL.parse(raw, base) : null
  const path = target && normalizedRedirectPath(target.pathname, true)
  if (!target || !path) return null
  const url = `${target.origin}${path}${target.search}${target.hash}`
  const wire = matchAuthWireSink({ method: 'GET', url, body: null })
  const protocol =
    wire?.kind === 'oauth2_authorization_request' ||
    (wire?.kind === 'saml2_message' && wire.message === 'request')
  return `${protocol ? 'protocol' : 'page'}:${target.origin.toLowerCase()}${path}`
}

/**
 * 2B-Pre-4k4 (legacy `anon_control_invalid` / `anon_control_inconclusive`): the anonymous control is decisive (served,
 * or wire-denied `401` / `403` / auth-sink `3xx`), never a `404` / `5xx` that proves nothing, and host order places it
 * strictly before or after every revocation arm: one sent while the revocation was in flight, or unordered against an
 * arm (mixed stamps), may have observed either side of it.
 */
function anonControlGate(
  p: FactEvidenceProjection,
  anon: CustodyArm,
  arms: readonly CustodyArm[],
): CausalAdapterFail | null {
  if (foldSealedOutcome(p.view, anon.ref).kind !== 'ok' && !deniedOnWire(p, anon))
    return revocationMiss('anon_control_inconclusive')
  const placed = arms.every(a => {
    const rel = p.view.order(anon.ref, a.ref)
    return rel === 'before' || rel === 'after'
  })
  return placed ? null : revocationMiss('anon_control_straddles_revocation')
}

/** The arm's request decodes to an idempotent read operation (an undecoded request is no read; fail closed). */
const decodedRead = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && op.value.isReadOperation
}

const servedWrite = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  return servedOk(p, arm) && op.ok && !op.value.isReadOperation
}

type TemporalRevocationMiss =
  | 'anon_control_inconclusive'
  | 'anon_control_straddles_revocation'
  | 'fresh_login_denied'
  | 'fresh_login_granted_not_minting'
  | 'fresh_login_still_granted'
  | 'grant_event_not_bound'
  | 'grant_resource_unbound'
  | 'host_order_partially_stamped'
  | 'pre_grant_control_not_refused'
  | 'revocation_deleted_revoked_target'
  | 'revocation_denied_after_replay'
  | 'revocation_effect_authz_only'
  | 'revocation_effect_not_account_scoped'
  | 'revocation_effect_on_replayed_surface'
  | 'revocation_effect_redirect_not_login_challenge'
  | 'revocation_effect_redirect_unlike_anon'
  | 'revocation_effect_unwitnessed'
  | 'sibling_grant_unserved'
/**
 * Every code this adapter itself rejects with; `leads/reject-codes/temporal-revocation.ts` classifies each (a gap fails
 * `tsc`). `SELF_ISSUED` only selects the self-service tree and never rejects.
 */
export type TemporalRevocationCausalReject =
  | TemporalRevocationMiss
  | 'revocation_event_not_bound_to_credential'
  | CodesOf<typeof OWN_READ_BEFORE_REVOKE>
  | CodesOf<typeof REVOCATION>
  | CodesOf<typeof LOGIN_REPEAT>
  | CodesOf<typeof FRESH_LOGIN>
  | CodesOf<typeof FRESH_LOGIN_BEFORE_OWN>
  | CodesOf<typeof ACCOUNT_SCOPED>
  | CodesOf<typeof GRANT_WITNESS>

const revocationMiss = (reason: TemporalRevocationMiss): CausalAdapterFail =>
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
      // GEN10-W2: the login mints G0's very cookie (name and value); one value under another cookie name is no G0.
      const g0 = w.servedBefore.fact.wireAuthCustody?.wireCredentialAtoms ?? []
      const mints = granted.fact.wireAuthCustody?.setCookieTransitions.some(
        t =>
          t.kind === 'minted' &&
          g0.some(a => a.carrier === 'cookie' && a.name === t.name && a.valueHmac === t.valueHmac),
      )
      if (!servedWrite(p, granted) || mints !== true)
        return revocationMiss('fresh_login_granted_not_minting')
      if (!deniedOnWire(p, denied)) return revocationMiss('fresh_login_still_granted')
      const login = { ...arms, granted: granted.fact.exchangeId, refused: denied.fact.exchangeId }
      const own = e.effect.kind === 'read_replay_post_revoke' ? e.effect.ownBefore.fact : null
      const bound =
        obligationGate(p, FRESH_LOGIN, { arms: login, groups: {} }, code) ??
        (own === null
          ? null
          : obligationGate(
              p,
              FRESH_LOGIN_BEFORE_OWN,
              { arms: { granted: login.granted, own: own.exchangeId }, groups: {} },
              code,
            ))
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
 * Legacy self-service G0 parity: once G0 is a host persona's grant, a revoke G0 did not issue itself (a self-service
 * kind whose revoke carries G0's exact atoms skips this gate) is issued by another attested persona (a revoker; the
 * revoke IS G0 on a strict kind is the `replay_is_issuer_session` veto above). A revoke under G0's own persona on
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

/**
 * Whether `later` no longer serves the read (veto polarity only; `c60-dadd767f2b`, `c60-7737772b48`, `c60-da3d07e7d4`).
 * The very request was served whole at the replay, so a non-`2xx` status alone decides, whatever the app words it as:
 *  - a `3xx` naming a `Location` (any page; a `304` names none and revalidates the served read);
 *  - any `4xx` but a `429`, which throttles the caller and says nothing of the session;
 *  - a `2xx` that does not show the read still served ({@link stillServes}): a refusal (alone or beside a record), an
 *    error the app only words in prose, a sign-in page, an empty or a cut body.
 * A page really deleted after the replay is refused too: that round ends inconclusive.
 */
function refusesRead(p: FactEvidenceProjection, replay: CustodyArm, later: CustodyArm): boolean {
  const wire = foldStatus(p.view.read(p.view.status(later.ref)))
  switch (wire.kind) {
    case 'unauthenticated':
    case 'forbidden':
    case 'not_found':
    case 'refused':
      return true
    case 'ambiguous':
      return wire.band === 'client'
    case 'throttled':
    case 'error':
      return false
    case 'redirect': {
      const locs = p.view.wireHeaders(later.ref, 'response', 'location')
      return 'kind' in locs || locs.length > 0
    }
    case 'ok':
      return !stillServes(p, replay, later)
    default:
      return assertNever(wire)
  }
}

/**
 * Whether the `2xx` answer `later` shows the read still served: a whole sealed body carrying substantive data, stating
 * no error or refusal, on no session boundary (a sign-in page), in the media type `replay` served the read in (a plain
 * text or HTML notice in place of a JSON record is no record). Anything the seal cannot read in full is no such proof.
 */
function stillServes(p: FactEvidenceProjection, replay: CustodyArm, later: CustodyArm): boolean {
  const o = foldSealedOutcome(p.view, later.ref)
  if (!wholeOkRead(p, later) || !outcomeAdmits(o, 'ok', 'credit') || o.kind !== 'ok') return false
  if (responseMediaType(p, later) !== responseMediaType(p, replay)) return false
  const session = classifySessionBoundary({
    outcome: o.outcome,
    presentedCredential: later.fact.hasAuthHeaders,
    responseHeaders: later.fact.responseHeaders,
    body: sealedBodyText(p.view, later.ref, 'response'),
  })
  return session !== 'boundary'
}

/** Sealed broker custody attests the request carried no credential and withheld none, so it is never G0's read. */
const attestedAnonymous = (arm: CustodyArm): boolean => {
  const c = arm.fact.wireAuthCustody
  return c !== null && c.livenessAblatedAtomHmac === null && hasNoCredential(arm.fact)
}

/**
 * `c60-50098b58e6`: some sealed exchange strictly after the served read `replay` refuses that same read of G0, so the
 * revocation was still propagating when the replay was served (a stale per-route cache, a lagging node). Veto polarity
 * (`mayRelate`): only a wire contradiction on the surface or the credential, or an attested credential-free request, rules
 * a refusal ({@link refusesRead}) out; its other headers never do (a `Cache-Control: no-cache` re-read is the same read).
 * A `5xx` or an exchange not provably later is no later refusal, and a write replay is never judged here (its repeat is
 * refused for its own reasons, as a consumed token is). A grant / share read replay never confirms at all
 * (`read_replay_unrevoked`).
 */
function deniedAfterReplay(p: FactEvidenceProjection, replay: CustodyArm): boolean {
  if (!servedOk(p, replay) || !decodedRead(p, replay)) return false
  return p.facts.some(f => {
    const later = p.arm(f)
    if (later === null || p.view.order(replay.ref, later.ref) !== 'before') return false
    if (!refusesRead(p, replay, later)) return false
    const anonymous =
      foldSealedOutcome(p.view, later.ref).kind === 'denied'
        ? credentialFreeDenial(p, replay, later)
        : attestedAnonymous(later)
    return (
      !anonymous &&
      mayRelate(p, TARGET_AXIS, replay, later) &&
      mayRelate(p, OWNER_AXIS, replay, later)
    )
  })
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
  if (deniedAfterReplay(p, e.postRevokeReplay))
    return revocationMiss('revocation_denied_after_replay')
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
