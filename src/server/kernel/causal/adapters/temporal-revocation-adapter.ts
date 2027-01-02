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
 *    name and value (U-07: its own answer may be a PRG `302` / `303` or a bodiless `204`, read by `revocationAck` like a
 *    revoke's); a malformed stamp on any arm is unordered (never `seq`-ordered). An empty-bodied `200` revoke
 *    (`empty_ok`) stands only on the `served_then_denied` obligations.
 *  - 2B-4 (sole temporal settlement; the legacy oracle is deleted): on `password_reset` / `account_disable` a read
 *    replay's fresh login is granted strictly before G0's own baseline read (`fresh_login_after_baseline`), and a
 *    denied-redirect effect lands on the anonymous control's auth sink (same origin, normalized path and protocol
 *    request kind, when the anonymous control is redirected too; `revocation_effect_redirect_unlike_anon`).
 *  - `c60-50098b58e6`: a read replay served, then refused on the same credential and surface strictly later in the
 *    sealed ledger (cited or not), was a stale copy of a revocation still propagating (`revocation_denied_after_replay`).
 *    `c60-dadd767f2b` / `c60-7737772b48` / `c60-da3d07e7d4`: one rule reads every refusal ({@link refusesRead}).
 *  - Hybrid sessions ({@link TemporalCredentialAblation}): a G0 of several credentials confirms only once the wire shows
 *    which of them the replay needed. Else one credential may have witnessed the refusal and another, never revoked (a
 *    short-lived signed token beside a session id), served the replay (`multi_atom_credential_unablated`).
 *  - Cold restart (`./temporal-revocation-restart.ts`): a round that cites a host restart between G0's refusal and its
 *    replay must also show, on one host clock, that the session store survived it (veto only).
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
import { evaluateTypedStateDelta } from '../delta-witness.ts'
import { codecDocumentOf } from '../sealed-owner-read.ts'
import type { WireCredentialAtom } from '../../../core/ports/kernel-host-ports.ts'
import { boundedCanonicalEqual } from '../../support/bounded-json-walk.ts'
import { isCleanClientRejection } from './authz-wire-helpers.ts'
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
import { setCookieAttributes, setCookieLines } from '../../../core/http/html-wire-codec.ts'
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
import { hasNoCredential, isMaskedWireValue } from '../../support/request-credentials.ts'
import { classifySessionBoundary } from '../../support/session-boundary.ts'
import { idTokens } from '../../support/shared-authz-bedrock.ts'
import { requestPathSegments } from '../../support/object-address.ts'
import {
  atomSetOf,
  coldRestartGate,
  decodedRead,
  deniedOnWire,
  requestLine,
  sameAtoms,
  sameRequest,
  sameSurface,
  strictlyBefore,
  type AtomSet,
  type ColdRestartReject,
  type TemporalRestartBoundary,
} from './temporal-revocation-restart.ts'

export { deniedOnWire, requestLine }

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
  readonly credentialAblation: TemporalCredentialAblation<CustodyArm>
  /** The host restarted the target between G0's refusal and its replay (absent: no restart; judged as before). */
  readonly restartBoundary?: TemporalRestartBoundary<CustodyArm>
  readonly premises: readonly PremiseHandoff[]
}

/**
 * Which credentials of G0 the replay needed, by wire answers. `single_atom`: G0 is one credential, which the anonymous
 * control already left out. `leave_one_out`: the replayed request, sent once without each credential of G0 between the
 * effect and the replay, was refused every time. `isolated_subset`: a proper subset of G0 alone was served before the
 * revocation, refused after it, and then served the replayed request; `ablations` leave one of several out. A replayed
 * write is sent with a host value of its own: the effect cites a round for it, and `ablations` its anonymous control.
 */
export type TemporalCredentialAblation<A> =
  | { readonly kind: 'single_atom' }
  | { readonly kind: 'leave_one_out'; readonly ablations: readonly A[] }
  | {
      readonly kind: 'isolated_subset'
      readonly servedBeforeSubset: A
      readonly deniedAfterSubset: A
      readonly replaySubset: A
      readonly ablations: readonly A[]
    }

/** The same ablation with every cited arm mapped through `f`. */
export function mapCredentialAblation<A, B>(
  c: TemporalCredentialAblation<A>,
  f: (a: A) => B,
): TemporalCredentialAblation<B> {
  switch (c.kind) {
    case 'single_atom':
      return c
    case 'leave_one_out':
      return { kind: c.kind, ablations: c.ablations.map(f) }
    case 'isolated_subset':
      return {
        kind: c.kind,
        servedBeforeSubset: f(c.servedBeforeSubset),
        deniedAfterSubset: f(c.deniedAfterSubset),
        replaySubset: f(c.replaySubset),
        ablations: c.ablations.map(f),
      }
    default:
      return assertNever(c)
  }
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
  const roles = [e.revoke, e.postRevokeReplay, w.servedBefore, w.deniedAfter, ...scopeArms]
  const ablated: CustodyArm[] = []
  mapCredentialAblation(e.credentialAblation, a => ablated.push(a))
  const b = e.restartBoundary
  const bounding = b ? [b.postRevokeRefusal, b.unrevokedBefore, b.unrevokedAfter] : []
  const named = [...roles, ...ablated, ...bounding]
  const unowned = armsForeign(p, 'temporal_revocation', named, [])
  if (unowned !== null) return unowned
  const anon = e.control.kind === 'anon_denied' ? e.control.ctrl : e.control.anonRead
  const own = e.effect.kind === 'read_replay_post_revoke' ? [e.effect.ownBefore] : []
  if (hostOrderMalformed([...named, anon, ...own]))
    return revocationMiss('host_order_partially_stamped')
  if (b !== undefined) {
    const unrestarted = coldRestartGate(p, b, {
      scope: e.revocationScope.kind,
      servedBefore: [w.servedBefore, ...own],
      revoke: e.revoke,
      postRestartReplay: e.postRevokeReplay,
      anonControl: anon,
      ablations: replaysOfParts(e.credentialAblation),
    })
    if (unrestarted !== null) return unrestarted
  }
  const access = e.revocationScope.kind === 'grant_or_share_revoke'
  // An `empty_ok` revoke stands only on the served_then_denied obligations below (EFFECT_BEFORE_REPLAY). Both effect
  // arms are idempotent reads (legacy `revocationEffectWitnessed`): a write's replay is refused for its own reasons (a
  // consumed / rotated token), never because the grant was revoked.
  if (
    revocationAck(p, e.revoke) === 'unserved' ||
    !servedOk(p, w.servedBefore) ||
    !decodedRead(p, w.servedBefore)
  )
    return revocationMiss('revocation_effect_unwitnessed')
  const unrefused = effectRefusalMiss(p, w.deniedAfter, access, anon)
  if (unrefused !== null) return revocationMiss(unrefused)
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
    (selfIssued ? null : selfServiceGate(p, e.revoke, w.servedBefore)) ??
    credentialAblationGate(p, e, w, anon, [...roles, anon, ...own])
  )
}

/** The arms of an ablation that send, or leave out, a part of G0 beside its replay. */
function replaysOfParts(c: TemporalCredentialAblation<CustodyArm>): readonly CustodyArm[] {
  switch (c.kind) {
    case 'single_atom':
      return []
    case 'leave_one_out':
      return c.ablations
    case 'isolated_subset':
      return [c.replaySubset, ...c.ablations]
    default:
      return assertNever(c)
  }
}

/** Why `denied` is no refusal of the revoked grant's effect read (`null`: it is one). */
function effectRefusalMiss(
  p: FactEvidenceProjection,
  denied: CustodyArm,
  access: boolean,
  anon: CustodyArm,
): TemporalRevocationMiss | null {
  const effect = foldSealedOutcome(p.view, denied.ref)
  const refused =
    deniedOnWire(p, denied) || (access && outcomeAdmits(effect, 'not_found', 'credit'))
  if (!refused || !decodedRead(p, denied)) return 'revocation_effect_unwitnessed'
  if (!access && effect.kind === 'denied' && effect.outcome.kind === 'forbidden')
    return 'revocation_effect_authz_only'
  if (redirectEffectNotChallenge(p, denied)) return 'revocation_effect_redirect_not_login_challenge'
  return redirectLikeAnon(p, denied, anon) ? null : 'revocation_effect_redirect_unlike_anon'
}

/** `arm` is provably before `from` or after `to` (an unordered arm is not). */
const outsideWindow = (
  p: FactEvidenceProjection,
  arm: CustodyArm,
  from: CustodyArm,
  to: CustodyArm,
): boolean => strictlyBefore(p, arm, from) || strictlyBefore(p, to, arm)

const setsNoCookie = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const cookies = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  return !('kind' in cookies) && cookies.length === 0
}

/**
 * Whether the answer mints no credential: it sets no cookie, or only sends back cookies `arm` itself sent, each under
 * its own name with its value unchanged (a rolling session's new expiry). Broker custody decides by value HMAC when it
 * sealed any `Set-Cookie`, one for every recorded line; else the sealed `Cookie` and `Set-Cookie` values do. A cleared,
 * renamed, changed, masked or unread cookie is no such answer.
 */
function mintsNoCredential(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const wire = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  if ('kind' in wire) return false
  const lines = wire.flatMap(l => setCookieLines(p.view.read(l)))
  const sealed = arm.fact.wireAuthCustody?.setCookieTransitions ?? []
  if (sealed.length > 0) {
    const held = arm.fact.wireAuthCustody?.wireCredentialAtoms ?? []
    const unchanged = (name: string, value: string) =>
      held.some(a => a.carrier === 'cookie' && a.name === name && a.valueHmac === value)
    return (
      sealed.length >= lines.length &&
      sealed.every(t => t.kind === 'minted' && unchanged(t.name, t.valueHmac))
    )
  }
  if (wire.length === 0) return true
  const cookies = p.view.wireHeaders(arm.ref, 'request', 'cookie')
  if ('kind' in cookies || lines.length === 0) return false
  const sent = new Set(cookies.flatMap(c => p.view.read(c).split(';')).map(pair => pair.trim()))
  return lines.every(line => {
    const cookie = setCookieAttributes(line)
    if (cookie === null || cookie.value === '' || isMaskedWireValue(cookie.value)) return false
    return sent.has(`${cookie.name}=${cookie.value}`)
  })
}

/** A served read that mints no credential changed nothing: a rolling session's unchanged `Set-Cookie` is no write. */
export const observesOnly = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  servedOk(p, arm) && decodedRead(p, arm) && mintsNoCredential(p, arm)

/**
 * Whether the answer to the read `arm` may hand out a credential `g0` sent: a `Set-Cookie` with its very value, or one
 * nobody can read or compare. A session rotated to a new value, or a fresh anti-forgery cookie, revives no other session.
 */
function mayReissue(p: FactEvidenceProjection, arm: CustodyArm, g0: CustodyArm): boolean {
  if (mintsNoCredential(p, arm)) return false
  const wire = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  if ('kind' in wire) return true
  const lines = wire.flatMap(l => setCookieLines(p.view.read(l)))
  const minted = arm.fact.wireAuthCustody?.setCookieTransitions ?? []
  if (minted.length > 0) {
    const held = new Set(g0.fact.wireAuthCustody?.wireCredentialAtoms.map(a => a.valueHmac))
    return (
      held.size === 0 ||
      minted.length < lines.length ||
      minted.some(t => t.kind === 'minted' && held.has(t.valueHmac))
    )
  }
  const cookies = p.view.wireHeaders(g0.ref, 'request', 'cookie')
  if ('kind' in cookies || cookies.length === 0 || lines.length === 0) return true
  const pairs = cookies.flatMap(c => p.view.read(c).split(';')).map(pair => pair.trim())
  const sent = new Set(pairs.map(pair => pair.slice(pair.indexOf('=') + 1)))
  if ([...sent].some(isMaskedWireValue)) return true
  return lines.some(line => {
    const value = setCookieAttributes(line)?.value ?? null
    return value === null || isMaskedWireValue(value) || sent.has(value)
  })
}

/** Two writes of different host values: their equal text, values apart, binds the object no axis can read. */
const VALUED_AXES = ['origin', 'operation', 'requestPlane'] as const

/**
 * Whether `ablations` prove every credential of `g` necessary: one arm per credential, each `replay`'s very request
 * without that credential alone, refused on the wire strictly between `effect` and `replay`. A credential that expires
 * on its own between the two thus never reads as revoked.
 */
function everyAtomNecessary(
  p: FactEvidenceProjection,
  g: AtomSet,
  ablations: readonly CustodyArm[],
  at: {
    readonly effect: CustodyArm
    readonly replay: CustodyArm
    readonly anon: CustodyArm
    readonly read: boolean
  },
): boolean {
  if (ablations.length !== g.size) return false
  const without = (key: string, a: WireCredentialAtom) => (x: CustodyArm) => {
    const withheld = x.fact.wireAuthCustody?.livenessAblatedAtomHmac ?? null
    const rest = new Map([...g].filter(([k]) => k !== key))
    return sameAtoms(atomSetOf(x), rest) && (withheld === null || withheld === a.valueHmac)
  }
  if (![...g].every(([key, a]) => ablations.filter(without(key, a)).length === 1)) return false
  return ablations.every(
    x =>
      sameRequest(p, x, at.replay) &&
      strictlyBefore(p, at.effect, x) &&
      strictlyBefore(p, x, at.replay) &&
      deniedOnWire(p, x) &&
      (at.read
        ? decodedRead(p, x) &&
          !redirectEffectNotChallenge(p, x) &&
          redirectLikeAnon(p, x, at.anon) &&
          setsNoCookie(p, x)
        : isCleanClientRejection(p, x)),
  )
}

const unablated = (): CausalAdapterFail =>
  adapterMiss(
    'causal_boundary_uncontrolled',
    'temporal_revocation',
    'multi_atom_credential_unablated',
    'isolate_credential_atom',
  )

/** The {@link TemporalCredentialAblation} gate (veto only); `roles` is every other arm the round names. */
function credentialAblationGate(
  p: FactEvidenceProjection,
  e: TemporalRevocationEvidence,
  w: ServedThenDenied,
  anon: CustodyArm,
  roles: readonly CustodyArm[],
): CausalAdapterFail | null {
  const c = e.credentialAblation
  const replay = e.postRevokeReplay
  const sent = replay.fact.wireAuthCustody?.wireCredentialAtoms.length ?? 0
  // No attested credential at all: the evaluator refuses the standing (`probe_credential_unattested` / `_absent`).
  if (sent <= 1) return c.kind === 'single_atom' ? null : unablated()
  if (c.kind === 'single_atom') return unablated()
  const g0 = atomSetOf(replay)
  const ablated: CustodyArm[] = []
  mapCredentialAblation(c, a => ablated.push(a))
  const taken = new Set(roles.map(a => a.fact.exchangeId))
  const distinct = new Set(ablated.map(a => a.fact.exchangeId))
  if (g0 === null || distinct.size !== ablated.length || [...distinct].some(id => taken.has(id)))
    return unablated()
  const read = e.effect.kind === 'read_replay_post_revoke'
  switch (c.kind) {
    case 'leave_one_out':
      return everyAtomNecessary(p, g0, c.ablations, { effect: w.deniedAfter, replay, anon, read })
        ? null
        : unablated()
    case 'isolated_subset':
      return isolatedSubsetGate(p, e, w, c, { g0, anon })
    default:
      return assertNever(c)
  }
}

type TypedDelta = Extract<CausalEffect, { readonly kind: 'typed_state_delta' }>

/** The rounds of `effect` that `write` made, or (`others`) every other one, each with its own host mint. */
function roundsOf(effect: TypedDelta, write: CustodyArm, of: 'write' | 'others'): TypedDelta {
  const rounds = effect.rounds.filter(
    r => (r.write.fact.exchangeId === write.fact.exchangeId) === (of === 'write'),
  )
  const hostMints = effect.hostMints.filter(m => rounds.some(r => r.mintId === m.mintId))
  return { ...effect, rounds, hostMints }
}

/**
 * The effect G0's own replay is judged on. A write sent with a part of G0 is judged apart ({@link subsetWriteShown}).
 * An earlier send of the replayed read, by G0 and answered with no new credential, is the read itself: a rolling
 * session's unchanged `Set-Cookie` on it is no write in the replay's window. Between a subset's own refusal and its
 * replay it stays one: a live credential of G0 that the subset leaves out may have signed the ended session in again.
 */
function replayEffectOf(
  p: FactEvidenceProjection,
  e: TemporalRevocationEvidence,
): TemporalRevocationEvidence['effect'] {
  const { effect, postRevokeReplay: replay, credentialAblation: c } = e
  if (effect.kind === 'read_replay_post_revoke') {
    const g0 = atomSetOf(replay)
    const resent = new Set(
      p.facts.flatMap(f => {
        const x = p.arm(f)
        const same =
          x !== null &&
          g0 !== null &&
          (c.kind !== 'isolated_subset' ||
            outsideWindow(p, x, c.deniedAfterSubset, c.replaySubset)) &&
          sameAtoms(atomSetOf(x), g0) &&
          sameRequest(p, x, replay) &&
          decodedRead(p, x) &&
          wholeOkRead(p, x) &&
          mintsNoCredential(p, x)
        return same ? [f.exchangeId] : []
      }),
    )
    return { ...effect, otherWrites: effect.otherWrites.filter(id => !resent.has(id)) }
  }
  return c.kind === 'isolated_subset' && effect.kind === 'typed_state_delta'
    ? roundsOf(effect, c.replaySubset, 'others')
    : effect
}

const standingKindOf = (e: TemporalRevocationEvidence) =>
  e.revocationScope.kind === 'grant_or_share_revoke' ? 'revoked_access_grant' : 'revoked_grant'

/**
 * Whether the write sent with the subset alone changed the entity. A bare `2xx` shows none: the target may accept a
 * write it never makes. The evaluator judges the whole login's write; this one is that write but for its host value,
 * between two reads that are the evaluator's own readback again (so of the same entity, by the same other principal):
 *  - its 128-bit value is absent before it and stored after it, in every later such read too;
 *  - no other write of the ledger, the whole login's included, falls between the subset's own refusal and the readback,
 *    and no request there adds another credential to one of G0's: it may have signed the ended session in again;
 *  - no other write before that window sent the value (one the app stored late); one that did not cannot have stored it;
 *  - the same write without any credential was cleanly refused after the subset's own refusal and before it.
 */
function subsetWriteShown(
  p: FactEvidenceProjection,
  e: TemporalRevocationEvidence,
  effect: TypedDelta,
  c: IsolatedSubset,
  anonSubset: CustodyArm,
): boolean {
  const { deniedAfterSubset: denied, replaySubset: write } = c
  const whole = roundsOf(effect, write, 'others')
  const [round, ...more] = roundsOf(effect, write, 'write').rounds
  const replayed = whole.rounds.find(
    r => r.write.fact.exchangeId === e.postRevokeReplay.fact.exchangeId,
  )
  if (round === undefined || more.length > 0 || replayed === undefined) return false
  const { baseline, readback } = round

  const persona = (arm: CustodyArm): string | null => {
    const custody = probeCredentialCustodyOf(p, arm)
    return custody.kind === 'host_issued' ? custody.binding.personaHandle : null
  }
  const unvalued = (arm: CustodyArm, mintId: string): string | null => {
    const [mint, ...others] = effect.hostMints.filter(m => m.mintId === mintId)
    if (mint?.kind !== 'string' || others.length > 0) return null
    const parts = requestLine(p, arm)?.split(mint.value) ?? []
    return parts.length < 2 ? null : JSON.stringify(parts)
  }
  const sent = unvalued(write, round.mintId)
  const sameWrite =
    servedWrite(p, write) &&
    persona(write) !== null &&
    persona(write) === persona(e.postRevokeReplay) &&
    sent !== null &&
    sent === unvalued(e.postRevokeReplay, replayed.mintId) &&
    !('kind' in p.view.bind(write.ref, e.postRevokeReplay.ref, VALUED_AXES, { baseline: null }))
  const controlled =
    attestedAnonymous(anonSubset) &&
    deniedOnWire(p, anonSubset) &&
    isCleanClientRejection(p, anonSubset) &&
    sameRequest(p, anonSubset, write) &&
    strictlyBefore(p, denied, anonSubset) &&
    strictlyBefore(p, anonSubset, write)
  if (!sameWrite || !controlled) return false

  const observer = atomSetOf(replayed.readback)
  const observes = (arm: CustodyArm): boolean =>
    observer !== null &&
    observer.size > 0 &&
    sameAtoms(atomSetOf(arm), observer) &&
    sameRequest(p, arm, replayed.readback) &&
    decodedRead(p, arm)
  const value = effect.hostMints.find(m => m.mintId === round.mintId)?.value
  const unrelated = (id: string): boolean => {
    const arm = p.facts.flatMap(f => (f.exchangeId === id ? [p.arm(f)] : []))[0] ?? null
    if (arm === null) return false
    if (strictlyBefore(p, readback, arm)) return true
    const line = requestLine(p, arm)
    return strictlyBefore(p, arm, denied) && line !== null && !line.includes(String(value))
  }
  const [subset, g0] = [atomSetOf(write), atomSetOf(e.postRevokeReplay)]
  const mayRevive = (arm: CustodyArm | null): boolean => {
    if (arm === null) return true
    if (outsideWindow(p, arm, denied, write)) return false
    const sentAtoms = atomSetOf(arm)
    if (sentAtoms === null || subset === null || g0 === null) return true
    const keys = [...sentAtoms.keys()]
    return keys.some(k => g0.has(k)) && !keys.every(k => subset.has(k))
  }
  const others = [...effect.otherWrites, ...whole.rounds.map(r => r.write.fact.exchangeId)]
  const bracketed =
    [baseline, readback].every(a => observes(a) && wholeOkRead(p, a)) &&
    strictlyBefore(p, effect.create, baseline) &&
    strictlyBefore(p, baseline, write) &&
    strictlyBefore(p, write, readback) &&
    others.every(unrelated) &&
    !p.facts.some(f => mayRevive(p.arm(f)))
  if (!bracketed) return false

  const stored = (after: CustodyArm): boolean =>
    evaluateTypedStateDelta({
      createResponse: codecDocumentOf(p, effect.create),
      entityPath: effect.entityPath,
      fieldPath: effect.fieldPath,
      hostMints: effect.hostMints,
      rounds: [
        {
          mintId: round.mintId,
          baseline: codecDocumentOf(p, baseline),
          readback: codecDocumentOf(p, after),
        },
      ],
    }).ok
  const later = p.facts.flatMap(f => {
    const arm = p.arm(f)
    return arm !== null && strictlyBefore(p, readback, arm) && observes(arm) ? [arm] : []
  })
  return [readback, ...later].every(stored)
}

type IsolatedSubset = Extract<
  TemporalCredentialAblation<CustodyArm>,
  { readonly kind: 'isolated_subset' }
>

/** A proper subset of G0 is itself a revoked grant: served before the revoke, refused after it, then served again. */
function isolatedSubsetGate(
  p: FactEvidenceProjection,
  e: TemporalRevocationEvidence,
  w: ServedThenDenied,
  c: IsolatedSubset,
  round: { readonly g0: AtomSet; readonly anon: CustodyArm },
): CausalAdapterFail | null {
  const { servedBeforeSubset: before, deniedAfterSubset: denied, replaySubset: replay } = c
  const { g0, anon } = round
  const subset = atomSetOf(before)
  if (subset === null || subset.size === 0 || subset.size >= g0.size) return unablated()
  const arms = [before, denied, replay]
  // The credentials sent decide the subset: the custody names a withheld one whenever exactly one was left out.
  const isolated =
    arms.every(a => sameAtoms(atomSetOf(a), subset)) &&
    [before, denied].every(a => decodedRead(p, a))
  if (!isolated || ![...subset.keys()].every(k => g0.has(k))) return unablated()
  if (anonControlGate(p, anon, arms) !== null) return unablated()
  const scope = e.revocationScope
  const ordered =
    strictlyBefore(p, before, e.revoke) &&
    strictlyBefore(p, e.revoke, denied) &&
    strictlyBefore(p, denied, replay) &&
    (scope.kind !== 'grant_or_share_revoke' || strictlyBefore(p, scope.grantEvent, before))
  const effectShown =
    [before, denied].every(a => sameRequest(p, a, w.servedBefore)) &&
    servedOk(p, before) &&
    mintsNoCredential(p, before) &&
    effectRefusalMiss(p, denied, scope.kind === 'grant_or_share_revoke', anon) === null
  if (!ordered || !effectShown || !mintsNoCredential(p, replay)) return unablated()
  if (e.effect.kind !== 'read_replay_post_revoke') {
    // The write's own anonymous control leads its ablations; one credential alone needs no other.
    const [anonSubset, ...drops] = c.ablations
    const at = { effect: denied, replay, anon, read: false }
    const necessary =
      subset.size === 1 ? drops.length === 0 : everyAtomNecessary(p, subset, drops, at)
    return e.effect.kind === 'typed_state_delta' &&
      anonSubset !== undefined &&
      necessary &&
      subsetWriteShown(p, e, e.effect, c, anonSubset)
      ? null
      : unablated()
  }
  const [own, served] = [codecDocumentOf(p, e.effect.ownBefore), codecDocumentOf(p, replay)]
  const replayed =
    decodedRead(p, replay) &&
    sameRequest(p, replay, e.postRevokeReplay) &&
    wholeOkRead(p, replay) &&
    own.kind === 'json' &&
    served.kind === 'json' &&
    boundedCanonicalEqual(own.root, served.root)
  if (!replayed) return unablated()
  if (deniedAfterReplay(p, replay)) return revocationMiss('revocation_denied_after_replay')
  // One credential alone needs no further ablation: the anonymous control already left it out.
  const necessary =
    subset.size === 1
      ? c.ablations.length === 0
      : everyAtomNecessary(p, subset, c.ablations, { effect: denied, replay, anon, read: true })
  return necessary ? null : unablated()
}

/** The credentials the ablation leaves as the revoked grant: the isolated subset, else the whole of G0. */
function effectiveAtomsOf(
  e: TemporalRevocationEvidence,
  w: ServedThenDenied,
): readonly WireCredentialAtom[] {
  const c = e.credentialAblation
  const grant = c.kind === 'isolated_subset' ? c.servedBeforeSubset : w.servedBefore
  return grant.fact.wireAuthCustody?.wireCredentialAtoms ?? []
}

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
  | 'multi_atom_credential_unablated'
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
  | ColdRestartReject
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
      // FP-22: G1's request only observes; one that writes, or hands G0 out again, may itself have restored G0. A part
      // of G0 replayed alone is the grant: a cookie beside it that every visitor is sent (`theme=dark`) is no G0.
      const c = e.credentialAblation
      const g0 = c.kind === 'isolated_subset' ? c.replaySubset : e.postRevokeReplay
      if (!decodedRead(p, login) || mayReissue(p, login, g0))
        return revocationMiss('sibling_grant_unserved')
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
      const g0 = effectiveAtomsOf(e, w)
      const mints = granted.fact.wireAuthCustody?.setCookieTransitions.some(
        t =>
          t.kind === 'minted' &&
          g0.some(a => a.carrier === 'cookie' && a.name === t.name && a.valueHmac === t.valueHmac),
      )
      // U-07: a form login answers a PRG `302` / `303` or a bodiless `204`; an `empty_ok` one is no grant.
      if (revocationAck(p, granted) !== 'acknowledged' || mints !== true)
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
  const standing = {
    kind: standingKindOf(e),
    revoke: e.revoke,
    deniedAfter: w.deniedAfter,
  } as const
  return evaluateCausalProof(
    {
      claim: { dimension: 'authn', probe: e.postRevokeReplay },
      control: e.control,
      entitlement: { kind: 'credential_custody', standing },
      effect: replayEffectOf(p, e),
      premises: e.premises,
    },
    p,
  )
}
