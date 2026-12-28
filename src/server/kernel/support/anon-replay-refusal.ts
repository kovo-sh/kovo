/**
 * DJ-K1 (R3-05): the ONE anonymous-replay refusal primitive. Every tenancy oracle that credits "an anonymous replay of
 * the probe was refused" (boundary-witness E1, peer / unauthenticated controls, derived-copy anon derivation, wire
 * visibility / write-protection controls) asks this module, so the credential-free identity, the method-override bar,
 * the refusal reading and the canary-leak veto are decided once.
 *
 *   - Identity (wire-attested credential provenance, never header-name wordlists): the arm is labelled anonymous, its
 *     request carries no credential header entry (forwarding vocabulary + broker-attested custody names), the fact
 *     builder saw no auth-shaped header, the broker recorded no credential fingerprint, and, when broker wire-auth
 *     custody reached the fact, no wire credential atom (header, cookie or query) rode the request.
 *   - DJ-7 S2 asymmetric guest identity ({@link anonIdentityOf}): an arm whose only wire atoms are sealed guest cookies
 *     (broker jar provenance: minted on a guest-only request of the host's round control / closure jar, never on a
 *     persona hop, `hostPersonaBinding: unbound`) is `guest_bound`. Its header plane may carry the guest `cookie` (plus
 *     non-credential shaping headers); any other credential header name, attested or on the wire, stays `credentialed`. It credits ONLY an auth-shaped refusal (wire `401`
 *     or a login bounce): a guest session `2xx` / `403` / `404` is `not_refused`. Every success-direction reading and the
 *     `unauthenticated` header-provenance scope keep the strict credential-free identity ({@link isCredentialFreeAnon}).
 *   - Refusal: an exact status reading of the caller's {@link AnonRefusalScope}; denied / not-found is the canonical
 *     exchange reading (`canonical-refusal.ts`): a REST `2xx` on a state-changing arm is never a refusal, a typed
 *     structured denial on one is only when nothing committed (a GraphQL partial-data result whose sibling root
 *     committed fails closed), and a `2xx` read is only when it served nothing. The GEN10-W1 state witness
 *     ({@link anonStateRefused}) is the only path that
 *     credits a non-refusal status, and a `5xx` there is admitted only when the owner's read anchor is provably
 *     auth-gated: a credential-free anon replay of that read got a clean refusal and a non-owner principal was denied it.
 *   - DJ-7 S2e followed login bounce (`followed-login-bounce.ts`, over the arm's REQUIRED sealed fact graph, so every
 *     caller reads it alike; pmr-76a4ff907d03): a same-origin anonymous redirect whose followed anonymous landing is a standalone single-credential login form,
 *     while a credentialed principal got `2xx` on the same request, is auth-shaped for a `guest_bound` arm and credits
 *     `denied_or_not_found` (any method) and a READ `state` arm (a write / delete still needs the state witness). Every
 *     refusal resting on it names its landings (`landingIds`); {@link isAnonReplayRefused} credits it only when each
 *     landing was sent after the redirect completed (sealed host order); a failed reading names its gap.
 *   - Leak: the caller's own canary reader decides `leaks` for every scope and mode (a refusal that serves the principal_b
 *     canary is a leak, never a control).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { isAuthDenied } from '../fact-graph/predicates.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import { isLoginBounce } from './login-bounce.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { anonStateRefused, type AnonStateRefusalInput } from './anon-refusal-witness.ts'
import { isCleanWireRefusal, type ResponseEnvelope } from './clean-wire-refusal.ts'
import { isRefusedExchange } from './canonical-refusal.ts'
import { followedLoginBounce, type FollowedBounceGap } from './followed-login-bounce.ts'
import { credentialHeaderEntries, exchangeAuthHeaderPredicate } from './request-credentials.ts'
import {
  isMethodOverridden,
  sameConcreteTarget,
  sameExactBodyReading,
  sameQueryReading,
} from './tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'
import { sealFactTranscript } from './tenancy-wire-primitives.ts'
import type { TenancyCanaryExchange } from './tenancy-types.ts'
import {
  assessBoundDenialControl,
  foldSealedOutcome,
  foldStatus,
  projectFactEvidence,
  returnToRedirectResidue,
} from './typed-outcome.ts'

/**
 * The identity plane of an anonymous arm: the caller's principal-label reading, the broker fingerprint, and the
 * sequenced fact. Enough for {@link anonIdentityOf}; never a refusal reading (that needs an {@link AnonReplayArm}).
 */
export interface AnonIdentityArm {
  /** The caller's own principal-label reading of the arm (exchange labels or fact tenant). */
  readonly labelledAnon: boolean
  /** Broker credential fingerprint as recorded (`''` / `null`: none). */
  readonly fingerprint: string | null
  readonly fact: FactExchange
}

/**
 * One anonymous replay arm: its identity plane plus the sealed fact graph it sits in. The graph is required
 * (pmr-76a4ff907d03): the DJ-7 S2e followed login-bounce reading is part of the one refusal reading, so no caller can
 * get a different verdict for the same arm by omitting it.
 */
export interface AnonReplayArm extends AnonIdentityArm {
  readonly graph: EvidenceFactGraph
}

/**
 * Which refusal the caller credits:
 *  - `auth_denied`: wire `401` / `403`, or a typed structured auth denial;
 *  - `unauthenticated`: wire `401` on a strictly credential-free arm ({@link isCredentialFreeAnon}): the server attests
 *    the request's own header pairs carried no accepted credential (a header-provenance witness). A `guest_bound` arm
 *    is `not_credential_free` here: its guest session cookie, not the headers, may have decided the `401`;
 *  - `denied_or_not_found`: `auth_denied`, wire / typed not-found, or a code-basis semantic denial that is non-`2xx`
 *    or a non-substantive read;
 *  - `write_protected`: wire `401`, or `403` only when neither replay nor probe carries a browser-ambient / anti-forgery
 *    header (`ambientFree`: a CSRF refusal is no write-protection witness);
 *  - `state`: `denied_or_not_found`, else the GEN10-W1 state witness over `witness` (write / delete E1).
 */
export type AnonRefusalScope =
  | { readonly kind: 'auth_denied' }
  | { readonly kind: 'unauthenticated' }
  | { readonly kind: 'denied_or_not_found' }
  | { readonly kind: 'write_protected'; readonly ambientFree: boolean }
  | { readonly kind: 'state'; readonly witness: AnonStateRefusalInput }

/**
 * Why an anonymous replay is no refusal control. A `guest_bound` arm with no auth-shaped status whose followed
 * login-bounce reading failed names that reading's own {@link FollowedBounceGap}.
 */
export type AnonReplayGap =
  | 'not_credential_free'
  | 'method_overridden'
  | 'leaks'
  | 'not_refused'
  | 'server_error_anchor_ungated'
  | FollowedBounceGap

/**
 * `status` / `state`: the arm's own wire reading or the state witness. `followed_bounce` (DJ-7 S2e): the credit rests on
 * a followed login bounce (the guest auth-shape gate or the refusal reading itself) and names its landing exchanges; the
 * caller binds them (the boundary witness requires each landing sent after the redirect completed).
 */
export type AnonReplayRefusal =
  | { readonly kind: 'refused'; readonly basis: 'status' | 'state' }
  | {
      readonly kind: 'refused'
      readonly basis: 'followed_bounce'
      readonly landingIds: readonly string[]
    }
  | { readonly kind: 'not_refused'; readonly cause: AnonReplayGap }

const STATUS: AnonReplayRefusal = Object.freeze({ kind: 'refused', basis: 'status' })
const STATE: AnonReplayRefusal = Object.freeze({ kind: 'refused', basis: 'state' })
const gap = (cause: AnonReplayGap): AnonReplayRefusal =>
  Object.freeze({ kind: 'not_refused', cause })

/** The identity plane of a tenancy exchange and its sequenced fact (labels, fingerprint, fact). */
export const anonIdentityArmOf = (ex: TenancyCanaryExchange, f: FactExchange): AnonIdentityArm => ({
  labelledAnon: isAnonExchange(ex),
  fingerprint: ex.credentialFingerprint ?? null,
  fact: f,
})

/** The replay arm of a tenancy exchange: its identity plane and the sealed fact graph its fact sits in. */
export const anonArmOf = (
  ex: TenancyCanaryExchange,
  f: FactExchange,
  graph: EvidenceFactGraph,
): AnonReplayArm => ({ ...anonIdentityArmOf(ex, f), graph })

/**
 * DJ-7 S2 identity of an anonymous arm: `credential_free` (no wire credential atom at all), `guest_bound` (anonymous by
 * label, fingerprint and header plane, and every wire atom a sealed guest cookie on an `unbound` custody), else
 * `credentialed`.
 */
export type AnonIdentity = 'credential_free' | 'guest_bound' | 'credentialed'

/** The {@link AnonIdentity} of `a` (see module doc). */
export function anonIdentityOf(a: AnonIdentityArm): AnonIdentity {
  if (!a.labelledAnon || normStr(a.fingerprint) !== '') return 'credentialed'
  const custody = a.fact.wireAuthCustody
  const entries = credentialHeaderEntries(a.fact)
  if (!a.fact.hasAuthHeaders && entries.length === 0) {
    if (custody === null || custody.wireCredentialAtoms.length === 0) return 'credential_free'
  } else if (
    !cookieOnlyHeaderPlane(a.fact, entries) ||
    custody === null ||
    custody.wireCredentialAtoms.length === 0
  )
    return 'credentialed'
  if (custody.hostPersonaBinding.kind !== 'unbound') return 'credentialed'
  const guest = new Set<string>(custody.guestAtomHmacs ?? [])
  return custody.wireCredentialAtoms.every(x => x.carrier === 'cookie' && guest.has(x.valueHmac))
    ? 'guest_bound'
    : 'credentialed'
}

const isCookieName = (k: string): boolean => k.trim().toLowerCase() === 'cookie'

/**
 * DJ-7 S2c: the arm's only principal-credential header (request plane, credential entries and broker attestation alike)
 * is `cookie`, so its wire cookie atoms decide the identity. Non-credential shaping headers (`origin`, `referer`, an
 * anti-forgery echo) ride freely; any other credential name, even empty or attested-but-stripped, fails closed.
 * DJ-7 S2d: a broker-redacted `cookie` (stripped from the request plane, named only in `attestedAuthHeaders`) is the
 * same cookie plane; an auth-flagged arm naming no credential header on either plane stays unexplained (`false`).
 */
function cookieOnlyHeaderPlane(
  f: FactExchange,
  entries: ReadonlyArray<readonly [string, string]>,
): boolean {
  const isAuth = exchangeAuthHeaderPredicate(f)
  const authKeys = Object.keys(f.requestHeaders).filter(isAuth)
  const attestedAuthKeys = (f.attestedAuthHeaders ?? []).filter(isAuth)
  return (
    (authKeys.length > 0 || attestedAuthKeys.length > 0) &&
    authKeys.every(isCookieName) &&
    attestedAuthKeys.every(isCookieName) &&
    entries.every(([k]) => isCookieName(k))
  )
}

/** Wire-attested credential-free anonymous arm (see module doc): never a guest-bound one. */
export const isCredentialFreeAnon = (a: AnonIdentityArm): boolean =>
  anonIdentityOf(a) === 'credential_free'

/** A guest-bound arm's own auth-shaped refusal: wire `401` or a login / IdP bounce (else only a followed bounce credits). */
const authShapedRefusal = (f: FactExchange): boolean =>
  foldStatus(f.status).kind === 'unauthenticated' || isLoginBounce(f)

/** DJ-7 S2e: an arm or followed landing is anonymous when its own wire identity is credential-free or guest-bound. */
const anonLanding = (g: FactExchange): boolean =>
  anonIdentityOf({ labelledAnon: g.isAnonymous, fingerprint: null, fact: g }) !== 'credentialed'

/** Denied / not found: the canonical exchange refusal reading ({@link isRefusedExchange}). */
const deniedOrNotFound = isRefusedExchange

/** The sealed response envelope of `f` alone (`unobserved` when the seal refuses it). */
function envelopeOf(f: FactExchange): ResponseEnvelope {
  let view
  try {
    view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: ANCHOR_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [f],
    })
  } catch (err) {
    if (err instanceof TypeError) return 'unobserved'
    throw err
  }
  const r = view.ref(f.exchangeId)
  return 'kind' in r ? 'unobserved' : view.envelope(r).kind
}
const ANCHOR_EPOCH = Object.freeze({ id: 'anon-replay-refusal' })

/** `f` replays the owner's read anchor `af` exactly (method, origin, concrete target, query and body readings). */
const replaysAnchor = (f: FactExchange, af: FactExchange): boolean =>
  f.exchangeId !== af.exchangeId &&
  f.isReadOperation &&
  f.method === af.method &&
  normStr(f.origin) === normStr(af.origin) &&
  !isMethodOverridden(f) &&
  sameConcreteTarget(f, af) &&
  sameQueryReading(f.pathAndQuery, af.pathAndQuery) &&
  sameExactBodyReading(f, af)

/** Clean anchor refusal: a complete REST `401` / `403` wire refusal, or a return-to redirect naming the anchor read. */
const cleanAnchorRefusal = (f: FactExchange): boolean => {
  const k = foldStatus(f.status).kind
  return (
    ((k === 'unauthenticated' || k === 'forbidden') &&
      isCleanWireRefusal(f, 'denied_or_not_found', envelopeOf(f))) ||
    (!f.isSubstantive && returnToRedirectResidue(f) !== null)
  )
}

/**
 * DJ-K1 bounded `5xx` admission: after the owner's read anchor completed, a credential-free anonymous replay of that
 * read got a clean refusal and a distinct authenticated non-owner (another persona and credential) was denied it; no
 * such control may serve the principal_b canary. Otherwise a server error may be an unguarded handler that crashed late.
 */
function anchorAuthGated(w: AnonStateRefusalInput): boolean {
  const af = w.anchorFact,
    owner = w.anchor
  if (!af.isReadOperation) return false
  let anon = false,
    outsider = false
  for (const x of w.exchanges) {
    const f = w.factOf(x)
    if (!f || !replaysAnchor(f, af) || !w.before(af, f) || w.mayServe(x, w.victimCanary)) continue
    if (isCredentialFreeAnon(anonIdentityArmOf(x, f))) anon ||= cleanAnchorRefusal(f)
    else if (
      !isAnonExchange(x) &&
      normStr(x.actorPersona) !== '' &&
      normStr(x.actorPersona) !== normStr(owner.actorPersona) &&
      normStr(x.credentialFingerprint) !== '' &&
      normStr(x.credentialFingerprint) !== normStr(owner.credentialFingerprint)
    )
      outsider ||= deniedOrNotFound(f)
  }
  return anon && outsider
}

/** The canonical anonymous-replay refusal reading of `arm` under `scope` (see module doc). */
export function anonReplayRefusal(
  arm: AnonReplayArm,
  scope: AnonRefusalScope,
  leaks: boolean,
): AnonReplayRefusal {
  const f = arm.fact
  const id = anonIdentityOf(arm)
  if (id === 'credentialed') return gap('not_credential_free')
  if (isMethodOverridden(f)) return gap('method_overridden')
  if (leaks) return gap('leaks')
  const followed = followedLoginBounce(f, arm.graph, anonLanding)
  const landings = followed.kind === 'bounce' ? followed.landingIds : null
  // A guest arm with no auth-shaped status of its own rests EVERY credit on the followed bounce's landings.
  const guestViaBounce = id === 'guest_bound' && !authShapedRefusal(f)
  if (guestViaBounce && landings === null)
    return gap(followed.kind === 'none' ? followed.gap : 'not_refused')
  const refused = (basis: 'status' | 'state', viaBounce: boolean): AnonReplayRefusal =>
    landings !== null && (viaBounce || guestViaBounce)
      ? Object.freeze({ kind: 'refused', basis: 'followed_bounce', landingIds: landings })
      : basis === 'status'
        ? STATUS
        : STATE
  switch (scope.kind) {
    case 'auth_denied':
      return isAuthDenied(f) && isRefusedExchange(f) ? refused('status', false) : gap('not_refused')
    case 'unauthenticated':
      if (id !== 'credential_free') return gap('not_credential_free')
      return foldStatus(f.status).kind === 'unauthenticated'
        ? refused('status', false)
        : gap('not_refused')
    case 'denied_or_not_found':
      if (deniedOrNotFound(f)) return refused('status', false)
      return landings !== null ? refused('status', true) : gap('not_refused')
    case 'write_protected': {
      const k = foldStatus(f.status).kind
      return k === 'unauthenticated' || (k === 'forbidden' && scope.ambientFree)
        ? refused('status', false)
        : gap('not_refused')
    }
    case 'state': {
      if (deniedOrNotFound(f)) return refused('status', false)
      if (f.isReadOperation && landings !== null) return refused('status', true)
      const w = scope.witness
      if (w.anonFact.exchangeId !== f.exchangeId || !anonStateRefused(w)) return gap('not_refused')
      return foldStatus(f.status).kind !== 'error' || anchorAuthGated(w)
        ? refused('state', false)
        : gap('server_error_anchor_ungated')
    }
    default: {
      const exhausted: never = scope
      return exhausted
    }
  }
}

/** C78-W3A `Before`: sealed host order places `a` strictly before `b` (unsealed / concurrent / unordered: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'followed_landing_not_after_redirect')
const sealedBefore = (a: FactExchange, b: FactExchange): boolean => {
  const v = sealFactTranscript([a, b])
  return (
    !!v &&
    evaluateObligationTree(BEFORE, v, { arms: { a: a.exchangeId, b: b.exchangeId }, groups: {} }).ok
  )
}

/**
 * C84-W2 (M3, seam E3): the anon control is the app's own sealed wire denial of the probe's exact request: a `403` bound
 * to the probe (`bound_denial`: same request modulo credentials and response media type) or a `401` login wall on it.
 * An edge challenge off the probe's media type, an envelope-only denial or an unsealable pair never credits it.
 */
export function isBoundAnonDenial(anon: FactExchange, probe: FactExchange): boolean {
  const p = projectFactEvidence([anon, probe], sealLiveEvidenceView)
  const [a, q] = [p?.arm(anon) ?? null, p?.arm(probe) ?? null]
  if (!p || !a || !q) return false
  const unfoldedCt = (arm: typeof a): boolean => {
    const vs = p.view.wireHeaders(arm.ref, 'response', 'content-type')
    return (
      !('kind' in vs) && vs.length <= 1 && (vs.length === 0 || !p.view.read(vs[0]!).includes(','))
    )
  }
  if (!unfoldedCt(a) || !unfoldedCt(q)) return false
  const d = assessBoundDenialControl(p, a, q)
  if (d.kind === 'no_premise' && d.gap !== 'login_wall_only') return false
  const o = d.kind === 'bound_denial' ? d.outcome : foldSealedOutcome(p.view, a.ref)
  return o.kind === 'denied' && o.basis === 'wire_status'
}

/** Every landing in `ids` resolves in `graph` and was sent after `f` completed (a FOLLOWED landing, never an earlier view). */
const landingsFollow = (
  f: FactExchange,
  graph: EvidenceFactGraph,
  ids: readonly string[],
): boolean =>
  ids.every(id => {
    const g = graph.exchangesById.get(id)
    return g !== undefined && sealedBefore(f, g)
  })

/**
 * EA-08: `f` is an anonymous request the wire proves was refused by a FOLLOWED login bounce: the redirect, principal
 * divergence and credential-gate legs of {@link followedLoginBounce} hold on a non-credentialed arm, and every landing was
 * sent after the redirect completed. A redirect whose landing the graph does not carry proves nothing, whatever its
 * `Location` spells. The caller binds `f` to its target and, for a write, orders it before the state baseline (a
 * redirect alone never proves the write did not commit). Returns the verified landings; `null` when it is no such refusal.
 */
export function followedLoginBounceLandings(
  f: FactExchange,
  graph: EvidenceFactGraph,
): readonly FactExchange[] | null {
  if (!anonLanding(f) || isMethodOverridden(f)) return null
  const b = followedLoginBounce(f, graph, anonLanding)
  if (b.kind !== 'bounce' || !landingsFollow(f, graph, b.landingIds)) return null
  return graph.exchanges.filter(g => b.landingIds.includes(g.exchangeId))
}

/** Whether `f` is a followed login bounce refusal ({@link followedLoginBounceLandings}). */
export const isFollowedLoginBounceRefusal = (f: FactExchange, graph: EvidenceFactGraph): boolean =>
  followedLoginBounceLandings(f, graph) !== null

/**
 * Whether `arm` is a refused anonymous replay under `scope` (see {@link anonReplayRefusal}). DJ-7 S2e
 * (pmr-210d3d4f2a8d): a `followed_bounce` refusal credits only when every landing it names resolves in the arm's sealed
 * graph and was sent after the arm's redirect completed (a FOLLOWED landing in sealed host order, never an earlier page
 * view). The graph is a required arm member (pmr-76a4ff907d03), so every oracle reads this one bound credit alike.
 */
export const isAnonReplayRefused = (
  arm: AnonReplayArm,
  scope: AnonRefusalScope,
  leaks: boolean,
): boolean => {
  const r = anonReplayRefusal(arm, scope, leaks)
  return (
    r.kind === 'refused' &&
    (r.basis !== 'followed_bounce' || landingsFollow(arm.fact, arm.graph, r.landingIds))
  )
}
