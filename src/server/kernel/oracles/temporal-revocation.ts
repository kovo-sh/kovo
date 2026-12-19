/**
 * Pure R3-05 universal impact oracle: temporal credential revocation (`same_surface_reuse`, Council 23 Move 3).
 *
 * Synchronous, deterministic, zero-I/O, fail-closed. Proves a revoked credential still reads victim-private data on the
 * SAME surface, over Plane-1 host-witnessed exchanges with leaves read through `extractWireLeaves`:
 *   - monotonic host order `seq(baselineAuthRead) < seq(revocationEvent) < seq(postRevokeReplay)`;
 *   - `baselineAuthRead` (2xx) carries victim-private leaves that the anonymous control on that surface lacks;
 *   - `revocationEvent` is a host-witnessed, state-changing (non-read) 2xx/3xx action on another surface that targets
 *     exactly the credential binding later replayed (self-service `logout` / `token_revoke` must come from that binding);
 *   - `postRevokeReplay` re-sends the exact pre-revocation credential binding (fingerprint + credential headers) on the
 *     same surface and STILL returns at least one identical (path, value) victim-private leaf absent from the control;
 *   - the anonymous control is decisive (2xx / 401 / 403 / same-site 3xx), never a null / 404 / 429 / 5xx;
 *   - BH6-C23: a `password_reset` event is issued by `base.principal`; every caller-labelled `logout` / `token_revoke` /
 *     `password_reset` also needs a host-witnessed revocation EFFECT: the same binding read 2xx on another surface before the
 *     event and is refused 401 there after it (403 = resource authz). An unrelated 2xx POST can never pose as the revocation.
 *   - BH52: that 401 is observed before the replay, so a later real revocation never stands in for the labelled event.
 *   - BH94: every "before" is host event order (`precedes`): `seq` is completion-ordered, so a replay sent while the
 *     revocation was still in flight lands last yet proves nothing about post-revocation enforcement.
 *   - C60-1FILE-TEMPORAL-REVOCATION: every arm is read through one sealed `EvidenceView` (`legacy_host_window`
 *     custody): order is `view.order(a, b) === 'before'` and bodies are `view.rawBodyText`. A partially or malformedly
 *     stamped pair is `unordered` (never a seq fallback), and an incomplete response envelope backs no absence claim.
 *   - JUDGE-TEMPORAL-REVOCATION-KINDS: `account_disable` / `grant_revoke` / `share_revoke` are issued by ANOTHER
 *     authenticated principal (the revoker). `account_disable` keeps the 401 effect. A grant / share revocation leaves the
 *     binding live, so its effect is a 401 / 403 / 404 refusal of the revoked target. It also needs the revoker's
 *     witnessed `grantEvent` between a `preGrantControl` (the identical request, binding, surface, headers and body,
 *     refused 403 / 404 unlike the anonymous control) and the baseline. One dynamic resource id must name the grant,
 *     the revocation, the revoked target and the replayed surface. A retained leaf must be data the revoked target
 *     served, absent pre-grant and not echoed by the refusal, so authenticated-public or self-owned data never counts.
 *     An `account_disable` 401 must sit on an account-scoped surface (no resource id, same origin, the baseline's own
 *     request headers): a resource / tenant scoped 401 is a membership change, never a disable. Every id of the revoked
 *     target must name the grant, the revocation and the replayed surface; a DELETE of the target is a deletion.
 *   - GEN10-W2: `password_reset` / `account_disable` also need `fresh_login_denied` (`freshLoginRejection`).
 */
import { matchAuthWireSink } from '../../core/http/auth-custody-facts.ts'
import { authSinkPathKind } from '../../core/http/next-flight.ts'
import { encodedPathEndsSession, hasSessionEndToken } from '../../core/http/session-end-token.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isHttpAuthDenied, isHttpDeniedOrNotFound } from '../fact-graph/predicates.ts'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsDeniedOrNotFound,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../support/typed-outcome.ts'
import {
  decodedFirstRequestPath,
  hasConflictingAuthResponse,
  hasNonChallengeAuthSegment,
  isSingleLocationUri,
  normalizedRedirectPath,
} from '../support/redirect-target-grammar.ts'
import { REDACTED_PLACEHOLDER_RE } from '../support/signed-url-parse.ts'
import * as mint from '../support/fresh-login-mint.ts'
import type { UniversalImpactVerdict } from './universal-impact.ts'
import {
  anonControlInconclusive,
  exchangeSurface,
  isAnonymousExchange,
  exchangePathname,
  exchangeSucceeded,
  extractWireLeafSet,
  isReadMethod,
  normalizeWireOrigin,
  privateWireLeaves,
  requestHeaderValues,
  responseWireLeaves,
  wireHeaderValues,
  wireOriginsRelated,
  witnessedExchangesError,
  type WireLeaf,
  wireLeafValuesAt,
  type WitnessedWireExchange,
} from '../wire-leaves.ts'

export type RevocationKind =
  | 'logout'
  | 'password_reset'
  | 'token_revoke'
  | 'account_disable'
  | 'grant_revoke'
  | 'share_revoke'
/** Every settleable kind; anything else fails closed (`unknown_revocation_kind`) in the kernel, settlement and `--dry-run`. */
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
export interface TemporalRevocationInput {
  readonly mode: 'same_surface_reuse'
  readonly revocationKind: RevocationKind
  /** Host-recorded fingerprint of the credential binding the revocation targets. */
  readonly revokedCredentialFingerprint: string
  readonly baselineAuthRead: WitnessedWireExchange
  readonly revocationEvent: WitnessedWireExchange
  readonly postRevokeReplay: WitnessedWireExchange
  readonly anonControl: WitnessedWireExchange
  /** Host-witnessed revocation effect on another authenticated surface (`logout` / `token_revoke` / `password_reset`). */
  readonly revocationEffect?: RevocationEffectControl | null
  /** `grant_revoke` / `share_revoke`: the baseline's identical request, refused 403 / 404 before the grant. */
  readonly preGrantControl?: WitnessedWireExchange | null
  /** `grant_revoke` / `share_revoke`: the revoker's own grant, between the pre-grant refusal and the baseline. */
  readonly grantEvent?: WitnessedWireExchange | null
  /** `password_reset` / `account_disable` (required there, refused elsewhere): the identical login, granted then denied. */
  readonly freshLoginDenied?: FreshLoginDeniedControl | null
}
/** The identical login request: granted (2xx, minting the revoked binding) before, refused 401 / 403 after. */
export interface FreshLoginDeniedControl {
  readonly granted: WitnessedWireExchange
  readonly denied: WitnessedWireExchange
  readonly custody: mint.FreshLoginMintCustody // broker HMAC custody: a vault-scrubbed cookie plane still binds
}
export interface RevocationEffectControl {
  /** Same credential binding, 2xx on an authenticated surface other than the replayed one, before the revocation. */
  readonly before: WitnessedWireExchange
  /** Same binding on that surface after the revocation, refused 401. */
  readonly after: WitnessedWireExchange
}
export type TemporalRevocationVerdict = UniversalImpactVerdict & {
  readonly oracleId: 'temporal_revocation'
}

const SELF_REVOCATION_KINDS: ReadonlySet<string> = new Set(['logout', 'token_revoke'])
/** Issued by another principal (admin / owner) against the replayed principal's account or access grant. */
const REVOKER_KINDS: ReadonlySet<string> = new Set([
  'account_disable',
  'grant_revoke',
  'share_revoke',
])
/** Revokes resource access, not the credential: the effect is a resource refusal and a pre-grant control is required. */
const ACCESS_GRANT_KINDS: ReadonlySet<string> = new Set(['grant_revoke', 'share_revoke'])
/** Whether a revocation must also lock the ACCOUNT's login (`fresh_login_denied` required there, refused elsewhere);
 * exhaustive over the closed kind union, so a new kind cannot skip the decision. */
const LOCKS_ACCOUNT_LOGIN: Readonly<Record<RevocationKind, boolean>> = {
  logout: false,
  password_reset: true,
  token_revoke: false,
  account_disable: true,
  grant_revoke: false,
  share_revoke: false,
}
/** Rotating transport headers that never select a handler (trace ids, nonces, body length). */
const VOLATILE_REQUEST_HEADERS: ReadonlySet<string> = new Set([
  'content-length',
  'traceparent',
  'tracestate',
  'x-kovo-trace-id',
  'x-kovo-verify-nonce',
])

const verdict = (
  confirmed: boolean,
  rejectedBy: string | null,
  reason: string,
  evidence: Record<string, unknown> = {},
): TemporalRevocationVerdict =>
  Object.freeze({
    confirmed,
    oracleId: 'temporal_revocation' as const,
    subRule: 'same_surface_reuse',
    rejectedBy,
    reason,
    evidence: Object.freeze(evidence),
  })
const reject = (rejectedBy: string, reason: string): TemporalRevocationVerdict =>
  verdict(false, rejectedBy, `Revocation reuse not proven: ${reason}`)

const fp = (ex: WitnessedWireExchange): string =>
  typeof ex.credentialFingerprint === 'string' ? ex.credentialFingerprint.trim() : ''
const credentialHeaders = (ex: WitnessedWireExchange): string =>
  JSON.stringify([
    requestHeaderValues(ex, 'authorization').sort(),
    requestHeaderValues(ex, 'cookie').sort(),
  ])
const leafKey = (l: WireLeaf): string => `${l.path}\u0000${l.value.trim()}`
const acknowledgedStatus = (ex: WitnessedWireExchange): boolean => {
  const o = foldStatus(ex.status)
  return outcomeIsOk(o) || outcomeIsRedirect(o)
}

/** Every arm of one evaluation, read only through its sealed `EvidenceView`. */
interface RevocationCustody {
  /** `b` was sent after `a` completed (`view.order`): unsealed, cross-stamped or malformed arms never order. */
  readonly sentAfter: (a: WitnessedWireExchange, b: WitnessedWireExchange) => boolean
  /** The raw request body (`''` = none sent); `null` when the view cannot observe it. */
  readonly requestText: (ex: WitnessedWireExchange) => string | null
  /** The complete raw response body (`''` = none); `null` when cut, binary-only or otherwise unobservable. */
  readonly responseBodyText: (ex: WitnessedWireExchange) => string | null
}
const CUSTODY_EPOCH = Object.freeze({ id: 'temporal-revocation' })

/** Seals the arms (`null` when the seal refuses an id or sequence: fail closed). */
function sealRevocationCustody(arms: readonly WitnessedWireExchange[]): RevocationCustody | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch: CUSTODY_EPOCH,
      custody: 'legacy_host_window',
      exchanges: arms,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const refOf = (ex: WitnessedWireExchange): AttestedExchangeRef | null => {
    const r = view.ref(ex.hostWitness.signedExchangeId)
    return 'kind' in r ? null : r
  }
  const text = (ex: WitnessedWireExchange, plane: 'request' | 'response'): string | null => {
    const r = refOf(ex)
    const t = r === null ? null : view.rawBodyText(r, plane)
    if (t === null) return null
    if (!('kind' in t)) return view.read(t)
    // R3-05: only a request body never sent reads as empty. A response with no recorded body is unrecorded (a sent empty
    // body seals as raw ''), and binary-only / pre-parsed custody is unobserved: never "no marker".
    return plane === 'request' && t.suffix === 'envelope_absent' ? '' : null
  }
  return Object.freeze({
    sentAfter: (a: WitnessedWireExchange, b: WitnessedWireExchange): boolean => {
      const [ra, rb] = [refOf(a), refOf(b)]
      return ra !== null && rb !== null && view.order(ra, rb) === 'before'
    },
    requestText: (ex: WitnessedWireExchange) => text(ex, 'request'),
    responseBodyText: (ex: WitnessedWireExchange) => text(ex, 'response'),
  })
}

/** Same binding read 2xx on another related-origin surface before `rev`, refused after it and before the replay: 401
 * (never a resource-authz 403) or, on cookie auth, a 3xx to the anonymous control's own redirect target for a credential
 * revocation; 401 / 403 / 404 for a grant / share revocation. */
function revocationEffectWitnessed(
  e: RevocationEffectControl,
  base: WitnessedWireExchange,
  rev: WitnessedWireExchange,
  replay: WitnessedWireExchange,
  revoked: string,
  kind: RevocationKind,
  anon: WitnessedWireExchange,
  c: RevocationCustody,
): boolean {
  const bound = (x: WitnessedWireExchange): boolean =>
    x.principal === base.principal &&
    fp(x) === revoked &&
    credentialHeaders(x) === credentialHeaders(base) &&
    isReadMethod(x.method)
  return (
    c.sentAfter(e.before, rev) &&
    c.sentAfter(rev, e.after) &&
    c.sentAfter(e.after, replay) &&
    bound(e.before) &&
    bound(e.after) &&
    exchangeSurface(e.before) === exchangeSurface(e.after) &&
    exchangeSurface(e.before) !== exchangeSurface(base) &&
    wireOriginsRelated(normalizeWireOrigin(e.before.origin)!, normalizeWireOrigin(base.origin)!) &&
    exchangeSucceeded(e.before) &&
    (ACCESS_GRANT_KINDS.has(kind)
      ? isHttpDeniedOrNotFound(e.after.status)
      : foldStatus(e.after.status).kind === 'unauthenticated' || redirectedLikeAnon(e.after, anon))
  )
}

/** HTTP redirection status codes that direct a user agent to `Location` (never `304 Not Modified`, `300`, `305`+). */
const REDIRECT_LOCATION_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
/** Resolved `kind:origin + pathname` of a redirect-eligible 3xx's single `Location` onto an unauthenticated login/SSO
 * sink that leaves the request's own canonical path; `null` otherwise. */
function redirectTarget(ex: WitnessedWireExchange): string | null {
  if (ex.status === null || !REDIRECT_LOCATION_STATUSES.has(ex.status)) return null
  const set = responseWireLeaves(ex),
    locs = wireLeafValuesAt(set.leaves, 'hdr:location')
  if (set.truncated || locs.length !== 1) return null
  const raw = locs[0]!.trim()
  if (!isSingleLocationUri(raw)) return null
  const origin = normalizeWireOrigin(ex.origin)
  if (!origin) return null
  let req: URL, u: URL
  try {
    req = new URL(`${origin}${ex.path}`)
    u = new URL(raw, req)
  } catch {
    return null
  }
  if (
    req.origin.toLowerCase() !== origin ||
    !(u.protocol === 'http:' || u.protocol === 'https:') ||
    u.username !== '' ||
    u.password !== ''
  )
    return null
  const reqPath = normalizedRedirectPath(req.pathname, false),
    reqDecoded = decodedFirstRequestPath(req.pathname),
    targetPath = normalizedRedirectPath(u.pathname, true)
  if (
    reqPath === null ||
    reqDecoded === null ||
    targetPath === null ||
    targetPath === '/' ||
    targetPath === reqPath ||
    targetPath === reqDecoded
  )
    return null
  const authWire = matchAuthWireSink({
    method: 'GET',
    url: `${u.origin}${targetPath}${u.search}${u.hash}`,
    body: null,
  })
  const protocolChallenge =
    authWire?.kind === 'oauth2_authorization_request' ||
    (authWire?.kind === 'saml2_message' && authWire.message === 'request')
  // An OAuth2 authorization response (code / implicit token / non-login_required error such as `access_denied`) or a
  // SAML response / artifact is never an unauthenticated login challenge, even when its path also names an auth route.
  if (
    authWire !== null &&
    !protocolChallenge &&
    !(
      authWire.kind === 'oauth2_authorization_response' &&
      authWire.carrier === 'query' &&
      authWire.errorCode === 'login_required'
    )
  )
    return null
  if (hasConflictingAuthResponse(u, authWire)) return null
  const folded = foldOutcome(
    {
      status: ex.status,
      pathAndQuery: ex.path,
      responseHeaders: {
        location: protocolChallenge
          ? `${u.origin}${targetPath}${u.search}`
          : `${u.origin}${targetPath}`,
      },
    },
    { envelope: false },
  )
  if (folded.kind !== 'redirect' || folded.redirect !== 'auth_sink') return null
  // One shared positional auth-sink table: a page sink must be a login challenge; a protocol challenge is decided by
  // grammar but never under a denial / step-up / non-challenge auth path or segment, nor on a path the shared
  // session-end table names (`/logout`, `/en/sign-out.html`) at any position (401-only invariant).
  // The session-end table also reads the decoded, case-preserved pathname so camelCase edges (`/doLogout`) split as
  // they do for the read-only privileged guard; an undecodable pathname fails closed.
  const pathKind = authSinkPathKind(targetPath)
  const protocolRefused =
    pathKind === 'non_challenge' ||
    hasSessionEndToken(targetPath) ||
    encodedPathEndsSession(u.pathname) ||
    (pathKind === null && hasNonChallengeAuthSegment(targetPath))
  if (protocolChallenge ? protocolRefused : pathKind !== 'login_challenge') return null
  const sinkKind = protocolChallenge ? authWire.kind : 'page'
  return `${sinkKind}:${u.origin.toLowerCase()}${targetPath}`
}
/** Cookie-auth refusal: the same binding is sent (3xx) to the exact host-observed auth sink that the anonymous control
 * was sent to, never a self / canonical redirect, landing page, or non-auth navigation target. */
function redirectedLikeAnon(after: WitnessedWireExchange, anon: WitnessedWireExchange): boolean {
  const target = redirectTarget(anon)
  return target !== null && redirectTarget(after) === target
}

/** Request plane minus rotating transport headers: surface (method / origin / path / op), raw body, every header. */
function requestPlane(ex: WitnessedWireExchange, c: RevocationCustody): string | null {
  const headers = headerPlane(ex),
    body = c.requestText(ex)
  return headers === null || body === null
    ? null
    : JSON.stringify([exchangeSurface(ex), body, headers])
}
/** Every request header but the rotating transport ones (sorted); `null` when malformed. */
function headerPlane(ex: WitnessedWireExchange): string | null {
  const h = wireHeaderValues(ex.requestHeaders)
  if (h.malformed) return null
  const headers = [...h.values]
    .filter(([k]) => !VOLATILE_REQUEST_HEADERS.has(k))
    .map(([k, v]) => [k, [...v].sort()] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
  return JSON.stringify(headers)
}

/** `granted` minted the baseline credential: a `Set-Cookie` identity (`fresh-login-mint.ts`), or a non-redacted response
 * leaf equal to the baseline's `authorization` credential (after the auth scheme; custody hashes no body). */
function mintedBaselineBinding(
  granted: WitnessedWireExchange,
  base: WitnessedWireExchange,
  custody: mint.FreshLoginMintCustody,
): boolean {
  const seen = (v: string) => (v !== '' && !REDACTED_PLACEHOLDER_RE.test(v) ? v : null)
  const set = responseWireLeaves(granted)
  if (set.truncated) return false
  const [minted, sent] = mint.custodyCookieIdentities(custody) ?? [
    set.leaves
      .filter(l => l.path.startsWith('cookie:'))
      .map(l => [l.path.slice('cookie:'.length), seen(l.value.trim())] as const),
    requestHeaderValues(base, 'cookie').flatMap(line =>
      line.split(';').flatMap(pair => {
        const eq = pair.indexOf('=')
        const name = eq > 0 ? pair.slice(0, eq).trim() : ''
        return name ? [[name, seen(pair.slice(eq + 1).trim())] as const] : []
      }),
    ),
  ]
  if (mint.cookieIdentityMinted(minted, sent)) return true
  const credential = (v: string) => seen((v.includes(' ') ? v.slice(v.indexOf(' ') + 1) : v).trim())
  const bearer = new Set(
    requestHeaderValues(base, 'authorization').flatMap(v => credential(v) ?? []),
  )
  return set.leaves.some(l => !l.path.startsWith('cookie:') && bearer.has(l.value.trim()))
}

/**
 * GEN10-W2 `fresh_login_denied`: one login request, identical on the request plane (surface, raw body, non-volatile
 * headers: same account, same secret), granted 2xx before the baseline while minting the revoked binding, and refused
 * 401 / 403 between the revocation and the replay, so only the account's server-side state changed. A fresh login that
 * still succeeds is no revocation. Required where {@link LOCKS_ACCOUNT_LOGIN}; on any other kind (a logout never locks
 * the account's login) a supplied control is a mislabelled arm. A pure conjunct: it never admits a verdict.
 */
function freshLoginRejection(
  kind: RevocationKind,
  f: FreshLoginDeniedControl | null,
  base: WitnessedWireExchange,
  rev: WitnessedWireExchange,
  replay: WitnessedWireExchange,
  c: RevocationCustody,
): TemporalRevocationVerdict | null {
  if (!LOCKS_ACCOUNT_LOGIN[kind])
    return f === null
      ? null
      : reject(
          'fresh_login_control_not_applicable',
          'a fresh-login control applies only to password_reset / account_disable',
        )
  if (f === null)
    return reject(
      'fresh_login_denied_missing',
      'a password reset / account disable needs the identical login granted before and denied after it',
    )
  const plane = requestPlane(f.granted, c)
  const [origin, baseOrigin] = [
    normalizeWireOrigin(f.granted.origin),
    normalizeWireOrigin(base.origin),
  ]
  if (
    plane === null ||
    requestPlane(f.denied, c) !== plane ||
    isReadMethod(f.granted.method) ||
    exchangeSurface(f.granted) === exchangeSurface(base) ||
    exchangeSurface(f.granted) === exchangeSurface(rev) ||
    origin === null ||
    baseOrigin === null ||
    !wireOriginsRelated(origin, baseOrigin) ||
    !c.sentAfter(f.granted, base) ||
    !c.sentAfter(rev, f.denied) ||
    !c.sentAfter(f.denied, replay)
  )
    return reject(
      'fresh_login_control_not_bound',
      'the fresh login must be one identical login request, granted before the baseline and denied between ' +
        'the revocation and the replay',
    )
  if (!exchangeSucceeded(f.granted) || !mintedBaselineBinding(f.granted, base, f.custody))
    return reject(
      'fresh_login_granted_not_minting',
      'the pre-revocation login did not succeed and mint the revoked credential',
    )
  if (exchangeSucceeded(f.denied))
    return reject(
      'fresh_login_still_granted',
      'the identical login still succeeds after the revocation: the account was never revoked',
    )
  return isHttpAuthDenied(f.denied.status)
    ? null
    : reject(
        'fresh_login_denial_inconclusive',
        'the post-revocation login was not refused 401 / 403',
      )
}

/** Raw body + every decoded response leaf (absence claims match both); `null` when the envelope or extraction is cut. */
function responseText(ex: WitnessedWireExchange, c: RevocationCustody): string | null {
  const set = responseWireLeaves(ex),
    body = c.responseBodyText(ex)
  return set.truncated || body === null ? null : [body, ...set.leaves.map(l => l.value)].join('\n')
}

/** Dynamic resource-id tokens (UUID / numeric / long hex, per the shared route-shape normalizer) of a request's path
 * segments, query values and (`body` custody given) request body leaves; an unobservable body adds none. */
function idTokens(ex: WitnessedWireExchange, body: RevocationCustody | null): Set<string> {
  const [pathname = '', query = ''] = ex.path.split('?', 2)
  const text = body === null ? null : body.requestText(ex)
  const bodyLeaves =
    text === null || text === '' ? [] : extractWireLeafSet({ body: text }).leaves.map(l => l.value)
  const parts = [
    ...pathname.split('/'),
    ...query.split('&').map(kv => kv.slice(kv.indexOf('=') + 1)),
    ...bodyLeaves,
  ]
  return new Set(
    parts
      .map(v => v.trim())
      .filter(v => v && normalizePathTemplate(`/${v}`) === '/:id')
      .map(v => v.toLowerCase()),
  )
}

/** Revoker-issued kinds: another authenticated principal revoked. `account_disable`'s 401 must not sit on a resource the
 * revocation names (that is a membership change); a grant / share revocation needs the grant witnesses. */
function revokerKindRejection(
  input: TemporalRevocationInput,
  effect: RevocationEffectControl,
  retained: readonly WireLeaf[],
  revoked: string,
  c: RevocationCustody,
): TemporalRevocationVerdict | null {
  const base = input.baselineAuthRead,
    rev = input.revocationEvent
  if (
    isAnonymousExchange(rev) ||
    !fp(rev) ||
    fp(rev) === revoked ||
    rev.principal.trim() === base.principal.trim()
  ) {
    return reject(
      'revocation_event_not_issued_by_revoker',
      'an account / grant / share revocation must be issued by another authenticated principal',
    )
  }
  if (ACCESS_GRANT_KINDS.has(input.revocationKind))
    return grantWitnessRejection(input, effect, retained, revoked, c)
  // Account scope: the 401 surface names no resource (path / query id), selects none by header or subdomain (same
  // origin, the baseline's own request headers), so a membership removal cannot pose as the disable there.
  const plane = headerPlane(base)
  const accountScoped = (x: WitnessedWireExchange): boolean =>
    idTokens(x, null).size === 0 &&
    normalizeWireOrigin(x.origin) === normalizeWireOrigin(base.origin) &&
    plane !== null &&
    headerPlane(x) === plane
  if (!(accountScoped(effect.before) && accountScoped(effect.after)))
    return reject(
      'revocation_effect_not_account_scoped',
      'the 401 surface is resource / tenant scoped: a membership change, not an account disable',
    )
  return null
}

/**
 * Grant / share revocation witnesses: the revoker's own grant sits between an AUTHENTICATED refusal of the identical
 * baseline request (403 / 404, unlike the anonymous control) and the baseline; one resource id names the grant, the
 * revocation, the revoked target and the replayed surface; a retained leaf is the revoked target's data, absent
 * pre-grant and not echoed by the target's refusal.
 */
function grantWitnessRejection(
  input: TemporalRevocationInput,
  effect: RevocationEffectControl,
  retained: readonly WireLeaf[],
  revoked: string,
  c: RevocationCustody,
): TemporalRevocationVerdict | null {
  const base = input.baselineAuthRead,
    rev = input.revocationEvent,
    pre = input.preGrantControl,
    grant = input.grantEvent
  if (!pre || !grant)
    return reject(
      'grant_witness_missing',
      'a grant / share revocation needs a pre-grant refusal and the witnessed grant',
    )
  const plane = requestPlane(base, c)
  if (
    plane === null ||
    requestPlane(pre, c) !== plane ||
    pre.principal !== base.principal ||
    fp(pre) !== revoked ||
    !c.sentAfter(pre, grant) ||
    !c.sentAfter(grant, base)
  ) {
    return reject(
      'pre_grant_control_not_bound',
      'the pre-grant control must be the identical baseline request, sent before the grant',
    )
  }
  // C84-W2 (M3): an authenticated typed refusal (`forbidden` / non-gone `not_found`) of another kind than the anon control's.
  const preOutcome = foldStatus(pre.status)
  if (
    !outcomeIsDeniedOrNotFound(preOutcome) ||
    preOutcome.kind === 'unauthenticated' ||
    preOutcome.kind === foldStatus(input.anonControl.status).kind
  ) {
    return reject(
      'pre_grant_control_not_refused',
      'the identical request was not refused as an authenticated, ungranted principal before the grant',
    )
  }
  if (
    grant.principal !== rev.principal ||
    fp(grant) !== fp(rev) ||
    isReadMethod(grant.method) ||
    !acknowledgedStatus(grant) ||
    !wireOriginsRelated(normalizeWireOrigin(grant.origin)!, normalizeWireOrigin(base.origin)!)
  ) {
    return reject(
      'grant_event_not_bound',
      "the grant must be the revoker's own acknowledged state-changing request",
    )
  }
  // EVERY id of the revoked target names the grant, the revocation and the replayed surface: one coincidental token
  // (grantee id, API version, a parent of the revoked child) never binds another resource's access.
  const grantTokens = idTokens(grant, c),
    revTokens = idTokens(rev, c),
    baseTokens = idTokens(base, null),
    target = [...idTokens(effect.before, null)]
  if (
    target.length === 0 ||
    !target.every(t => grantTokens.has(t) && revTokens.has(t) && baseTokens.has(t))
  )
    return reject(
      'grant_resource_unbound',
      'the revoked target ids do not all name the grant, the revocation and the replayed surface',
    )
  const pathOf = (x: WitnessedWireExchange): string =>
    exchangePathname(x).replace(/\/+$/, '').toLowerCase()
  if (rev.method.toUpperCase() === 'DELETE' && pathOf(rev) === pathOf(effect.before))
    return reject(
      'revocation_deleted_revoked_target',
      'the revocation deleted the target itself: a deletion, not a revoked grant',
    )
  // QA-00A3229A9-N12: the revoked target's served body is evidence too; a cut / unobservable one is a gap, never the
  // observed absence that `retained_leaf_not_from_revoked_grant` (refuted) asserts.
  const absentPre = responseText(pre, c),
    absentAfter = responseText(effect.after, c)
  if (absentPre === null || absentAfter === null || responseText(effect.before, c) === null)
    return reject(
      'grant_witness_leaves_truncated',
      'a grant witness body could not be fully decoded',
    )
  const served = new Set(responseWireLeaves(effect.before).leaves.map(l => l.value.trim()))
  const bound = retained.some(l => {
    const v = l.value.trim()
    return served.has(v) && !absentPre.includes(v) && !absentAfter.includes(v)
  })
  return bound
    ? null
    : reject(
        'retained_leaf_not_from_revoked_grant',
        'no retained leaf is data the revoked target served and the pre-grant request lacked',
      )
}

/** `same_surface_reuse` verdict for a revoked credential replayed on its original surface. */
export function evaluateTemporalRevocation(
  input: TemporalRevocationInput,
): TemporalRevocationVerdict {
  if (input === null || typeof input !== 'object') return reject('missing_input', 'no input')
  if (input.mode !== 'same_surface_reuse')
    return reject('unknown_temporal_revocation_mode', 'unknown mode')
  if (!isRevocationKind(input.revocationKind))
    return reject('unknown_revocation_kind', 'unsupported revocation kind')
  const effectRaw = input.revocationEffect
  const effect =
    effectRaw && typeof effectRaw === 'object'
      ? { before: effectRaw.before, after: effectRaw.after }
      : null
  const preGrant = input.preGrantControl ?? null,
    grant = input.grantEvent ?? null
  const freshRaw = input.freshLoginDenied
  const fresh =
    freshRaw && typeof freshRaw === 'object'
      ? { granted: freshRaw.granted, denied: freshRaw.denied, custody: freshRaw.custody }
      : null
  const exErr = witnessedExchangesError([
    [input.baselineAuthRead, 'baseline_auth_read'],
    [input.revocationEvent, 'revocation_event'],
    [input.postRevokeReplay, 'post_revoke_replay'],
    [input.anonControl, 'anon_control'],
    ...(effect
      ? [
          [effect.before, 'revocation_effect_before'] as const,
          [effect.after, 'revocation_effect_after'] as const,
        ]
      : []),
    ...(preGrant ? [[preGrant, 'pre_grant_control'] as const] : []),
    ...(grant ? [[grant, 'grant_event'] as const] : []),
    ...(fresh
      ? ([
          [fresh.granted, 'fresh_login_granted'],
          [fresh.denied, 'fresh_login_denied'],
        ] as const)
      : []),
  ])
  if (exErr) return reject(exErr, 'every role needs its own host-witnessed exchange')
  const base = input.baselineAuthRead,
    rev = input.revocationEvent,
    replay = input.postRevokeReplay,
    anon = input.anonControl
  const c = sealRevocationCustody([
    base,
    rev,
    replay,
    anon,
    ...(effect ? [effect.before, effect.after] : []),
    ...(preGrant ? [preGrant] : []),
    ...(grant ? [grant] : []),
    ...(fresh ? [fresh.granted, fresh.denied] : []),
  ])
  if (c === null || !(c.sentAfter(base, rev) && c.sentAfter(rev, replay)))
    return reject(
      'non_monotonic_revocation_sequence',
      'host order must be baseline < revocation < replay',
    )
  const revoked =
    typeof input.revokedCredentialFingerprint === 'string'
      ? input.revokedCredentialFingerprint.trim()
      : ''
  if (!revoked || fp(base) !== revoked || isAnonymousExchange(base)) {
    return reject(
      'baseline_not_bound_to_revoked_credential',
      'the baseline read must use the revoked credential binding',
    )
  }
  if (!exchangeSucceeded(base))
    return reject('baseline_auth_read_not_2xx', 'the pre-revocation read did not succeed')
  if (!isAnonymousExchange(anon) || exchangeSurface(anon) !== exchangeSurface(base)) {
    return reject(
      'anon_control_invalid',
      'the control must be an anonymous read of the same surface',
    )
  }
  // C60-S4B: the control is host-placed against the revocation window (strictly before or after the baseline, the
  // revocation and the replay). One that straddles an arm, or is unordered against it (mixed stamps), may have observed
  // either side of the revocation, so it binds no state.
  if (![base, rev, replay].every(x => c.sentAfter(anon, x) || c.sentAfter(x, anon)))
    return reject(
      'anon_control_invalid',
      'the anonymous control straddles, or is unordered against, the revocation window',
    )
  if (anonControlInconclusive(anon))
    return reject(
      'anon_control_inconclusive',
      'a null / 404 / 429 / 5xx anonymous control proves nothing',
    )
  if (!acknowledgedStatus(rev))
    return reject(
      'revocation_event_not_confirmed',
      'the revocation action was not acknowledged with 2xx/3xx',
    )
  if (isReadMethod(rev.method))
    return reject('revocation_event_not_mutating', 'a read-only request cannot revoke a credential')
  if (exchangeSurface(rev) === exchangeSurface(base))
    return reject('revocation_event_is_read_surface', 'the revocation hit the read surface itself')
  if (!wireOriginsRelated(normalizeWireOrigin(rev.origin)!, normalizeWireOrigin(base.origin)!)) {
    return reject(
      'revocation_event_unrelated_origin',
      'the revocation targeted an origin unrelated to the replayed surface',
    )
  }
  if (SELF_REVOCATION_KINDS.has(input.revocationKind) && fp(rev) !== revoked) {
    return reject(
      'revocation_event_not_bound_to_credential',
      'self-service revocation must be issued with the revoked credential',
    )
  }
  if (
    exchangeSurface(replay) !== exchangeSurface(base) ||
    replay.principal !== base.principal ||
    fp(replay) !== revoked ||
    credentialHeaders(replay) !== credentialHeaders(base)
  ) {
    return reject(
      'replay_credential_binding_mismatch',
      'the replay must re-send the exact pre-revocation credential on the same surface',
    )
  }
  if (!exchangeSucceeded(replay))
    return reject(
      'replay_denied_revocation_enforced',
      'the replayed credential was refused (revocation enforced)',
    )
  const before = privateWireLeaves(base, anon)
  if (before.reason)
    return reject(
      `baseline_${before.reason}`,
      'the baseline read has no victim-private leaf beyond the anonymous control',
    )
  const after = privateWireLeaves(replay, anon)
  if (after.reason)
    return reject(
      `replay_${after.reason}`,
      'the replay returned no victim-private leaf beyond the anonymous control',
    )
  const baselineKeys = new Set(before.leaves.map(leafKey))
  const retained = after.leaves.filter(l => baselineKeys.has(leafKey(l)))
  if (retained.length === 0)
    return reject(
      'replay_lacks_baseline_private_leaf',
      'no baseline victim-private leaf survived revocation',
    )
  if (input.revocationKind === 'password_reset' && rev.principal.trim() !== base.principal.trim()) {
    return reject(
      'revocation_event_not_bound_to_principal',
      'the revocation must be issued by the replayed principal',
    )
  }
  if (
    !(
      effect &&
      revocationEffectWitnessed(effect, base, rev, replay, revoked, input.revocationKind, anon, c)
    )
  ) {
    return reject(
      'revocation_effect_unwitnessed',
      'a caller-labelled revocation needs a witnessed effect',
    )
  }
  if (REVOKER_KINDS.has(input.revocationKind)) {
    const rejection = revokerKindRejection(input, effect, retained, revoked, c)
    if (rejection) return rejection
  }
  const freshMiss = freshLoginRejection(input.revocationKind, fresh, base, rev, replay, c)
  if (freshMiss) return freshMiss
  return verdict(
    true,
    null,
    'Revoked credential still returned victim-private data on the same surface after a host-witnessed revocation.',
    {
      revocationKind: input.revocationKind,
      retainedLeafPaths: retained.map(l => l.path),
      baselineId: base.hostWitness.signedExchangeId,
      revocationId: rev.hostWitness.signedExchangeId,
      replayId: replay.hostWitness.signedExchangeId,
      anonControlId: anon.hostWitness.signedExchangeId,
      ...(preGrant ? { preGrantControlId: preGrant.hostWitness.signedExchangeId } : {}),
      ...(grant ? { grantEventId: grant.hostWitness.signedExchangeId } : {}),
      ...(fresh
        ? {
            freshLoginGrantedId: fresh.granted.hostWitness.signedExchangeId,
            freshLoginDeniedId: fresh.denied.hostWitness.signedExchangeId,
          }
        : {}),
    },
  )
}
