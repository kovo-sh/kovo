/**
 * R3-05 (`anti_abuse_parity` body-token readback): the host liveness bracket around the token readback. The host
 * replays the readback twice, in host order: first the negative control, the exact same addressed request (method,
 * target, raw query, raw body, every non-credential header byte-identical) with ONLY the credential token slot swapped
 * for a shape-alike token it minted and the wire never carried before; then the liveness replay, the readback resent
 * byte-identical with the real token. A token-bound route refuses the control with a typed credential denial and
 * answers the liveness replay like the readback. A route that ignores the token (it reads the principal or a control
 * id off the request in ANY spelling, or serves it publicly) answers the control alike; a control that changes more
 * than the token slot is refused for reasons unrelated to the token; a per-client block that refuses the control
 * also refuses the liveness replay. None of them credits. Provenance, not spelling enumeration: no request plane is
 * decoded here. A server-rendered app refuses a dead session with a redirect to its login route instead of a `401`: that
 * is the same typed denial when the target is a host-verified login route. Pure: no I/O, clock or randomness.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type {
  AuthCustodyRoute,
  ObservedAuthCustodyFacts,
} from '../../core/http/auth-custody-facts.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import { foldSealedOutcome, foldStatus, outcomeIsOk } from './typed-outcome.ts'

/**
 * One sealed readback-shaped arm: its ref, lower-cased request header names, its canonical target (route identity
 * only) and its request line exactly as recorded (request identity: never normalized).
 */
export interface TokenReadback {
  readonly ref: AttestedExchangeRef
  readonly headerNames: readonly string[]
  /** The canonical target plus its raw query string (`''` = none). Lossy (a trailing `/` is dropped): never identity. */
  readonly route: AuthCustodyRoute & { readonly query: string }
  /** The recorded method and raw request target verbatim (`/me/` and `/me` differ: servers route them apart). */
  readonly wire: { readonly method: string; readonly target: string }
}
/**
 * The readback and its host bracket, all sealed and host-ordered: readback, negative control, liveness replay, and the
 * observed auth custody naming the login routes a refused credential may be redirected to.
 */
export interface ReadbackBracket {
  readonly readback: TokenReadback
  readonly negativeControl: TokenReadback
  readonly livenessReplay: TokenReadback
  readonly custody: ObservedAuthCustodyFacts
}
/** The one credential header of an arm: its lower-cased name, its trimmed raw value and the token it carries. */
export interface ReadbackCredential {
  readonly name: string
  readonly header: string
  readonly token: string
}

const TOKEN_SHAPE_ALPHABETS = [
  '0123456789',
  'abcdef',
  'ghijklmnopqrstuvwxyz',
  'ABCDEF',
  'GHIJKLMNOPQRSTUVWXYZ',
] as const

/** The shape alphabet of one token char (`null`: anything else, kept verbatim), so a shape-checking route parses both. */
export function tokenShapeAlphabet(c: string): string | null {
  if (c.length !== 1) return null
  return TOKEN_SHAPE_ALPHABETS.find(a => a.includes(c)) ?? null
}

/** `foreign` differs from `token` yet keeps its length and per-position shape alphabet (other chars verbatim). */
function shapeAlike(token: string, foreign: string): boolean {
  if (token === foreign || token.length !== foreign.length) return false
  for (let i = 0; i < token.length; i += 1) {
    const a = tokenShapeAlphabet(token[i]!)
    if (a !== tokenShapeAlphabet(foreign[i]!) || (a === null && token[i] !== foreign[i]))
      return false
  }
  return true
}

/** `b` is `a` with its one `token` occurrence swapped for `foreign` (no other byte differs). */
function slotSwapped(a: string, b: string, token: string, foreign: string): boolean {
  const at = a.indexOf(token)
  if (at < 0 || a.indexOf(token, at + 1) >= 0) return false
  return b === a.slice(0, at) + foreign + a.slice(at + token.length)
}

/**
 * `b` replays `a`'s exact addressed request: origin, raw method, raw target, raw body bytes and every request
 * header value list byte-identical, except that `slot` (when given) may rewrite the one credential header's values.
 * Any unreadable header or body fails closed.
 */
function sameRequest(
  view: EvidenceView,
  a: TokenReadback,
  b: TokenReadback,
  slot: { readonly name: string; readonly swapped: (x: string, y: string) => boolean } | null,
): boolean {
  if (a.route.origin !== b.route.origin) return false
  // Raw request line, never the canonical route: its normalization drops a trailing slash, so a control sent to a
  // sibling target (refused by a different handler) would pass as the readback's own request.
  if (a.wire.method !== b.wire.method || a.wire.target !== b.wire.target) return false
  const namesA = new Set(a.headerNames)
  const namesB = new Set(b.headerNames)
  if (namesA.size !== namesB.size || [...namesA].some(n => !namesB.has(n))) return false
  for (const name of namesA) {
    const x = view.wireHeaders(a.ref, 'request', name)
    const y = view.wireHeaders(b.ref, 'request', name)
    if ('kind' in x || 'kind' in y || x.length !== y.length) return false
    const eq = name === slot?.name ? slot.swapped : (p: string, q: string) => p === q
    if (!x.every((v, i) => eq(view.read(v), view.read(y[i]!)))) return false
  }
  const bodyA = view.rawBodyText(a.ref, 'request')
  const bodyB = view.rawBodyText(b.ref, 'request')
  if ('kind' in bodyA || 'kind' in bodyB)
    return (
      'kind' in bodyA &&
      'kind' in bodyB &&
      bodyA.suffix === 'envelope_absent' &&
      bodyB.suffix === 'envelope_absent'
    )
  return view.read(bodyA) === view.read(bodyB)
}

/** The request a redirect answers: its route and the raw request target a relative `Location` resolves against. */
export interface RedirectedRequest {
  readonly route: Pick<AuthCustodyRoute, 'origin' | 'path'>
  readonly target: string
}
/** The same-origin target of a `3xx` answer to `request` (`null`: no redirect, unreadable, off-origin, userinfo). */
export function sameOriginRedirect(
  status: number | null,
  location: string | null,
  request: RedirectedRequest,
): URL | null {
  const raw = location?.trim()
  if (!raw || foldStatus(status).kind !== 'redirect') return null
  const { origin } = request.route
  const base = `${origin}${request.target}`
  if (!URL.canParse(raw, base)) return null
  const url = new URL(raw, base)
  return url.origin === origin && !url.username && !url.password ? url : null
}

const locationKey = (at: Pick<AuthCustodyRoute, 'origin' | 'path'>): string =>
  JSON.stringify([at.origin, at.path])
/** Observed custody lists this location under any method (a custody lookup, never a control paired with a probe). */
export const custodyLists = (
  routes: readonly AuthCustodyRoute[],
  at: Pick<AuthCustodyRoute, 'origin' | 'path'>,
): boolean => routes.some(r => locationKey(r) === locationKey(at))

/**
 * The answer to `request` redirects to a host-verified login route. `request` itself is no login route (so never the
 * landing) and no public one; the login page it lands on is usually public: it must render without a session.
 */
export function redirectsToVerifiedLogin(
  answer: { readonly status: number | null; readonly location: string | null },
  request: RedirectedRequest,
  custody: ObservedAuthCustodyFacts,
): boolean {
  const url = sameOriginRedirect(answer.status, answer.location, request)
  return (
    url !== null &&
    custodyLists(custody.verifiedLoginTargets, { origin: url.origin, path: url.pathname }) &&
    !custodyLists([...custody.verifiedLoginTargets, ...custody.publicRoutes], request.route)
  )
}

/**
 * The negative control bounced to a verified login route while the readback and its byte-identical liveness replay both
 * answered `2xx`: only the swapped credential explains the bounce.
 */
function loginRedirectDenial(view: EvidenceView, bracket: ReadbackBracket): boolean {
  const { readback, negativeControl, livenessReplay, custody } = bracket
  const statusOf = (arm: TokenReadback) => view.read(view.status(arm.ref))
  if (![readback, livenessReplay].every(arm => outcomeIsOk(foldStatus(statusOf(arm))))) return false
  if (!livenessReplaysReadback(view, bracket)) return false
  const location = view.wireHeaders(negativeControl.ref, 'response', 'location')
  if ('kind' in location || location.length !== 1) return false
  return redirectsToVerifiedLogin(
    { status: statusOf(negativeControl), location: view.read(location[0]!) },
    { route: readback.route, target: readback.wire.target },
    custody,
  )
}

/**
 * The sealed answer is a typed credential denial: a wire `401`, or a wire `403` carrying a `WWW-Authenticate`
 * challenge or a codec denial on an unauthenticated (credential) reason, or a bounce to a verified login route
 * ({@link loginRedirectDenial}). A bare status-only `403`, any other redirect, a throttle, an error, an envelope guess, an unsealed reading or a body repeating a JSON key (the decode
 * folds it last-wins) never is.
 */
function credentialDenial(view: EvidenceView, bracket: ReadbackBracket): boolean {
  if (loginRedirectDenial(view, bracket)) return true
  const { ref } = bracket.negativeControl
  const sealed = foldSealedOutcome(view, ref)
  if (!(sealed.kind === 'denied' && sealed.basis === 'wire_status')) return false // positive typed denial only
  if (sealed.outcome.kind === 'unauthenticated') return sealed.outcome.source === 'wire'
  if (sealed.outcome.kind !== 'forbidden' || sealed.outcome.source !== 'wire') return false
  const challenge = view.wireHeaders(ref, 'response', 'www-authenticate')
  if ('kind' in challenge || challenge.length > 1) return false
  if (challenge.length === 1) return view.read(challenge[0]!).trim() !== ''
  const op = view.decodedOperation(ref)
  const text = view.rawBodyText(ref, 'response')
  const json = view.responseJson(ref)
  const type = view.wireHeaders(ref, 'response', 'content-type')
  if (!op.ok || 'kind' in text || 'kind' in json || 'kind' in type || type.length > 1) return false
  if (repeatsJsonKey(view.read(text))) return false
  const decoded = decodeProtocolResponse(op.value, {
    status: view.read(view.status(ref)),
    headers: type.length === 1 ? { 'content-type': view.read(type[0]!) } : {},
    body: view.read(text),
    json: view.read(json),
  })
  return decoded.outcome === 'denied' && decoded.denial.kind === 'unauthenticated'
}

/**
 * The negative control refutes a token-ignoring readback. `foreign` (the control's credential) sits in the same header
 * as `credential`, is a shape-alike, never-before-seen stand-in for its token, and is the only difference between the
 * two requests: the readback's token occurs once in its credential header and nowhere else on its request
 * (`otherPlanes`), and every other request byte is identical. The control's sealed outcome is a typed credential
 * denial ({@link credentialDenial}).
 */
export function negativeControlRefuses(
  view: EvidenceView,
  bracket: ReadbackBracket,
  credential: ReadbackCredential,
  foreign: ReadbackCredential,
  otherPlanes: readonly string[],
  priorWire: readonly string[],
): boolean {
  const { token } = credential
  if (foreign.name !== credential.name || !shapeAlike(token, foreign.token)) return false
  if (otherPlanes.some(p => p.includes(token)) || priorWire.some(p => p.includes(foreign.token)))
    return false
  const swapped = (x: string, y: string): boolean =>
    slotSwapped(x, y, token, foreign.token) &&
    slotSwapped(credential.header, foreign.header, token, foreign.token)
  const slot = { name: credential.name, swapped }
  return (
    sameRequest(view, bracket.readback, bracket.negativeControl, slot) &&
    credentialDenial(view, bracket)
  )
}

/** The liveness replay resends the readback byte-identical (real token included); its answer is judged by the caller. */
export const livenessReplaysReadback = (view: EvidenceView, bracket: ReadbackBracket): boolean =>
  sameRequest(view, bracket.readback, bracket.livenessReplay, null)

/**
 * What backs the valid control's redirect. A query or fragment on it may spell an error (`/dashboard?error=locked`), so it
 * is admitted only when the wire-parity gate pinned both controls to one identical redirect target and proved both minted
 * sessions live by ablation.
 */
export type ControlLivenessProof =
  | { readonly kind: 'wire_parity_ablated'; readonly carrier: string }
  /** `bodyTokenLive`: the C107 body-token bracket, the one stand-in for a minted custody carrier. */
  | { readonly kind: 'redirect_without_ablation'; readonly bodyTokenLive: boolean }

/** The resolved `origin + pathname + search` of a same-origin redirect answer (`null`: no such answer). */
export function redirectLocation(
  status: number | null,
  location: string | null,
  request: Pick<AuthCustodyRoute, 'origin' | 'path'>,
): string | null {
  const url = sameOriginRedirect(status, location, { route: request, target: request.path })
  return url && `${url.origin}${url.pathname}${url.search}`
}

/** The proof lets the control's redirect carry a query or a fragment. */
function admitsQueryOrHash(proof: ControlLivenessProof): boolean {
  switch (proof.kind) {
    case 'wire_parity_ablated':
      return true
    case 'redirect_without_ablation':
      return false
    default:
      throw new TypeError(`unhandled control liveness proof: ${String(proof satisfies never)}`)
  }
}

/**
 * The control's redirect lands on its own origin, off the login routes (`target`, itself a verified login, included) and
 * the public ones ({@link ControlLivenessProof}).
 */
export function controlRedirectAdmitted(
  status: number | null,
  location: string | null,
  target: AuthCustodyRoute,
  custody: ObservedAuthCustodyFacts,
  proof: ControlLivenessProof,
): boolean {
  const raw = location?.trim()
  if (!raw || (!raw.startsWith('/') && !URL.canParse(raw))) return false
  const loc = sameOriginRedirect(status, raw, { route: target, target: target.path })
  return (
    loc !== null &&
    ((!loc.search && !loc.hash) || admitsQueryOrHash(proof)) &&
    !custodyLists([...custody.verifiedLoginTargets, ...custody.publicRoutes], {
      origin: loc.origin,
      path: loc.pathname,
    })
  )
}
