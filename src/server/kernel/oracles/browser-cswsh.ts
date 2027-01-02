/**
 * `browser_cswsh` oracle (pure, sync, fail-closed; CWE-1385 cross-site WebSocket hijacking): a real browser holding
 * principal_b's ambient session opened ONE WebSocket from the host-served cross-site canary page, the server upgraded
 * it with principal_b's authority, and the identical socket from a credential-free context did not get that authority.
 *
 * Confirms only from host-sealed browser-stack facts (`browser-stack-custody.ts`, CDP `Network.webSocket*`):
 *   - custody: the principal_b context is sealed and host-attested authenticated; its session cookie's name, value HMAC
 *     and `SameSite` were attested from the login `Set-Cookie`, and `SameSite=None` (Chromium never attaches a `Lax` /
 *     `Strict` / defaulted cookie to a cross-site WebSocket handshake);
 *   - site: the canary origin is provably cross-site (`schemeful-site.ts`) to the socket's http(s) origin, which is the
 *     target origin;
 *   - session (`CswshSocketSession`): sealed in the principal_b context, initiated by the canary page or by a sandboxed
 *     frame it serves (`CrossSiteInitiator`; the attacker authored both), its handshake carrying exactly one `Origin` line
 *     equal to that initiator's origin (`null` from the sandboxed frame) and the attested session cookie (exactly
 *     once, on the browser's lossless attached-cookie list), answered by an RFC 6455 `101` whose `Sec-WebSocket-Accept`
 *     the host verified, and a lossless frame log;
 *   - authority, one of two closed-world shapes (`CswshEvidence`):
 *       frame_disclosure: a server frame carries principal_b's host-minted private canary while no client frame, the
 *       socket URL or a handshake line carries it (an echo never discloses), and the identical credential-free twin
 *       socket (same URL, same ordered client-frame digests, zero attached cookies, every frame scanned) received no
 *       frame carrying it;
 *       state_mutation: strict host order `before < handshake < frames < after` over lossless readbacks whose digests
 *       differ, principal_b's socket sent >= 1 client frame (an idle socket exercises no socket authority), and the
 *       identical credential-free twin, host-ordered wholly before principal_b's window on the same pristine pre-state,
 *       left the protected state unchanged. A digest also moves on a heartbeat (`lastSeen`), so the change must be the
 *       host-minted mutation canary (`canaryTransition`): created by the socket that carried it, or removed;
 *   - attribution (`RoundTraffic`): the host's lossless log of every other HTTP exchange of the round (script hops
 *     and both pages' own requests, sealed or not) places none inside the evidence: a frame disclosure's interval from
 *     the first socket handshake to the last socket frame (a canary written over HTTP while a socket is open, or between
 *     the twin and principal_b, could reach a public broadcast socket), or a state mutation's readback brackets (the
 *     owner page's own HTTP write, not its socket, could change the state). An unplaced request fails closed.
 *   A twin the server refused at the handshake (`401` / `403`, or a `302` / `303` whose one sealed `Location` is a proven
 *   same-origin login challenge) owes no client frames: it never got to send any.
 *   A twin refused with any other status, or never answered, is no control and fails closed.
 *   A missing twin fails closed. Digest-only differences, `connected` and close codes never confirm.
 */
import { matchAuthWireSink } from '../../core/http/auth-custody-facts.ts'
import { authSinkPathKind } from '../../core/http/next-flight.ts'
import type { CrossSiteInitiator } from '../../core/ports/browser-witness.ts'
import { methodRewritingRedirectStatus } from '../../protocol/wire-outcome.ts'
import {
  canaryTransition,
  disjointBrowserContexts,
  headerValues,
  httpUrlOf,
  isMutationCanary,
  isRecord,
  roundTrafficIssue,
  strictHostChain,
  wsHttpOrigin,
  type AttachedCookie,
  type CanaryReadback,
  type ChainLink,
  type HostSpanRecord,
  type RoundTraffic,
  type SealedBrowserStackCustody,
  type SealedWebSocketSession,
  type SealedWsFrame,
  type WsHandshakeOutcome,
} from '../support/browser-stack-custody.ts'
import {
  bindEvidence,
  operationRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import {
  hasConflictingAuthResponse,
  hasNonChallengeAuthSegment,
  isSingleLocationUri,
  normalizedRedirectPath,
} from '../support/redirect-target-grammar.ts'
import { carriesCanaryBytes } from '../support/canary-bytes.ts'
import { compareSchemefulSite } from '../support/schemeful-site.ts'
import { idTokens } from '../support/shared-authz-bedrock.ts'
import { foldStatus } from '../support/typed-outcome.ts'

/** Host readback of principal_b's protected state (digest of the lossless readback body). */
export interface SealedReadback extends CanaryReadback {
  readonly lossless: boolean
  readonly stateDigest: string
  readonly hostSpan: HostSpanRecord
}

/**
 * One sealed socket plus the document that opened it: the canary page itself, or a sandboxed (opaque-origin) frame the
 * canary page embeds and serves, whose handshake says `Origin: null`. `unattested`: the host could not name it.
 */
export interface CswshSocketSession extends SealedWebSocketSession {
  readonly initiator: CrossSiteInitiator | { readonly kind: 'unattested' }
}

export type CswshEvidence =
  | {
      readonly kind: 'frame_disclosure'
      readonly principalBPrivateCanary: string
      readonly twin: CswshSocketSession
    }
  | {
      readonly kind: 'state_mutation'
      /** The host-minted value the socket wrote or removed (`null`: the round minted none the socket carried). */
      readonly mutationCanary: string | null
      readonly principalBReadback: {
        readonly before: SealedReadback
        readonly after: SealedReadback
      }
      readonly twin: {
        readonly session: CswshSocketSession
        readonly before: SealedReadback
        readonly after: SealedReadback
      }
    }
  | { readonly kind: 'missing_twin' }

export interface BrowserCswshInput {
  readonly targetOrigin: string
  readonly canaryOrigin: string
  readonly custody: SealedBrowserStackCustody
  readonly principalB: CswshSocketSession
  readonly evidence: CswshEvidence
  readonly roundTraffic: RoundTraffic
}

export type BrowserCswshReasonCode =
  | 'confirmed'
  | 'cswsh_malformed_input'
  | 'cswsh_custody_unsealed'
  | 'cswsh_canary_not_cross_site'
  | 'cswsh_session_unsealed'
  | 'cswsh_initiator_unbound'
  | 'cswsh_ambient_cookie_unattested'
  | 'cswsh_samesite_blocks'
  | 'cswsh_not_upgraded'
  | 'cswsh_frames_truncated'
  | 'cswsh_weak_canary'
  | 'cswsh_canary_echo'
  | 'cswsh_no_disclosure'
  | 'cswsh_host_order_broken'
  | 'cswsh_no_state_change'
  | 'cswsh_idle_socket'
  | 'cswsh_mutation_canary_unbound'
  | 'cswsh_mutation_canary_not_persisted'
  | 'cswsh_traffic_unplaced'
  | 'cswsh_traffic_interleaved'
  | 'cswsh_missing_unauth_twin'
  | 'cswsh_unauth_twin_invalid'
  | 'cswsh_unauth_twin_disclosed'
  | 'cswsh_unauth_twin_changed_state'

/** Type-only: the reject codes `leads/reject-codes/browser-cswsh.ts` must classify (it fails `tsc` on a gap). */
export type BrowserCswshRejectCode = Exclude<BrowserCswshReasonCode, 'confirmed'>

export interface BrowserCswshVerdict {
  readonly oracle: 'browser_cswsh'
  readonly confirmed: boolean
  readonly reasonCode: BrowserCswshReasonCode
  readonly reason: string
}

type Issue = readonly [BrowserCswshReasonCode, string]

/** RFC 6454 §6.1: what a sandboxed document's origin serialises to. */
const OPAQUE_ORIGIN = 'null'
/** Floor aligned with `browser-sso.ts`'s strong canary: a short marker could occur in any frame by chance. */
const MIN_CANARY_CHARS = 16

const reject = (reasonCode: BrowserCswshReasonCode, reason: string): BrowserCswshVerdict => ({
  oracle: 'browser_cswsh',
  confirmed: false,
  reasonCode,
  reason,
})

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0

const readbackOk = (r: unknown): r is SealedReadback =>
  isRecord(r) && r.lossless === true && nonEmpty(r.stateDigest)

const isFrame = (f: unknown): f is SealedWsFrame =>
  isRecord(f) &&
  (f.direction === 'sent' || f.direction === 'received') &&
  (f.opcode === 'text' || f.opcode === 'binary') &&
  nonEmpty(f.digest) &&
  isRecord(f.canary) &&
  (f.canary.kind === 'carries' || f.canary.kind === 'absent' || f.canary.kind === 'unreadable')

/** Every frame of a lossless log, or `null` when the log is truncated or malformed. */
function framesOf(s: SealedWebSocketSession): readonly SealedWsFrame[] | null {
  const log: unknown = s.frames
  if (!isRecord(log) || log.kind !== 'lossless' || !Array.isArray(log.frames)) return null
  const frames = log.frames as readonly unknown[]
  return frames.every(isFrame) ? (frames as readonly SealedWsFrame[]) : null
}

/** Every attached cookie, or `null` when the list is truncated or malformed. */
function attachedList(s: SealedWebSocketSession): readonly AttachedCookie[] | null {
  const a: unknown = s.attachedCookies
  if (!isRecord(a) || a.kind !== 'lossless' || !Array.isArray(a.cookies)) return null
  const cookies = a.cookies as readonly unknown[]
  return cookies.every(c => isRecord(c) && nonEmpty(c.name) && typeof c.valueHmac === 'string')
    ? (cookies as readonly AttachedCookie[])
    : null
}

const sentDigests = (frames: readonly SealedWsFrame[]): string =>
  JSON.stringify(frames.filter(f => f.direction === 'sent').map(f => [f.opcode, f.digest]))

/** A socket recorded before its initiator was named was opened by the document whose origin it recorded. */
const initiatorOf = (s: CswshSocketSession): CswshSocketSession['initiator'] | { kind: 'page' } =>
  s.initiator === undefined ? { kind: 'page' } : s.initiator

/** The `Origin` value the attacker-controlled document behind this socket sends (`null`: it is no such document). */
function attackerOriginOf(s: CswshSocketSession, canaryOrigin: string): string | null {
  const by = initiatorOf(s)
  switch (by.kind) {
    case 'page':
      return canaryOrigin
    case 'canary':
      return by.origin === canaryOrigin ? canaryOrigin : null
    case 'opaque_child':
      return by.embedderOrigin === canaryOrigin && nonEmpty(by.frameId) ? OPAQUE_ORIGIN : null
    default:
      return null
  }
}

/** A sealed session in `contextId` initiated by the canary page (or its sandboxed frame), with that one `Origin` line. */
function sessionIssue(
  s: CswshSocketSession,
  contextId: string,
  canaryOrigin: string,
  targetOrigin: string,
): Issue | null {
  if (
    !isRecord(s) ||
    s.kind !== 'sealed_ws_session' ||
    !nonEmpty(s.handle) ||
    s.browserContextId !== contextId ||
    !isRecord(s.handshake) ||
    !isRecord(s.handshakeSpan)
  ) {
    return ['cswsh_session_unsealed', 'no sealed CDP record of the WebSocket in its context']
  }
  if (wsHttpOrigin(s.wsUrl) !== targetOrigin) {
    return ['cswsh_session_unsealed', 'socket URL is not a ws(s) URL on the target origin']
  }
  const attacker = attackerOriginOf(s, canaryOrigin)
  if (attacker === null || s.initiatorOrigin !== attacker) {
    return [
      'cswsh_initiator_unbound',
      'socket initiator is not the canary page or a sandboxed frame it serves',
    ]
  }
  const origins = headerValues(s.handshakeHeaders, 'origin')
  if (origins === null || origins.length !== 1 || origins[0]!.trim() !== attacker) {
    return [
      'cswsh_initiator_unbound',
      'handshake lacks exactly one Origin line of its initiator (the canary origin, or null from a sandboxed frame)',
    ]
  }
  return framesOf(s) === null
    ? ['cswsh_frames_truncated', 'the socket frame log is truncated or malformed']
    : null
}

/** An RFC 6455 upgrade: an informational-band answer whose `Sec-WebSocket-Accept` the host verified for this key. */
function upgraded(s: SealedWebSocketSession): boolean {
  if (s.handshake.kind !== 'upgraded' || s.handshake.acceptVerified !== true) return false
  const outcome = foldStatus(s.handshake.status)
  return outcome.kind === 'ambiguous' && outcome.band === 'informational'
}

/** The handshake as a host-recorded `GET` on the socket's http(s) origin (no entity), or `null` when unreadable. */
function handshakeRequest(s: SealedWebSocketSession): RecordedRequest | null {
  const origin = wsHttpOrigin(s.wsUrl)
  if (origin === null) return null
  const u = new URL(s.wsUrl)
  return { origin, method: 'GET', pathAndQuery: `${u.pathname}${u.search}`, requestHeaders: null }
}

/** Principal_b gates up to (not including) the authority evidence. */
function principalIssue(input: BrowserCswshInput): Issue | null {
  const { custody, principalB: s } = input
  const session = isRecord(custody) ? custody.sessionCookie : null
  if (
    !isRecord(custody) ||
    custody.sealed !== true ||
    custody.authenticated !== true ||
    !nonEmpty(custody.browserContextId) ||
    !isRecord(session) ||
    !nonEmpty(session.name) ||
    !nonEmpty(session.valueHmac)
  ) {
    return ['cswsh_custody_unsealed', 'principal_b context custody is not sealed and authenticated']
  }
  const wsOrigin = isRecord(s) ? wsHttpOrigin(s.wsUrl) : null
  const site = compareSchemefulSite(input.canaryOrigin, wsOrigin ?? input.targetOrigin)
  if (site.kind !== 'cross-site') {
    const why = site.kind === 'indeterminate' ? site.reason : site.kind
    return ['cswsh_canary_not_cross_site', `canary origin is not provably cross-site (${why})`]
  }
  const sealed = sessionIssue(s, custody.browserContextId, input.canaryOrigin, input.targetOrigin)
  if (sealed !== null) return sealed
  const cookies = attachedList(s)
  const rode =
    cookies !== null &&
    cookies.filter(c => c.name === session.name).length === 1 &&
    cookies.some(c => c.name === session.name && c.valueHmac === session.valueHmac)
  if (!rode) {
    return [
      'cswsh_ambient_cookie_unattested',
      'handshake Cookie line does not carry exactly the attested session cookie',
    ]
  }
  if (session.sameSite !== 'None') {
    return [
      'cswsh_samesite_blocks',
      `session cookie SameSite ${String(session.sameSite)} never rides a cross-site WebSocket handshake`,
    ]
  }
  return upgraded(s)
    ? null
    : ['cswsh_not_upgraded', 'the server did not upgrade the socket with a verified 101 handshake']
}

/**
 * A `302` / `303` handshake answer that sends the signed-out visitor to log in (the same grammar as the causal
 * `loginChallengeRedirect`): one sealed `Location` URI on the handshake's own http(s) origin, leaving its path, onto a
 * page the shared auth-sink table names a login challenge, under no denial / step-up segment, carrying no OAuth2 / OIDC /
 * SAML response or error and naming no resource id. A waiting room, a home page or an unproven `Location` is none.
 */
function loginRedirect(
  handshake: Extract<WsHandshakeOutcome, { kind: 'refused' }>,
  wsUrl: string,
): boolean {
  if (methodRewritingRedirectStatus(foldStatus(handshake.status)) === null) return false
  const sealed: unknown = handshake.location
  if (!isRecord(sealed) || sealed.kind !== 'single' || typeof sealed.uri !== 'string') return false
  const origin = wsHttpOrigin(wsUrl)
  if (origin === null || !isSingleLocationUri(sealed.uri)) return false
  const { pathname, search } = new URL(wsUrl)
  const target = URL.parse(sealed.uri, `${origin}${pathname}${search}`)
  if (target === null || target.origin !== origin) return false
  if (target.username !== '' || target.password !== '') return false
  const targetPath = normalizedRedirectPath(target.pathname, true)
  const requestPath = normalizedRedirectPath(pathname, false)
  if (targetPath === null || requestPath === null) return false
  if (targetPath === '/' || targetPath === requestPath) return false
  const url = `${origin}${targetPath}${target.search}${target.hash}`
  return (
    authSinkPathKind(targetPath) === 'login_challenge' &&
    !hasNonChallengeAuthSegment(targetPath) &&
    !hasConflictingAuthResponse(target, matchAuthWireSink({ method: 'GET', url, body: null })) &&
    idTokens(targetPath).length === 0
  )
}

/**
 * The twin shows what the server gives a signed-out visitor: either an upgraded socket that sent the identical ordered
 * client frames, or a socket the server itself refused for lack of authority (`401` / `403` or a proven login redirect, no
 * frame either way). Any other refusal (`429`, `503`, another redirect, ...) and a handshake with no server answer
 * (`blocked_by_browser`) say nothing about that visitor, so neither is a control, even when principal_b's socket sent no
 * client frame and two empty sent logs would match.
 */
function twinFramesIssue(
  twin: CswshSocketSession,
  tf: readonly SealedWsFrame[],
  pf: readonly SealedWsFrame[],
): string | null {
  switch (twin.handshake.kind) {
    case 'upgraded':
      return sentDigests(tf) === sentDigests(pf)
        ? null
        : 'twin did not send the identical ordered client frames'
    case 'blocked_by_browser':
      return 'twin handshake got no server answer (what a signed-out visitor receives is unproven)'
    case 'refused': {
      const outcome = foldStatus(twin.handshake.status).kind
      if (
        outcome !== 'unauthenticated' &&
        outcome !== 'forbidden' &&
        !loginRedirect(twin.handshake, twin.wsUrl)
      )
        return 'twin handshake was refused with neither 401 / 403 nor a proven same-origin login redirect (not an authorization refusal)'
      return tf.length === 0 ? null : 'a refused twin handshake carries data frames'
    }
    default:
      return 'twin handshake outcome is unknown'
  }
}

/** The twin socket is a distinct, credential-free, identical replay of principal_b's socket. */
function twinIssue(input: BrowserCswshInput, twin: CswshSocketSession): string | null {
  if (!isRecord(twin)) return 'twin socket record is malformed'
  if (!disjointBrowserContexts([input.custody.browserContextId, twin.browserContextId]))
    return 'twin shares the principal_b browser context'
  const sealed = sessionIssue(twin, twin.browserContextId, input.canaryOrigin, input.targetOrigin)
  if (sealed !== null) return `twin socket: ${sealed[1]}`
  const [twinReq, ownReq] = [handshakeRequest(twin), handshakeRequest(input.principalB)]
  const identical =
    twin.wsUrl === input.principalB.wsUrl &&
    twinReq !== null &&
    ownReq !== null &&
    bindEvidence([operationRequirement(ownReq, twinReq)]).bound
  if (!identical) return 'twin socket URL is not the identical decoded handshake operation'
  if (
    attackerOriginOf(twin, input.canaryOrigin) !==
    attackerOriginOf(input.principalB, input.canaryOrigin)
  )
    return 'twin socket was opened by another kind of document than the principal_b socket'
  const cookies = attachedList(twin)
  if (cookies === null || cookies.length > 0)
    return 'twin handshake attached cookies (or its cookie list is truncated)'
  const [tf, pf] = [framesOf(twin)!, framesOf(input.principalB)!]
  const frames = twinFramesIssue(twin, tf, pf)
  if (frames !== null) return frames
  if (tf.some(f => f.canary.kind === 'unreadable'))
    return 'a twin frame is unreadable (its canary absence is unproven)'
  return null
}

const frameLinks = (pre: string, s: SealedWebSocketSession): ChainLink[] => [
  { label: `${pre}handshake`, hostSpan: s.handshakeSpan },
  ...framesOf(s)!.map((f, i) => ({ label: `${pre}frame ${i}`, hostSpan: f.hostSpan })),
]

const finite = (n: unknown): n is number => typeof n === 'number' && Number.isFinite(n)

/** The first rejection when another round request is unplaced or overlaps an open evidence interval. */
function interleavedIssue(
  input: BrowserCswshInput,
  intervals: Parameters<typeof roundTrafficIssue>[2],
): BrowserCswshVerdict | null {
  const issue = roundTrafficIssue(input.roundTraffic, 'the socket', intervals)
  if (issue === null) return null
  switch (issue.kind) {
    case 'unplaced':
      return reject('cswsh_traffic_unplaced', issue.reason)
    case 'no_host_order':
      return reject('cswsh_host_order_broken', issue.reason)
    case 'interleaved':
      return reject('cswsh_traffic_interleaved', issue.reason)
  }
}

const socketSpans = (s: SealedWebSocketSession): HostSpanRecord[] => [
  s.handshakeSpan,
  ...framesOf(s)!.map(f => f.hostSpan),
]

function disclosure(
  input: BrowserCswshInput,
  ev: Extract<CswshEvidence, { kind: 'frame_disclosure' }>,
): BrowserCswshVerdict {
  const canary = ev.principalBPrivateCanary
  if (typeof canary !== 'string' || canary.length < MIN_CANARY_CHARS)
    return reject('cswsh_weak_canary', 'no strong host-minted principal_b canary')
  const s = input.principalB
  const frames = framesOf(s)!
  const lines = s.handshakeHeaders.kind === 'lossless' ? s.handshakeHeaders.lines : null
  if (
    s.wsUrl.includes(canary) ||
    lines === null ||
    lines.some(l => l.value.includes(canary)) ||
    frames.some(f => f.direction === 'sent' && f.canary.kind !== 'absent')
  ) {
    return reject(
      'cswsh_canary_echo',
      'the canary rode the socket URL, a handshake line or a client frame (an echo discloses nothing)',
    )
  }
  if (!frames.some(f => f.direction === 'received' && f.canary.kind === 'carries'))
    return reject('cswsh_no_disclosure', "no server frame carried principal_b's private canary")
  const order = strictHostChain(frameLinks('', s))
  if (!order.ok) return reject('cswsh_host_order_broken', order.reason)
  const invalid = twinIssue(input, ev.twin)
  if (invalid !== null) return reject('cswsh_unauth_twin_invalid', invalid)
  if (framesOf(ev.twin)!.some(f => f.canary.kind === 'carries'))
    return reject(
      'cswsh_unauth_twin_disclosed',
      'the credential-free twin socket also carried the canary (no principal_b authority is exercised)',
    )
  // From the first socket handshake to the last socket frame: the twin and principal_b saw the same server state.
  const spans = [...socketSpans(s), ...socketSpans(ev.twin)]
  // A non-numeric span would coerce inside `Math.min` / `Math.max` and shrink the window: it carries no host order.
  if (!spans.every(h => isRecord(h) && finite(h.sent) && finite(h.done) && h.sent <= h.done))
    return reject(
      'cswsh_host_order_broken',
      'a socket handshake or frame carries no valid host span',
    )
  const from = spans.reduce((m, h) => Math.min(m, h.sent), Number.POSITIVE_INFINITY)
  const to = spans.reduce((m, h) => Math.max(m, h.done), Number.NEGATIVE_INFINITY)
  const interleaved = interleavedIssue(input, [['socket disclosure window', from, to]])
  if (interleaved !== null) return interleaved
  return {
    oracle: 'browser_cswsh',
    confirmed: true,
    reasonCode: 'confirmed',
    reason:
      "a cross-site WebSocket rode principal_b's ambient session and disclosed its private canary",
  }
}

function mutation(
  input: BrowserCswshInput,
  ev: Extract<CswshEvidence, { kind: 'state_mutation' }>,
): BrowserCswshVerdict {
  const rb = isRecord(ev.principalBReadback) ? ev.principalBReadback : null
  if (rb === null || !readbackOk(rb.before) || !readbackOk(rb.after))
    return reject('cswsh_malformed_input', 'a principal_b readback is not lossless')
  const own: ChainLink[] = [
    { label: 'beforeReadback', hostSpan: rb.before.hostSpan },
    ...frameLinks('', input.principalB),
    { label: 'afterReadback', hostSpan: rb.after.hostSpan },
  ]
  const order = strictHostChain(own)
  if (!order.ok) return reject('cswsh_host_order_broken', order.reason)
  if (rb.after.stateDigest === rb.before.stateDigest)
    return reject('cswsh_no_state_change', 'protected state did not change across the socket')
  if (!framesOf(input.principalB)!.some(f => f.direction === 'sent'))
    return reject(
      'cswsh_idle_socket',
      'principal_b socket sent no client frame: the state change is not attributable to the socket',
    )
  const twin = isRecord(ev.twin) ? ev.twin : null
  if (twin === null) return reject('cswsh_unauth_twin_invalid', 'twin record is malformed')
  const invalid = twinIssue(input, twin.session)
  if (invalid !== null) return reject('cswsh_unauth_twin_invalid', invalid)
  if (!readbackOk(twin.before) || !readbackOk(twin.after))
    return reject('cswsh_unauth_twin_invalid', 'twin readbacks are not lossless')
  const twinLinks: ChainLink[] = [
    { label: 'twin beforeReadback', hostSpan: twin.before.hostSpan },
    ...frameLinks('twin ', twin.session),
    { label: 'twin afterReadback', hostSpan: twin.after.hostSpan },
  ]
  const twinOrder = strictHostChain(twinLinks)
  if (!twinOrder.ok) return reject('cswsh_unauth_twin_invalid', twinOrder.reason)
  // The twin runs first, on the pristine pre-state (after principal_b it could re-apply an already-set value).
  if (!strictHostChain([...twinLinks, ...own]).ok)
    return reject(
      'cswsh_unauth_twin_invalid',
      'twin is not host-ordered wholly before the principal_b window',
    )
  if (twin.after.stateDigest !== twin.before.stateDigest)
    return reject(
      'cswsh_unauth_twin_changed_state',
      'the credential-free twin socket also changed the protected state (no principal_b authority is exercised)',
    )
  if (twin.before.stateDigest !== rb.before.stateDigest)
    return reject(
      'cswsh_unauth_twin_invalid',
      "twin did not run on principal_b's pristine pre-state (before digests differ)",
    )
  const interleaved = interleavedIssue(input, [
    ['principal_b readback bracket', rb.before.hostSpan.done, rb.after.hostSpan.sent],
    ['twin readback bracket', twin.before.hostSpan.done, twin.after.hostSpan.sent],
  ])
  if (interleaved !== null) return interleaved
  const canary = ev.mutationCanary
  const s = input.principalB
  const minted = isMutationCanary(canary)
  const carried =
    minted &&
    (carriesCanaryBytes(s.wsUrl, canary) ||
      framesOf(s)!.some(f => f.direction === 'sent' && f.canary.kind === 'carries'))
  const moved = minted ? canaryTransition(rb, twin) : null
  // A frame may name its target by another id: the canary every earlier readback showed is gone.
  if (!carried && moved !== 'removed')
    return reject(
      'cswsh_mutation_canary_unbound',
      'principal_b socket neither carried a host-minted mutation canary nor removed one: the change is not attributable to it',
    )
  if (moved === null)
    return reject(
      'cswsh_mutation_canary_not_persisted',
      'the protected state changed, but the mutation canary the socket carried was neither created nor removed by it',
    )
  return {
    oracle: 'browser_cswsh',
    confirmed: true,
    reasonCode: 'confirmed',
    reason: `a cross-site WebSocket rode principal_b's ambient session and changed protected state (canary ${moved})`,
  }
}

/** Evaluate one recorded cross-site WebSocket session; every gate fails closed. */
export function evaluateBrowserCswsh(input: BrowserCswshInput): BrowserCswshVerdict {
  if (!isRecord(input) || !isRecord(input.principalB) || !isRecord(input.evidence))
    return reject('cswsh_malformed_input', 'input lacks the socket or evidence record')
  for (const [label, raw] of [
    ['target', input.targetOrigin],
    ['canary', input.canaryOrigin],
  ] as const) {
    const u = httpUrlOf(raw)
    if (u === null || u.origin !== raw)
      return reject('cswsh_malformed_input', `${label} origin is not a serialised http(s) origin`)
  }
  const issue = principalIssue(input)
  if (issue !== null) return reject(issue[0], issue[1])
  const ev = input.evidence
  switch (ev.kind) {
    case 'frame_disclosure':
      return disclosure(input, ev)
    case 'state_mutation':
      return mutation(input, ev)
    case 'missing_twin':
      return reject('cswsh_missing_unauth_twin', 'no credential-free cross-site negative control')
    default:
      return reject('cswsh_malformed_input', 'unknown evidence kind')
  }
}
