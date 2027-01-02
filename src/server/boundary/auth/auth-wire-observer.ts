/**
 * The ONE auth wire observer for every browser auth profile (interactive capture, headless refresh, form login):
 * request origins, main-frame navigations and documents, session-capture headers per origin, wire bearers, and
 * (capture only) the custody exchange record. The credential-header vocabulary filter and the CR/LF/NUL value
 * rejection run in exactly one place (`sanitizeCaptureHeaders`) for both `page.on('request')` and routed requests.
 *
 * Multi-origin apps (app. + api. siblings) send different auth headers per origin; flattening them into one
 * last-origin-wins map attaches the wrong credential to sibling origins. The header-map helpers below keep a
 * per-origin map (`observedHeadersByOrigin`) beside the legacy flat `observedHeaders` map, which is still written
 * for backward compatibility with single-map bundles.
 */
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import { CREDENTIAL_HEADERS, isSessionCaptureHeader } from '../../core/http/credential-headers.ts'
import type { LosslessHeaderList } from '../../core/http/header-planes.ts'
import type { PlaywrightStorageState } from '../custody/vault-types.ts'
import type { LabPublicHeader } from '../../../domain.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { requireCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { earliestJwtExpMs } from './auth-credential-codec.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import { mainFrameNavigationResponse } from './browser-session-auth-document.ts'
import type { BrowserDocumentResponse } from './browser-session-auth-document.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { createCustodyExchangeRecorder } from './observed-custody-manifest.ts'
import type { SettledExchanges } from './observed-custody-manifest.ts'
import { observeWireBearer, storageStateTokenCandidates } from './session-wire-truth.ts'
import { isLabPublicHeader } from './sign-in-write-surface.ts'

type HeaderMap = Record<string, string>
type HeadersByOrigin = Record<string, HeaderMap>

declare const originHeadersBrand: unique symbol
/** Session-capture headers seen on requests to one origin; a map flattened across origins is not one. */
export type OriginHeaders<O extends CanonicalOrigin = CanonicalOrigin> = Readonly<HeaderMap> & {
  readonly [originHeadersBrand]: O
}

/** `seen` plus the headers of one more request to `origin` (last value wins per name). */
const withOriginHeaders = <O extends CanonicalOrigin>(
  _origin: O,
  seen: OriginHeaders<O> | undefined,
  headers: HeaderMap,
): OriginHeaders<O> => ({ ...seen, ...headers }) as OriginHeaders<O>

/** The Playwright `Request` surface the observer reads (page events and routed requests alike). */
export interface AuthPwRequest {
  url(): string
  headers?(): Record<string, string>
  isNavigationRequest?(): boolean
  resourceType?(): string
}

export interface AuthWireObservation {
  /** Every http(s) request origin seen (scope-normalized). */
  readonly requestOrigins: ReadonlySet<string>
  /** In-scope session-capture headers per scope-normalized origin (last value wins per name). */
  readonly headersByOrigin: ReadonlyMap<CanonicalOrigin, OriginHeaders>
  /** In-scope wire `Authorization: Bearer` per request origin. */
  readonly wireBearers: ReadonlyMap<string, Readonly<HeaderMap>>
  /** Every wire bearer token seen on any origin (scrub material; scope never applies). */
  readonly interceptedBearers: ReadonlySet<string>
  readonly latestDocument: BrowserDocumentResponse | undefined
  /** Main-frame `framenavigated` count. */
  readonly navigationEpoch: number
}

export interface AuthWireObserver {
  attach(page: Pick<AuthBrowserPage, 'on' | 'mainFrame'>): void
  observeRouted(req: AuthPwRequest): void
  /** The gate refused a write the signed-in page sent (`sign-in-cdp-gate.ts`): its headers show how the page signs. */
  observeRefusedWrite(
    request: { readonly method: string; readonly url: string },
    headers: LosslessHeaderList,
  ): void
  snapshot(): AuthWireObservation
  /** The host is about to type a value: later answers may be answers to it (`SettledExchanges.sinceTyped`). */
  observeTyping(): void
  /** The browser dropped a request because the network changed (`SettledExchanges.sinceNetworkChange`). */
  observeNetworkChange(): void
  settleCustody(): Promise<SettledExchanges>
  /** The capture is over: its record is let go, and nothing more is kept. Origins and bearers are still noted. */
  endCustody(): void
}

/**
 * The single credential-header filter: session-capture vocabulary and the names this session's own sign-in proved
 * (lowercase), trimmed, non-empty, no CR/LF/NUL.
 */
function sanitizeCaptureHeaders(
  raw: Record<string, string> | undefined,
  provenHeaderNames: ReadonlySet<string>,
): HeaderMap {
  const out = new Map<string, string>()
  for (const [name, value] of Object.entries(raw ?? {})) {
    if (!isSessionCaptureHeader(name) && !provenHeaderNames.has(name.toLowerCase())) continue
    const trimmed = typeof value === 'string' ? value.trim() : ''
    if (!trimmed || /[\r\n\0]/.test(trimmed)) continue
    out.set(name.toLowerCase() === 'authorization' ? 'Authorization' : name, trimmed)
  }
  return Object.fromEntries(out)
}

function asAuthPwRequest(raw: unknown): AuthPwRequest | null {
  if (!raw || typeof raw !== 'object') return null
  return typeof (raw as { url?: unknown }).url === 'function' ? (raw as AuthPwRequest) : null
}

/**
 * Header capture scope is an explicit policy choice: `exactOriginHeadersOnly` (headless refresh) admits only the
 * policy's exact origins (scheme + host + non-default port, so a same-host IdP on another port or plaintext `http:`
 * beside an `https:` target never contributes); otherwise the policy's `isInScope` scope applies.
 */
export function createAuthWireObserver(p: {
  readonly policy: AuthOriginPolicy
  readonly exactOriginHeadersOnly: boolean
  readonly recordCustody: boolean
  readonly onNavigationOrigin: ((origin: string) => void) | undefined
  /** Lines every signed-out visitor sends (`domain/lab-gateway.ts`): never kept as this account's session. */
  readonly publicHeaders: readonly LabPublicHeader[]
  /** Lowercase names of the headers the persona's sign-in proved to be its session (`SignInHeaderCustody.minted`). */
  readonly provenHeaderNames: ReadonlySet<string>
}): AuthWireObserver {
  const { policy, onNavigationOrigin } = p
  const inCaptureScope = p.exactOriginHeadersOnly
    ? (origin: string) => policy.isExactAllowlisted(origin)
    : (origin: string) => policy.isInScope(origin)
  const requestOrigins = new Set<string>()
  const headersByOrigin = new Map<CanonicalOrigin, OriginHeaders>()
  const wireBearers = new Map<string, HeaderMap>()
  const interceptedBearers = new Set<string>()
  let custody = p.recordCustody ? createCustodyExchangeRecorder() : null
  let latestDocument: BrowserDocumentResponse | undefined
  let navigationEpoch = 0

  const observe = (req: AuthPwRequest): void => {
    const rawUrl = req.url()
    const sentTo = URL.parse(rawUrl)
    const sent = sanitizeCaptureHeaders(
      typeof req.headers === 'function' ? req.headers() : undefined,
      p.provenHeaderNames,
    )
    const headers = Object.fromEntries(
      Object.entries(sent).filter(
        line => sentTo === null || !isLabPublicHeader(p.publicHeaders, sentTo, line),
      ),
    )
    const bearer = observeWireBearer(wireBearers, rawUrl, headers, inCaptureScope)
    if (bearer) interceptedBearers.add(bearer)
    if (!URL.canParse(rawUrl)) return
    const reqUrl = new URL(rawUrl)
    if (reqUrl.protocol !== 'https:' && reqUrl.protocol !== 'http:') return
    const origin = normalizeScopeOrigin(reqUrl.origin)
    if (!origin) return
    requestOrigins.add(origin)
    // Record intermediate 302/308 document redirect hops (e.g. apex -> www. and app -> IdP -> callback)
    // that Chromium's `framenavigated` event skips because only the final committed document fires it.
    const isDocNav =
      (typeof req.isNavigationRequest === 'function' && req.isNavigationRequest()) ||
      (typeof req.resourceType === 'function' && req.resourceType() === 'document')
    if (isDocNav) onNavigationOrigin?.(origin)
    if (!Object.keys(headers).length || !inCaptureScope(origin)) return
    const sentOrigin = requireCanonicalOrigin(origin)
    const seen = headersByOrigin.get(sentOrigin)
    headersByOrigin.set(sentOrigin, withOriginHeaders(sentOrigin, seen, headers))
  }

  return {
    attach(page) {
      page.on?.('request', raw => {
        const req = asAuthPwRequest(raw)
        if (req) observe(req)
      })
      page.on?.('response', value => {
        custody?.onResponse(value)
        const document = mainFrameNavigationResponse(page, value)
        if (document) latestDocument = document
      })
      page.on?.('framenavigated', frame => {
        if (frame === page.mainFrame?.()) navigationEpoch += 1
      })
    },
    observeRouted: observe,
    observeRefusedWrite: (request, headers) => custody?.onRefused(request, headers),
    observeTyping: () => custody?.onTyped(),
    observeNetworkChange: () => custody?.onNetworkChange(),
    snapshot: () => ({
      requestOrigins,
      headersByOrigin,
      wireBearers,
      interceptedBearers,
      latestDocument,
      navigationEpoch,
    }),
    async settleCustody() {
      if (!custody)
        throw new Error(
          'settleCustody: this auth wire observer was created without custody recording.',
        )
      return await custody.settle()
    },
    endCustody: () => void (custody = null),
  }
}

function hasAuthorization(headers: HeaderMap | undefined): boolean {
  return Boolean(
    headers && Object.keys(headers).some(name => name.toLowerCase() === 'authorization'),
  )
}

/**
 * Capture-time header maps. `orderedOrigins` lists first-party app origins with `primaryOrigin` last
 * (it wins the flat map). The per-origin map is emitted only when 2+ origins observed headers, so a
 * single-origin capture keeps the exact legacy single-map bundle shape. The storage fallback reads only
 * `primaryOrigin`'s own storage: a sibling origin's token is never bound to it. It is a guess, so it never goes to an
 * origin of `provenOrigins` (those whose session headers a replay proved): a single map goes to every origin in it.
 */
export function buildObservedHeaderMaps(
  bucketsByOrigin: ReadonlyMap<string, Readonly<HeaderMap>>,
  orderedOrigins: readonly string[],
  primaryOrigin: string,
  storageState: PlaywrightStorageState,
  provenOrigins: ReadonlySet<string>,
): { observedHeaders: HeaderMap; observedHeadersByOrigin?: HeadersByOrigin } {
  const observedHeaders: HeaderMap = {}
  const byOrigin = new Map<string, HeaderMap>()
  for (const origin of orderedOrigins) {
    const bucket = bucketsByOrigin.get(origin)
    if (!bucket || !Object.keys(bucket).length) continue
    Object.assign(observedHeaders, bucket)
    byOrigin.set(origin, { ...bucket })
  }
  const multiOrigin = byOrigin.size >= 2
  const guessGoesTo = multiOrigin ? [primaryOrigin] : [primaryOrigin, ...byOrigin.keys()]
  if (
    !guessGoesTo.some(origin => provenOrigins.has(origin)) &&
    (!hasAuthorization(observedHeaders) ||
      (multiOrigin && !hasAuthorization(byOrigin.get(primaryOrigin))))
  ) {
    const jwt = storageStateTokenCandidates(storageState, origin => origin === primaryOrigin)[0]
      ?.value
    if (jwt) {
      if (!hasAuthorization(observedHeaders)) observedHeaders.Authorization = `Bearer ${jwt}`
      if (multiOrigin && !hasAuthorization(byOrigin.get(primaryOrigin))) {
        byOrigin.set(primaryOrigin, {
          ...(byOrigin.get(primaryOrigin) ?? {}),
          Authorization: `Bearer ${jwt}`,
        })
      }
    }
  }
  return {
    observedHeaders,
    ...(multiOrigin ? { observedHeadersByOrigin: Object.fromEntries(byOrigin) } : {}),
  }
}

/** A JWT bearer-class value whose `exp` claim is at or before `nowMs` (opaque / exp-less values are never "expired"). */
function isExpiredJwtValue(value: string, nowMs: number): boolean {
  const expMs = earliestJwtExpMs([value])
  return expMs !== null && expMs <= nowMs
}

/**
 * Drop prior headers that can no longer be wire truth before they shadow fresh material: bearer-class credential
 * headers whose JWT `exp <= nowMs`, and every prior anti-forgery replay header (a CSRF token is bound to the session
 * that minted it: one the refresh re-observed comes back from the fresh map under its fresh spelling; one it did not
 * re-observe is dropped). Header classes come from the shared credential-header vocabulary.
 */
function pruneStalePriorHeaders(prior: HeaderMap, nowMs: number): HeaderMap {
  const out = new Map<string, string>()
  for (const [name, value] of Object.entries(prior)) {
    const lower = name.toLowerCase()
    const bearerClass = lower !== 'cookie' && CREDENTIAL_HEADERS.has(lower)
    const antiForgery = !CREDENTIAL_HEADERS.has(lower) && isSessionCaptureHeader(lower)
    if (antiForgery || (bearerClass && isExpiredJwtValue(value, nowMs))) continue
    out.set(name, value)
  }
  return Object.fromEntries(out)
}

/**
 * Refresh-time merge: fresh headers win per origin over prior ones and prior per-origin buckets for
 * origins not re-observed are preserved (never dropped on refresh). A legacy single-map prior bundle
 * upgrades to a per-origin map only when the refresh observed an origin beside the target, seeding the target
 * origin from the prior flat map so it keeps its credential. Only the target's own fresh bearer keeps the storage
 * token out: a sibling origin's never stands in for it. Prior bearers expired at `nowMs` and prior CSRF headers
 * not re-observed are dropped first, so a dead wire bearer never shadows a fresh storage token
 * (`storageJwt` receives the pruned prior target headers).
 */
export function mergeRefreshObservedHeaders(params: {
  targetOrigin: CanonicalOrigin
  nowMs: number
  priorObservedHeaders?: HeaderMap | undefined
  priorObservedHeadersByOrigin?: HeadersByOrigin | undefined
  freshByOrigin: ReadonlyMap<CanonicalOrigin, OriginHeaders>
  storageJwt: (priorTargetHeaders: HeaderMap | undefined) => string | null
}): { observedHeaders: HeaderMap; observedHeadersByOrigin?: HeadersByOrigin } {
  const { freshByOrigin, targetOrigin } = params
  const freshTarget = freshByOrigin.get(targetOrigin)
  const freshSiblings = [...freshByOrigin].filter(([origin]) => origin !== targetOrigin)
  const priorFlat = params.priorObservedHeaders
    ? pruneStalePriorHeaders(params.priorObservedHeaders, params.nowMs)
    : undefined
  const prior = new Map<string, HeaderMap>()
  for (const [origin, headers] of Object.entries(params.priorObservedHeadersByOrigin ?? {})) {
    prior.set(origin, pruneStalePriorHeaders(headers, params.nowMs))
  }
  // The flat view of every origin: the target's own headers win.
  const observedHeaders: HeaderMap = Object.assign(
    { ...priorFlat },
    ...freshSiblings.map(([, headers]) => headers),
    freshTarget,
  )
  const hadPerOrigin = prior.size > 0
  const perOrigin = hadPerOrigin || freshSiblings.length > 0
  const byOrigin = new Map<string, HeaderMap>()
  if (perOrigin) {
    if (!hadPerOrigin && Object.keys(priorFlat ?? {}).length) {
      byOrigin.set(targetOrigin, { ...priorFlat })
    }
    for (const [origin, headers] of prior) byOrigin.set(origin, { ...headers })
    for (const [origin, headers] of freshByOrigin) {
      byOrigin.set(origin, { ...(byOrigin.get(origin) ?? {}), ...headers })
    }
  }
  if (!hasAuthorization(freshTarget)) {
    const jwt = params.storageJwt(prior.get(targetOrigin) ?? priorFlat)
    if (jwt) {
      observedHeaders.Authorization = `Bearer ${jwt}`
      if (perOrigin) {
        byOrigin.set(targetOrigin, {
          ...(byOrigin.get(targetOrigin) ?? {}),
          Authorization: `Bearer ${jwt}`,
        })
      }
    }
  }
  return {
    observedHeaders,
    ...(perOrigin && byOrigin.size
      ? { observedHeadersByOrigin: Object.fromEntries(byOrigin) }
      : {}),
  }
}
