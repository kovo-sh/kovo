/**
 * Network-intercept differential replay (`layer: verify`): `user.fetch(req)` re-sends a browser request a live page
 * captured (`page.waitForRequest`, `route.request()`, `response.request()`) as the replaying persona, the Fetch API
 * `fetch(request)` idiom over host custody.
 *
 *   await page.route('**\/api/**', r => (r.request().method() === 'POST' ? r.abort() : r.continue()))
 *   const [req] = await Promise.all([page.waitForRequest(r => r.method() === 'POST'), button.click({ noWaitAfter: true })])
 *   await kovo.diff({ control: () => owner.fetch(req), probe: () => outsider.fetch(req) })
 *
 * The script only ever holds the masked `KovoPageRequest` view; the host resolves it (by identity, never by its
 * script-visible fields) to the page's pre-redaction custody (`capturedLiveRequestOf`): the exact method, url, header
 * fields and body bytes Chromium sent (a multipart body re-framed under a fresh boundary, as every browser submit is).
 * Before the replaying persona's broker jar binds its own credentials and its own
 * anti-forgery token (`csrf: 'auto'`), the host strips every value that belonged to the capturing page's custody:
 * credential headers (`CREDENTIAL_HEADERS`, RFC credential names), hop-by-hop / framing and fetch-metadata headers,
 * wire-vault placeholders, cache validators, the capturing page's `Origin` / `Referer`, canonical anti-forgery headers,
 * any header carrying a custody secret, and every url-encoded anti-forgery form field (a canonical anti-forgery name,
 * or a run-attested token value). A custody secret anywhere else in the url or body cannot be removed losslessly, so
 * the replay fails closed. Every refusal is `sandbox_api_misuse` raised before any request is sent (0 wire hops): a
 * forged or copied object, a request another round captured, an origin outside the run's grant, or a body Chromium
 * never exposed losslessly.
 */
import { randomUUID } from 'node:crypto'
import type {
  CapturedLiveRequestCustody,
  ScopedLiveRequest,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { capturedLiveRequestOf } from '../../boundary/browser/scoped-browser-live-locator.ts'
import { BROWSER_PLACEHOLDER_MARKER } from '../../boundary/browser/scoped-browser-wire-vault.ts'
import { browserForwardedHeaders } from '../../boundary/browser/wire-tap-resource-types.ts'
import { attestedCsrfDigestOf } from '../../boundary/transport/broker-csrf-attestation.ts'
import { FORBIDDEN_CALLER_HEADERS } from '../../boundary/transport/request-admission-headers.ts'
import {
  ANTI_FORGERY_HEADER_NAMES,
  classifyAntiForgeryFormField,
} from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { multipartBoundaryOf } from '../../protocol/codecs/rest.ts'
import type { KovoPageRequest } from './prove-playwright-page-wrap.ts'
import { hostRecordOfRealmCopy } from './prove-realm-copy-identity.ts'
import { realmHeadersJoinedPairsOf } from './prove-realm-fetch-web.ts'
import { ProveSandboxApiMisuseError, type ProveHttpRequest } from './prove-sandbox-api.ts'

const REPLAY_USAGE =
  "const [req] = await Promise.all([page.waitForRequest(r => r.method() === 'POST'), " +
  'button.click({ noWaitAfter: true })]); await outsider.fetch(req, { headers?, csrf?, redirect? }) ' +
  '(req exactly as the page returned it, in the round that captured it)'

/**
 * The capturing page's own navigation context: Fetch forbidden request-header names Chromium set for THAT page (its
 * document url and origin). The host derives the replaying persona's own, so the victim page's url never rides.
 */
// @syntactic-regex: Fetch forbidden request-header names (wire syntax, no vocabulary)
const CAPTURING_PAGE_CONTEXT_HEADERS: ReadonlySet<string> = new Set(['origin', 'referer'])

/** `init` keys a replay takes: header overrides, the anti-forgery mode and the Fetch redirect mode. */
const REPLAY_INIT_KEYS: ReadonlySet<string> = new Set(['headers', 'csrf', 'redirect'])

const replayMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`user.fetch(request): ${problem}`, REPLAY_USAGE)

/** The round context a replay resolves in. */
export interface PageRequestReplayContext {
  /** The replaying round's id: only a request one of its own pages captured replays. */
  readonly roundId: string
  /** The run's granted origins (the replay's url origin must be one of them). */
  readonly allowedOrigins: readonly string[]
}

interface RegisteredPageRequest {
  readonly live: ScopedLiveRequest
  readonly roundId: string
}

/** Script-facing request view -> its live request and capturing round (weak: dropped with the view). */
const PAGE_REQUEST_HANDLES = new WeakMap<object, RegisteredPageRequest>()

/** Register the frozen script-facing `KovoPageRequest` view of `live`, captured by round `roundId`. */
export function registerPageRequestHandle(
  view: KovoPageRequest,
  live: ScopedLiveRequest,
  roundId: string,
): void {
  PAGE_REQUEST_HANDLES.set(view, { live, roundId })
}

/**
 * True when a `user.fetch` input is Request-shaped (an own `url` METHOD, never a getter read): it takes the replay path
 * and either resolves to a captured request or fails closed. A url string, `URL` or `{ url: string }` request object
 * keeps the ordinary `kovo.http` path.
 */
export function isPageRequestReplayInput(input: unknown): boolean {
  if (input === null || typeof input !== 'object') return false
  return typeof Object.getOwnPropertyDescriptor(input, 'url')?.value === 'function'
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** `init.headers` as `[name, value]` pairs: a record, `[name, value]` pairs or a realm `Headers`. */
function overrideHeadersOf(raw: unknown): readonly (readonly [string, string])[] {
  if (raw === undefined) return []
  const realm = realmHeadersJoinedPairsOf(raw)
  if (realm !== undefined) return realm
  const entries: readonly unknown[] = Array.isArray(raw)
    ? raw
    : isRecord(raw)
      ? Object.entries(raw)
      : []
  if (!Array.isArray(raw) && !isRecord(raw))
    throw replayMisuse('init.headers must be a record, [name, value] pairs or a Headers')
  return entries.map(pair => {
    const [name, value] = Array.isArray(pair) ? pair : []
    if (typeof name !== 'string' || !['string', 'number', 'boolean'].includes(typeof value))
      throw replayMisuse('init.headers values must be strings, numbers or booleans')
    return [name, String(value)] as const
  })
}

/** The custody of the request `input` names, or the fail-closed refusal (before any wire hop). */
function custodyOf(input: unknown, ctx: PageRequestReplayContext): CapturedLiveRequestCustody {
  const view = hostRecordOfRealmCopy(input) ?? input
  const handle =
    view !== null && typeof view === 'object' ? PAGE_REQUEST_HANDLES.get(view) : undefined
  if (handle === undefined)
    throw replayMisuse(
      'the request is not one a live page returned (a copied, spread or hand-built object never replays)',
    )
  if (handle.roundId !== ctx.roundId)
    throw replayMisuse('the request was captured in another round; capture it again in this round')
  const custody = capturedLiveRequestOf(handle.live)
  if (custody === null)
    throw replayMisuse(
      'the request has no host custody (a cross-site page never rides the broker); send user.fetch(url, init)',
    )
  const origin = URL.parse(custody.url)?.origin
  if (origin === undefined || !ctx.allowedOrigins.includes(origin))
    throw replayMisuse(
      `the request origin ${origin ?? 'null'} is outside the run's granted origins`,
    )
  return custody
}

/** Every custody secret value, and the subset the broker attested as anti-forgery tokens (`csrf:` registry labels). */
function secretValuesOf(custody: CapturedLiveRequestCustody) {
  const all = new Set<string>()
  const csrf = new Set<string>()
  for (const { value, placeholder } of custody.sourceSecrets) {
    if (value === '') continue
    all.add(value)
    if (attestedCsrfDigestOf(placeholder) !== null) csrf.add(value)
  }
  return { all: [...all], csrf }
}

const carriesAny = (text: string, values: readonly string[]): boolean =>
  text.includes(BROWSER_PLACEHOLDER_MARKER) || values.some(v => text.includes(v))

/** A url-encoded body's decoded fields (WHATWG `application/x-www-form-urlencoded` parsing: lenient, never throws). */
const formFieldsOf = (body: string): [string, string][] => [...new URLSearchParams(body)]

/**
 * A url-encoded body without its anti-forgery token fields (a canonical anti-forgery name, or a run-attested token
 * value under any name); every other field is kept byte for byte, in order.
 */
function stripFormCsrfFields(body: string, csrf: ReadonlySet<string>): string {
  return body
    .split('&')
    .filter(
      segment =>
        !formFieldsOf(segment).some(
          ([name, value]) =>
            csrf.has(value) || classifyAntiForgeryFormField(name, value) === 'canonical',
        ),
    )
    .join('&')
}

/**
 * RFC 2046 framing of a replayed `multipart/*` body: a user agent mints a fresh boundary for every submission, so each
 * replay does too (two arms = two independent submits, never one shared random token); every part's bytes stay exact.
 * `null`: no header-declared boundary (the body is sent verbatim).
 */
function reframedMultipart(contentType: string, bytes: Buffer) {
  const boundary = contentType.toLowerCase().startsWith('multipart/')
    ? multipartBoundaryOf(contentType, undefined)
    : null
  if (boundary === null) return null
  const fresh = `----KovoReplay${randomUUID().replaceAll('-', '')}`
  const framed = bytes.toString('latin1').split(`--${boundary}`).join(`--${fresh}`)
  // The `boundary` parameter value is the header's last occurrence (`multipart/form-data` may contain a short one).
  const at = contentType.lastIndexOf(boundary)
  return {
    contentType: contentType.slice(0, at) + fresh + contentType.slice(at + boundary.length),
    bytes: Buffer.from(framed, 'latin1'),
  }
}

/** The replay body carrier (and its re-framed `content-type`), anti-forgery fields removed; else fails closed. */
function replayBodyOf(
  custody: CapturedLiveRequestCustody,
  secrets: ReturnType<typeof secretValuesOf>,
): {
  readonly carrier: Pick<ProveHttpRequest, 'body' | 'bodyBase64'>
  readonly contentType?: string
} {
  const wire = custody.wireBody
  const contentType = headerCI(custody.rawHeaders, 'content-type')
  switch (wire.kind) {
    case 'none':
      return { carrier: {} }
    case 'unavailable':
      throw replayMisuse(
        'Chromium exposed no lossless body for this request (a streamed or file-backed upload); ' +
          'rebuild it with user.fetch(url, { multipart | body })',
      )
    case 'text': {
      const form = contentType.toLowerCase().includes('application/x-www-form-urlencoded')
      const text = form ? stripFormCsrfFields(wire.text, secrets.csrf) : wire.text
      // An encoded custody value hides in the raw text: a url-encoded body is also screened field by field, decoded.
      const decoded = form ? formFieldsOf(text).flat() : []
      if (carriesAny(text, secrets.all) || decoded.some(t => carriesAny(t, secrets.all)))
        throw custodyInBody()
      const framed = reframedMultipart(contentType, Buffer.from(text, 'utf8'))
      return framed === null
        ? { carrier: { body: text } }
        : { carrier: { body: framed.bytes.toString('utf8') }, contentType: framed.contentType }
    }
    case 'bytes': {
      if (carriesAny(wire.text, secrets.all)) throw custodyInBody()
      const framed = reframedMultipart(contentType, Buffer.from(wire.base64, 'base64'))
      return framed === null
        ? { carrier: { bodyBase64: wire.base64 } }
        : {
            carrier: { bodyBase64: framed.bytes.toString('base64') },
            contentType: framed.contentType,
          }
    }
    default:
      return wire satisfies never
  }
}

const custodyInBody = (): ProveSandboxApiMisuseError =>
  replayMisuse(
    "the captured body carries the capturing page's credential or anti-forgery value outside a url-encoded field; " +
      'rebuild it with user.fetch(url, { json | form | multipart }) so the replaying persona binds its own',
  )

/** The sanitized header fields of the replay, with the script's `init.headers` overrides applied verbatim. */
function replayHeadersOf(
  custody: CapturedLiveRequestCustody,
  secrets: ReturnType<typeof secretValuesOf>,
  overrides: readonly (readonly [string, string])[],
): Record<string, string> {
  const forwarded = browserForwardedHeaders(custody.rawHeaders, {
    assetHydration: false,
    principal: 'credentialless',
  })
  const headers = new Map<string, readonly [string, string]>()
  for (const [name, value] of Object.entries(forwarded)) {
    const lower = name.toLowerCase()
    if (FORBIDDEN_CALLER_HEADERS.test(lower) || CAPTURING_PAGE_CONTEXT_HEADERS.has(lower)) continue
    if (ANTI_FORGERY_HEADER_NAMES.includes(lower)) continue
    if (carriesAny(value, secrets.all)) continue
    headers.set(lower, [name, value])
  }
  for (const [name, value] of overrides) headers.set(name.toLowerCase(), [name, value])
  return Object.fromEntries(headers.values())
}

/**
 * Resolve `user.fetch(req, init)` over a captured page request into the brokered request the replaying persona sends
 * (see the module doc). `init` takes `headers` (verbatim overrides, e.g. a deliberate anti-forgery tamper), `csrf`
 * (`'omit'`: no anti-forgery token at all, the capturing page's included) and `redirect` (the caller's Fetch mode).
 */
export function resolvePageRequestReplay(
  input: unknown,
  init: unknown,
  ctx: PageRequestReplayContext,
): ProveHttpRequest {
  if (init !== undefined && !isRecord(init)) throw replayMisuse('init must be an options object')
  const unknownKeys = Object.keys(init ?? {}).filter(k => !REPLAY_INIT_KEYS.has(k))
  if (unknownKeys.length > 0)
    throw replayMisuse(
      `init.${unknownKeys.join(', init.')} is not a replay option: a captured request replays its own method, url ` +
        'and body (send user.fetch(url, init) to build a different request)',
    )
  const csrf = init?.['csrf']
  if (csrf !== undefined && csrf !== 'auto' && csrf !== 'omit')
    throw replayMisuse("init.csrf must be 'auto' or 'omit'")
  const custody = custodyOf(input, ctx)
  const secrets = secretValuesOf(custody)
  if (carriesAny(custody.url, secrets.all))
    throw replayMisuse(
      "the request url carries the capturing page's credential or anti-forgery value",
    )
  const { carrier, contentType } = replayBodyOf(custody, secrets)
  const reframed: readonly (readonly [string, string])[] =
    contentType === undefined ? [] : [['content-type', contentType]]
  return {
    url: custody.url,
    method: custody.method,
    headers: replayHeadersOf(custody, secrets, [
      ...reframed,
      ...overrideHeadersOf(init?.['headers']),
    ]),
    ...carrier,
    ...(csrf === 'omit' ? { csrf } : {}),
  }
}
