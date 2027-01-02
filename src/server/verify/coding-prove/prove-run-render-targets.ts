/**
 * Which pages a render sweep opens after a planting write, and what its silent renders may say (`layer: verify`).
 *
 * Targets are read from the whole run, not the proof round alone: pages where the tracer saw an earlier send of the same
 * operation land (for a JSON answer, the page whose script fetched it), the round's own reads, the document the write created, then every other HTML page the viewer loaded.
 * They are navigation targets only, never evidence: the sweep renders each again in the round's own state universe, so a
 * page first read on another lab fork proves nothing here. No count limits the list; the round deadline ends the sweep.
 */
import { cookieCodec } from '../../boundary/auth/auth-credential-codec.ts'
import { headerCI, hasMediaType, type HeaderBag } from '../../core/http/header-read.ts'
import { setCookieLines } from '../../core/http/html-wire-codec.ts'
import { sessionEndWireOf } from '../../core/http/session-end-wire.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { assertNever } from '../../run-status.ts'
import { slugSafeParentCollectionOf } from './choreography/path-parent.ts'
import type { RenderSweepCandidate, SweptRender } from './prove-browser-render-sweep.ts'
import { plantingWriteOf } from './prove-browser-exec-judged-class.ts'
import { probeNonceReflectionOf } from './prove-browser-exec-reason-facts.ts'
import { markupTraceOf } from './prove-markup-trace.ts'
import { createdLocationDocument } from './prove-redirect-create.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import { attestedBare } from './prove-prior-run-custody.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf, isHttp2xx } from './prove-request-targets.ts'
import type { BrowserAttestationRecord, RoundState } from './prove-round-state.ts'

/** The planting write: about to leave (only its operation is known), or recorded with its answer. */
export type RenderPlanWrite =
  | { readonly kind: 'sending'; readonly operationKey: string }
  | { readonly kind: 'landed'; readonly exchange: RecordedProveExchange }

export interface RunRenderPlan {
  /** Traced landings, round reads, the write's created document and parent collection, then the viewer's other pages. */
  readonly urls: readonly string[]
  /**
   * The traced, round and run pages `viewer` itself already loaded 2xx: what a clean twin renders while the write waits.
   * The credential-free visitor also gets the round pages read on a login the host may still void (`voidSessionGaps`),
   * and the traced ones beside them: whether one is public shows only on the visitor's own render. A round page any user
   * loaded without a credential on the wire (an app that signs in by a request header) is the visitor's own load too.
   */
  readonly twinUrls: readonly string[]
  /**
   * The `twinUrls` whose twin may also stand in for another record of the same page template: the traced and round ones.
   * A page the run merely loaded may show an earlier round's payload, so its twin speaks for its own URL alone.
   */
  readonly standInUrls: readonly string[]
  /** The parent collection when nothing but the write's path names it: it may not exist, so its 404 says nothing. */
  readonly guessedUrls: readonly string[]
  /** How many of `urls` only the run's log names. */
  readonly fromRunLog: number
  /** The `urls` named only because the viewer loaded them at some point of the run: the least likely to show the write. */
  readonly loadedOnlyUrls: readonly string[]
  /** Pages left out because a GET of them ended a session: never opened, so the sweep reports them unread. */
  readonly sessionEndUrls: readonly string[]
}

type WireRead = Pick<HostExchangeFact, 'origin' | 'pathAndQuery' | 'status'> & {
  readonly requestHeaders: HeaderBag | null
  readonly responseHeaders: HeaderBag
}

// Appended, not resolved: as a relative reference, a leading `//` would name another host.
const urlOf = (e: Pick<WireRead, 'origin' | 'pathAndQuery'>): string =>
  new URL(`${e.origin}${e.pathAndQuery}`).href

const isGet = (e: { readonly method: string }): boolean => e.method.toUpperCase() === 'GET'

/**
 * What an answer says of the session its request carried. `cleared_on_redirect`: a sign-out and a login page's bounce of
 * a dead cookie look the same on the wire, so only the page's other answers tell them apart (`sessionEndUrlsOf`).
 */
type SessionEndReading =
  | { readonly kind: 'kept' }
  | { readonly kind: 'ended' }
  | { readonly kind: 'cleared_on_redirect'; readonly cookies: readonly string[] }

/**
 * Whether this answer ended the session its request carried: `Clear-Site-Data`, or a deletion of the authenticating
 * cookie (any sent cookie when the host attested none) it did not set again. An error answer clears a dead session.
 */
function sessionEndReadingOf(e: WireRead, authCookie: string | null): SessionEndReading {
  if (e.status !== null && e.status >= 400) return { kind: 'kept' }
  const lines = setCookieLines(headerCI(e.responseHeaders, 'set-cookie'))
  const sent = new Set(
    lines.length === 0
      ? []
      : authCookie !== null
        ? [authCookie.toLowerCase()]
        : cookieCodec
            .parseCookieHeader(headerCI(e.requestHeaders ?? {}, 'cookie'), e.origin)
            .map(c => c.name.toLowerCase()),
  )
  const deleted = new Set<string>()
  const fresh = new Set<string>()
  for (const line of lines) {
    const cookie = cookieCodec.parseSetCookie(line, new URL(urlOf(e)))
    if (cookie === null || !sent.has(cookie.name.toLowerCase())) continue
    ;(cookie.expired || cookie.value === '' ? deleted : fresh).add(cookie.name.toLowerCase())
  }
  const cookies = [...deleted].filter(n => !fresh.has(n))
  const end = sessionEndWireOf(e.responseHeaders, cookies.length > 0)
  if (end === null) return { kind: 'kept' }
  const redirected = e.status !== null && e.status >= 300
  return end.kind === 'auth_cookie_deleted' && redirected
    ? { kind: 'cleared_on_redirect', cookies }
    : { kind: 'ended' }
}

const attestedCookieOf = (f: Readonly<HostExchangeFact>): string | null =>
  f.credentialPlacement?.authenticatingCookieName?.trim() || null

/** Whether the request carried one of `cookies` (lower-cased names), by its header or the broker's own custody of it. */
function carriedCookie(f: Readonly<HostExchangeFact>, cookies: readonly string[]): boolean {
  const names = [
    attestedCookieOf(f) ?? '',
    ...cookieCodec
      .parseCookieHeader(headerCI(f.requestHeaders ?? {}, 'cookie'), f.origin)
      .map(c => c.name),
    ...(f.wireAuthCustody?.wireCredentialAtoms ?? []).flatMap(a =>
      a.carrier === 'cookie' ? [a.name] : [],
    ),
  ]
  return names.some(n => cookies.includes(n.toLowerCase()))
}

/**
 * Every URL a GET of the run ended a session on: opening it again would sign `viewer` out. A redirect that cleared a
 * cookie counts unless the page also served `viewer` 2xx on that same cookie and kept it: a page that serves a live
 * session is no sign-out, so the redirect was the bounce of a dead one.
 */
function sessionEndUrlsOf(
  facts: readonly Readonly<HostExchangeFact>[],
  round: readonly RecordedProveExchange[],
  viewer: string,
): ReadonlySet<string> {
  const ended = new Set<string>()
  const redirected: { readonly url: string; readonly cookies: readonly string[] }[] = []
  const note = (e: WireRead, authCookie: string | null): void => {
    const reading = sessionEndReadingOf(e, authCookie)
    switch (reading.kind) {
      case 'kept':
        return
      case 'ended':
        return void ended.add(urlOf(e))
      case 'cleared_on_redirect':
        return void redirected.push({ url: urlOf(e), cookies: reading.cookies })
      default:
        assertNever(reading, 'SessionEndReading')
    }
  }
  for (const f of facts) if (isGet(f)) note(f, attestedCookieOf(f))
  // A round read the log holds too is judged there, by its attested cookie name.
  const logged = new Set(facts.map(f => f.exchangeId))
  for (const e of round) if (isGet(e) && !logged.has(e.exchangeId)) note(e, null)
  if (redirected.length === 0) return ended
  // A 2xx answer that cleared the cookie already put its URL in `ended`, which no load takes back.
  const served = Map.groupBy(
    facts.filter(f => loadedBy(f, viewer) && isHtmlPage(f)),
    urlOf,
  )
  for (const { url, cookies } of redirected)
    if (!served.get(url)?.some(f => carriedCookie(f, cookies))) ended.add(url)
  return ended
}

/** `viewer` sent this hop. The fact log names no actor for a hop that rode no persona: that is the anonymous viewer's. */
const loadedBy = (f: Readonly<HostExchangeFact>, viewer: string): boolean =>
  canonicalPersonaId(viewer) === ANONYMOUS_PERSONA
    ? f.actor === null || canonicalPersonaId(f.actor) === ANONYMOUS_PERSONA
    : f.actor === viewer

const isHtmlPage = (f: Readonly<HostExchangeFact>): boolean =>
  isGet(f) &&
  f.status !== null &&
  isHttp2xx(f.status) &&
  f.operation.isReadOperation &&
  hasMediaType(f.responseHeaders, 'text/html')

/** The same-origin page a script's data read names as its `Referer` (`null`: none sent, or another origin's). */
function refererPageOf(read: Readonly<HostExchangeFact>): string | null {
  const referer = headerCI(read.requestHeaders ?? {}, 'referer')
  if (!URL.canParse(referer)) return null
  const page = new URL(referer)
  page.hash = ''
  return page.origin === new URL(read.origin).origin ? page.href : null
}

/**
 * Every page an earlier send of the write's operation was traced to, whoever read it. A landing in a JSON answer names
 * the page that fetched it (its `Referer`), only when the run saw that URL answer as an HTML page.
 */
function tracedUrlsOf(log: HostFactLog, operationKey: string): string[] {
  const sinks = markupTraceOf(log)
    .sinks()
    .filter(s => s.writeOp === operationKey)
  if (sinks.length === 0) return []
  const pages = new Set(log.orderedExchanges().filter(isHtmlPage).map(urlOf))
  return sinks.flatMap(({ sinkExchangeId }) => {
    const read = log.getExchange(sinkExchangeId)
    if (read === undefined) return []
    if (isHtmlPage(read)) return [urlOf(read)]
    const host = refererPageOf(read)
    return host !== null && pages.has(host) ? [host] : []
  })
}

/** The document the write's custodied created `Location` names, and its parent collection, both on the write's origin. */
function createdUrlsOf(write: RenderPlanWrite): {
  readonly named: readonly string[]
  readonly guessed: readonly string[]
} {
  switch (write.kind) {
    case 'sending':
      return { named: [], guessed: [] }
    case 'landed': {
      const { exchange } = write
      const on = (path: string): string => new URL(path, exchange.origin).href
      const created = createdLocationDocument(exchange)
      const parent = slugSafeParentCollectionOf(exchange.path)
      const query = new URLSearchParams(created?.location.query).toString()
      const path = created?.location.path.map(encodeURIComponent).join('/')
      return {
        named: path === undefined ? [] : [on(`/${path}${query === '' ? '' : `?${query}`}`)],
        guessed: parent === null ? [] : [on(parent)],
      }
    }
    default:
      return assertNever(write, 'RenderPlanWrite')
  }
}

const operationKeyOf = (write: RenderPlanWrite): string =>
  write.kind === 'sending' ? write.operationKey : decodedRequestOf(write.exchange).operationKey

/** The pages one viewer renders for one write, in the order a deadline should cut them. */
export function runRenderTargetsOf(input: {
  readonly log: HostFactLog | undefined
  readonly round: readonly RecordedProveExchange[]
  readonly write: RenderPlanWrite
  readonly viewer: string
}): RunRenderPlan {
  const { log, round, write, viewer } = input
  const facts = log?.orderedExchanges() ?? []
  const ended = sessionEndUrlsOf(facts, round, viewer)
  const traced = log === undefined ? [] : tracedUrlsOf(log, operationKeyOf(write))
  const reads = round.filter(e => isGet(e) && decodedRequestOf(e).isReadOperation)
  const read = reads.map(urlOf)
  const isVisitor = canonicalPersonaId(viewer) === ANONYMOUS_PERSONA
  const voidable = reads.filter(e => isVisitor && e.sessionLogin !== undefined).map(urlOf)
  const bare = reads.flatMap(e => {
    const fact = isVisitor ? log?.getExchange(e.exchangeId) : undefined
    return fact && isHtmlPage(fact) && attestedBare(fact.wireAuthCustody) ? [urlOf(e)] : []
  })
  const { named, guessed } = createdUrlsOf(write)
  const loaded = facts.filter(f => loadedBy(f, viewer) && isHtmlPage(f)).map(urlOf)
  const open = (urls: readonly string[]) => [...new Set(urls)].filter(u => !ended.has(u))
  const all = new Set([...traced, ...read, ...named, ...guessed, ...loaded])
  const urls = open([...all])
  const likely = new Set([...traced, ...read, ...named, ...guessed])
  const known = new Set([...traced, ...read, ...named, ...loaded])
  const ofRound = new Set([...read, ...named, ...guessed])
  const ownLoads = new Set([
    ...loaded,
    ...bare,
    ...round.filter(e => e.actorPersona === viewer && isGet(e) && isHttp2xx(e.status)).map(urlOf),
    ...(voidable.length > 0 ? [...traced, ...voidable] : []),
  ])
  return {
    urls,
    twinUrls: open([...traced, ...read, ...loaded]).filter(u => ownLoads.has(u)),
    standInUrls: open([...traced, ...read]).filter(u => ownLoads.has(u)),
    guessedUrls: guessed.filter(u => !known.has(u)),
    fromRunLog: urls.filter(u => !ofRound.has(u)).length,
    loadedOnlyUrls: urls.filter(u => !likely.has(u)),
    sessionEndUrls: [...all].filter(u => ended.has(u)),
  }
}

/**
 * The silent page a round is judged on (`null`: none): one whose live markup holds the nonce, else one that shows it at
 * all, else the first. A page that never showed the input must not speak for one that rendered it.
 */
export function silentCandidateOf<C extends { readonly probe: SweptRender }>(
  paired: readonly C[],
): C | null {
  return (
    paired.find(c => c.probe.attestation.renderedMarkupCarriesNonce) ??
    paired.find(c => c.probe.attestation.nonceDom?.kind === 'found') ??
    paired[0] ??
    null
  )
}

type RenderedCandidate = Extract<RenderSweepCandidate, { readonly probe: SweptRender }>

/**
 * The pages a round is judged on: every one that executed (those paired with a pre-write twin first), else the most
 * telling paired silent one, else a page that refused its viewer, so the round names that answer.
 */
export function sweptProbeCandidates(
  all: readonly RenderSweepCandidate[],
): readonly RenderedCandidate[] {
  const paired = all.filter(c => c.kind === 'paired')
  const executed = [...paired, ...all.filter(c => c.kind === 'probe_only')].filter(
    c => c.probe.attestation.callbackCount > 0,
  )
  if (executed.length > 0) return executed
  const silent = silentCandidateOf(paired) ?? all.find(c => c.kind === 'probe_unserved')
  return silent === undefined ? [] : [silent]
}

type PageReading = Pick<
  BrowserAttestationRecord,
  'documentLoad' | 'hydration' | 'renderedMarkupCarriesNonce' | 'renderedMarkupTruncated'
>

/** The page was served, settled, and read whole without the nonce in its live markup. */
const readWithoutNonce = (page: PageReading, status: number | undefined): boolean =>
  status !== undefined &&
  isHttp2xx(status) &&
  page.hydration?.kind === 'quiesced' &&
  probeNonceReflectionOf(page) === 'absent'

/** Every page of a sweep that cannot back "the input never reached live markup" (`guessed` ones only when they were served). */
export function unreadSweptPagesOf(
  candidates: readonly RenderSweepCandidate[],
  guessed: ReadonlySet<string>,
): readonly string[] {
  const unread = candidates.flatMap(c => {
    switch (c.kind) {
      case 'paired':
      case 'probe_only':
      case 'probe_unserved': {
        const { url, attestation, documentLoad } = c.probe
        if (guessed.has(url) && !isHttp2xx(documentLoad.status)) return []
        return readWithoutNonce(attestation, documentLoad.status) ? [] : [url]
      }
      case 'inconclusive':
      case 'not_visited':
      case 'session_end':
      case 'failed_manual_navigation':
        return guessed.has(c.url) ? [] : [c.url]
      default:
        return assertNever(c, 'RenderSweepCandidate')
    }
  })
  return [...new Set(unread)]
}

/** The traced pages of a script-supplied probe's planting write that no visit of the round read without the nonce after it. */
export function unreadTracedPagesOf(
  state: RoundState,
  probe: BrowserAttestationRecord,
  sweep:
    | { readonly kind: 'bound'; readonly log: HostFactLog | undefined }
    | { readonly kind: 'unavailable' },
): readonly string[] {
  if (sweep.kind === 'unavailable' || sweep.log === undefined) return []
  const mint = state.browserExecNonces.find(m => m.nonce === probe.attestationNonce)
  const planting = mint === undefined ? null : plantingWriteOf(state, probe, mint)
  if (planting?.kind !== 'resolved' || planting.write === undefined) return []
  const { write } = planting
  const writeIndex = state.exchanges.indexOf(write)
  const read = new Set(
    [...state.browserAttestations, probe].flatMap(v =>
      v.attestationNonce === probe.attestationNonce &&
      v.priorExchangeCount > writeIndex &&
      v.documentLoad &&
      readWithoutNonce(v, v.documentLoad.status)
        ? [v.documentLoad.finalUrl]
        : [],
    ),
  )
  const traced = tracedUrlsOf(sweep.log, decodedRequestOf(write).operationKey)
  return [...new Set(traced)].filter(url => !read.has(url))
}
