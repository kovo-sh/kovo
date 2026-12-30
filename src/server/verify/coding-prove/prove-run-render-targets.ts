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
  /** The traced, round and run pages `viewer` itself already loaded 2xx: what a clean twin renders while the write waits. */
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
 * Whether this answer ended the session its request carried: `Clear-Site-Data`, or a deletion of the authenticating
 * cookie (any sent cookie when the host attested none) it did not set again. An error answer clears a dead session.
 */
function endsSession(e: WireRead, authCookie: string | null): boolean {
  if (e.status !== null && e.status >= 400) return false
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
  return (
    sessionEndWireOf(
      e.responseHeaders,
      [...deleted].some(n => !fresh.has(n)),
    ) !== null
  )
}

/** Every URL a GET of the run ended a session on: opening it again would sign the viewer out. */
function sessionEndUrlsOf(
  facts: readonly Readonly<HostExchangeFact>[],
  round: readonly RecordedProveExchange[],
): ReadonlySet<string> {
  const ended = new Set<string>()
  for (const f of facts)
    if (isGet(f) && endsSession(f, f.credentialPlacement?.authenticatingCookieName?.trim() || null))
      ended.add(urlOf(f))
  // A round read the log holds too is judged there, by its attested cookie name.
  const logged = new Set(facts.map(f => f.exchangeId))
  for (const e of round)
    if (isGet(e) && !logged.has(e.exchangeId) && endsSession(e, null)) ended.add(urlOf(e))
  return ended
}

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
  const ended = sessionEndUrlsOf(facts, round)
  const traced = log === undefined ? [] : tracedUrlsOf(log, operationKeyOf(write))
  const read = round.filter(e => isGet(e) && decodedRequestOf(e).isReadOperation).map(urlOf)
  const { named, guessed } = createdUrlsOf(write)
  const loaded = facts.filter(f => f.actor === viewer && isHtmlPage(f)).map(urlOf)
  const open = (urls: readonly string[]) => [...new Set(urls)].filter(u => !ended.has(u))
  const urls = open([...traced, ...read, ...named, ...guessed, ...loaded])
  const known = new Set([...traced, ...read, ...named, ...loaded])
  const ofRound = new Set([...read, ...named, ...guessed])
  const ownLoads = new Set([
    ...loaded,
    ...round.filter(e => e.actorPersona === viewer && isGet(e) && isHttp2xx(e.status)).map(urlOf),
  ])
  return {
    urls,
    twinUrls: open([...traced, ...read, ...loaded]).filter(u => ownLoads.has(u)),
    standInUrls: open([...traced, ...read]).filter(u => ownLoads.has(u)),
    guessedUrls: guessed.filter(u => !known.has(u)),
    fromRunLog: urls.filter(u => !ofRound.has(u)).length,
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
      case 'probe_only': {
        const { url, attestation, documentLoad } = c.probe
        if (guessed.has(url) && !isHttp2xx(documentLoad.status)) return []
        return readWithoutNonce(attestation, documentLoad.status) ? [] : [url]
      }
      case 'inconclusive':
      case 'not_visited':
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
