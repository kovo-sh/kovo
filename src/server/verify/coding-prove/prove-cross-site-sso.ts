/**
 * Cross-site SSO 3A/3B kernel input assembly (`layer: verify`): projects host-sealed Mode 2 Chromium pages and
 * recorded round exchanges onto `SsoCredentialLeakInput` (3A) and `SsoLoginCsrfInput` (3B) and judges them through
 * the untouched kernel oracle `evaluateBrowserSso`.
 *
 * - 3A (`sso_credential_leak`): callback receipts come strictly from host-witnessed isolated-world `postMessage`
 *   events sent by a foreign origin, or sealed CDP cross-site redirects / foreign-initiated navigations (including
 *   form_post and redirect `#fragment` parameters) landing on the virtual cross-site origin — never a self-origin
 *   navigation or script-forged message. Each receipt carries its host-attested sender origin; the kernel (and the
 *   bearer broker registration) admits only callbacks the relying party itself delivered. Anonymous baseline +
 *   redemption come from recorded anonymous round exchanges, as do the later read a redemption's minted credential opens
 *   and that read's own artifact-free baseline (`disclosuresOf`).
 * - 3B (`sso_login_csrf`): pairs a caller-minted relying-party callback URL (from an authenticated page or
 *   authenticated round exchange `Location`) with an unauthenticated owner context's bracketed readbacks and a
 *   disjoint unauthenticated negative-control context replaying a tampered callback of the same endpoint.
 */
import {
  requestCookiePairs,
  ssoCallbackFromRelyingParty,
  type ControlPreCallback,
  type PreCallbackCookieCustody,
  type RedemptionDisclosure,
  type SsoCallbackReceipt,
  type SsoCredentialLeakInput,
  type SsoExchange,
  type SsoLoginCsrfInput,
} from '../../kernel/oracles/browser-sso.ts'
import { losslessBodyText } from '../../kernel/support/browser-stack-custody.ts'
import { carriesCanaryBytes } from '../../kernel/support/canary-bytes.ts'
import type { CrossSiteOriginPageSession } from '../../boundary/browser/cross-site-browser-session.ts'
import type {
  CrossSiteHostSpan,
  CrossSiteRecordedHeaders,
  CrossSiteWireExchange,
} from '../../core/ports/browser-witness.ts'
import type { ProofNavigatedTarget } from '../../core/ports/kovo-scan-runtime-proof.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { callbackMessagesOf } from './cross-site-callback-messages.ts'
import { unseenSinceOf, witnessedExchangesOf } from './cross-site-wire-log.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { CrossSiteKernelJudge } from './prove-cross-site-round-records.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  callbackCitationOf,
  citableMinterOf,
  type CallbackMinter,
} from './prove-cross-site-sso-citation.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'
import type { DecidingRequest } from './settlement-result.ts'
import type { KernelWitnessRelay } from '../inline/kernel-witness-relay.ts'
import { evaluateBrowserSso } from '../../kernel/index.ts'

/** Floor aligned with `browser-sso.ts`'s `strongCanary` (16 chars) so short tokens never fan out candidate loops. */
const MIN_ARTIFACT_CHARS = 16

/** Reference to one Mode 2 cross-site page opened during the round. */
export interface SsoPageRef {
  readonly origin: string
  readonly targetOrigin: string
  readonly session: CrossSiteOriginPageSession
}

/** The host's relayed SSO kernel judgement (never synthesized outside the kernel). */
export type CrossSiteSsoJudgement = KernelWitnessRelay & {
  readonly oracle: 'browser_sso'
  readonly vulnClass: 'sso_credential_leak' | 'sso_login_csrf' | null
  readonly reasonCode: string
  readonly reason: string
}

export interface SsoJudgedOutcome {
  readonly judgement: CrossSiteSsoJudgement
  readonly path: string | null
  readonly exchangeIds: readonly string[]
  /** The request the finding names: a cited exchange, or the one Chromium sent. */
  readonly deciding: Extract<
    DecidingRequest,
    { readonly decidingExchangeId: string } | { readonly navigatedTarget: ProofNavigatedTarget }
  >
  /** The 3A attempts refused for their baseline alone, in judging order (`[]`: 3B, or one baseline leaked the canary). */
  readonly refusedBaselines: readonly LeakAttempt[]
}
/** One judged 3A input, and its recorded exchanges: baseline, redemption, then the follow-up's baseline and the follow-up. */
export type LeakAttempt = Pick<SsoJudgedOutcome, 'path' | 'exchangeIds'> & {
  readonly input: SsoCredentialLeakInput
}

const judgementOf = (v: ReturnType<typeof evaluateBrowserSso>): CrossSiteSsoJudgement => ({
  ...{ oracle: v.oracle, vulnClass: v.vulnClass, reasonCode: v.reasonCode, reason: v.reason },
  ...(v.confirmed ? { confirmed: v.confirmed, witness: v } : { confirmed: v.confirmed }),
})

/**
 * Every candidate is kept: the extracted text is already bounded by the registered byte ceilings of its source
 * (`CROSS_SITE_POST_MESSAGE_MAX_BYTES`, the sealed wire entity ceilings), so no count cap can silently drop the real
 * authorization artifact behind earlier strings.
 */
function addCandidate(out: Set<string>, raw: string): void {
  const trimmed = raw.trim()
  if (trimmed.length >= MIN_ARTIFACT_CHARS) out.add(trimmed)
}

/** Explicit-stack walk (heap proportional to the bounded input, never native stack): no depth ceiling drops a leaf. */
function collectJsonStrings(root: unknown, out: Set<string>): void {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const value = stack.pop()
    if (typeof value === 'string') addCandidate(out, value)
    else if (Array.isArray(value)) stack.push(...value)
    else if (typeof value === 'object' && value !== null) stack.push(...Object.values(value))
  }
}

function collectUrlArtifacts(url: URL, out: Set<string>): void {
  for (const [, v] of url.searchParams) addCandidate(out, v)
  if (url.hash.length > 1) {
    const rawHash = url.hash.slice(1)
    if (rawHash.includes('=')) {
      for (const [, v] of new URLSearchParams(rawHash)) addCandidate(out, v)
    } else {
      addCandidate(out, rawHash)
    }
  }
}

function collectStructuredText(text: string, out: Set<string>): void {
  const trimmed = text.trim()
  if (trimmed.length === 0) return
  if (!/\s/.test(trimmed)) addCandidate(out, trimmed)
  if (trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.startsWith('"')) {
    // Lossless decode: a repeated key contributes both readings as candidates (each one is re-judged by the kernel).
    const wire = parseWireJsonText(trimmed)
    if (wire.kind === 'unique') return void collectJsonStrings(wire.value, out)
    if (wire.kind === 'duplicate_key') {
      collectJsonStrings(wire.firstWins, out)
      return void collectJsonStrings(wire.lastWins, out)
    }
    // Not valid JSON; continue to URL / form parameter parsing.
  }
  const parsedUrl = URL.parse(trimmed)
  if (parsedUrl !== null && (parsedUrl.protocol === 'http:' || parsedUrl.protocol === 'https:')) {
    collectUrlArtifacts(parsedUrl, out)
    return
  }
  if (trimmed.includes('=')) {
    const query = trimmed.startsWith('#') || trimmed.startsWith('?') ? trimmed.slice(1) : trimmed
    for (const [, v] of new URLSearchParams(query)) addCandidate(out, v)
  }
}

function headerValuesCI(headers: CrossSiteRecordedHeaders, name: string): readonly string[] {
  if (headers.kind !== 'lossless') return []
  const want = name.toLowerCase()
  return headers.lines.filter(l => l.name.trim().toLowerCase() === want).map(l => l.value.trim())
}

/**
 * The one host-added header that never leaves the record short of a credential: the broker's local-lab trace id
 * (`applyLabTraceIdHeader`; a caller can never set it, so it is always host-minted correlation, never custody).
 */
const HOST_TRACE_ID_HEADER = 'x-kovo-trace-id'

/**
 * The wire request planes of one recorded exchange. The round records the script's request view; the broker may add
 * headers (jar `Cookie`, `Origin` / `Referer`, an anti-forgery header) and bind a CSRF token into the body, reporting
 * them via `wireRequest`. The header plane is lossless only when the broker attested the hop, bound no token, and added
 * nothing beyond its non-credential trace id and `Origin` / `Referer` lines whose transmitted value it attested exactly
 * once; those lines join the record, so the kernel reads the request the target received. The entity is lossless only
 * when no token was (or may have been) bound. Anything else is sealed `truncated`, so the closed-world 3A credential
 * gate fails closed.
 */
function recordedRequestPlaneOf(
  ex: Pick<RecordedProveExchange, 'requestHeaders' | 'wireRequest'>,
): {
  readonly headers: CrossSiteRecordedHeaders
  readonly entity: boolean
} {
  const wire = ex.wireRequest
  const tokenFree = wire?.csrf === 'not_bound' || wire?.csrf === 'bind_no_token'
  if (wire === undefined || !tokenFree) return { headers: { kind: 'truncated' }, entity: false }
  const lines = Object.entries(ex.requestHeaders).map(([name, value]) => ({ name, value }))
  for (const added of wire.hostAddedHeaders) {
    const name = added.toLowerCase()
    if (name === HOST_TRACE_ID_HEADER) continue
    // Only `origin` / `referer` are representable as attested lines: any other host-added name finds none here.
    const [line, ...repeated] = (wire.hostAddedOriginLines ?? []).filter(l => l.name === name)
    if (line === undefined || repeated.length > 0) {
      return { headers: { kind: 'truncated' }, entity: true }
    }
    lines.push({ name: line.name, value: line.value })
  }
  return { headers: { kind: 'lossless', lines }, entity: true }
}

function proveExchangeToSso(
  ex: RecordedProveExchange,
  spanOf: (ex: RecordedProveExchange) => CrossSiteHostSpan | null,
): SsoExchange | null {
  const span = spanOf(ex)
  if (span === null) return null
  const plane = recordedRequestPlaneOf(ex)
  const respLines = Object.entries(ex.responseHeaders).map(([name, value]) => ({ name, value }))
  const reqMedia =
    Object.entries(ex.requestHeaders).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? ''
  const respMedia =
    Object.entries(ex.responseHeaders).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? ''
  const respLossless = !carriesBodyTruncatedMark(ex.responseHeaders)
  return {
    method: ex.method,
    url: new URL(ex.pathAndQuery, ex.origin).href,
    requestHeaders: plane.headers,
    requestEntity: plane.entity
      ? { kind: 'lossless', mediaType: reqMedia, text: ex.requestBody ?? '' }
      : { kind: 'truncated' },
    status: ex.status,
    responseHeaders: { kind: 'lossless', lines: respLines },
    responseEntity: respLossless
      ? { kind: 'lossless', mediaType: respMedia, text: ex.responseBody }
      : { kind: 'truncated' },
    hostSpan: span,
  }
}

function wireExchangeToSso(ex: CrossSiteWireExchange): SsoExchange {
  return {
    method: ex.method,
    url: ex.url,
    requestHeaders: ex.requestHeaders,
    requestEntity: ex.requestEntity,
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseEntity: ex.responseEntity,
    hostSpan: ex.hostSpan,
  }
}

/** The round's host-minted owner canaries plus every authenticated persona's seed markers (plaintext stays host-side). */
export function hostCanariesOf(core: ProveHostCore, state: RoundState): readonly string[] {
  const out = new Set<string>()
  for (const c of state.canaries) {
    if (c.kind === 'victimCanary' || c.kind === 'mutationCanary') out.add(c.plaintext)
  }
  for (const p of core.personaMap.values()) {
    if (!p.authenticated) continue
    for (const marker of p.seedMarkers ?? []) out.add(marker)
  }
  return [...out]
}

/**
 * The redirect that caused `dest`: `hop`, the hop just before it in its own chain, when that hop is a sealed 3xx of a
 * foreign origin whose `Location` resolves to `dest` on `receiverOrigin`. Yields the resolved `Location` and the hop's
 * origin (the callback's sender). A self-origin hop (a page route that redirects) authored its own query: never a callback.
 */
function foreignRedirectLocationOf(
  hop: CrossSiteWireExchange | undefined,
  receiverOrigin: string,
  dest: URL,
): { readonly location: URL; readonly senderOrigin: string } | null {
  if (hop === undefined || !hop.sealed || hop.status < 300 || hop.status >= 400) return null
  const hopUrl = URL.parse(hop.url)
  if (hopUrl === null || hopUrl.origin === receiverOrigin) return null
  for (const rawLoc of headerValuesCI(hop.responseHeaders, 'location')) {
    const location = URL.parse(rawLoc, hopUrl.href)
    if (location?.origin === receiverOrigin && location.pathname === dest.pathname)
      return { location, senderOrigin: hopUrl.origin }
  }
  return null
}

function collect3ACallbackReceipts(pages: readonly SsoPageRef[]): readonly SsoCallbackReceipt[] {
  const receipts: SsoCallbackReceipt[] = []
  const push = (
    isTrusted: boolean,
    receiverOrigin: string,
    senderOrigin: string,
    artifacts: ReadonlySet<string>,
    atMs: number,
  ): void => {
    for (const artifact of artifacts) {
      receipts.push({
        world: 'isolated',
        isTrusted,
        receiverOrigin,
        senderOrigin,
        artifact,
        hostSpan: { sent: atMs, done: atMs },
      })
    }
  }
  for (const page of pages) {
    for (const { msg, receiverOrigin } of callbackMessagesOf(page)) {
      // A payload the host never read carries no artifact; the settlement names it (`unreadCallbacksOf`).
      if (msg.data.kind !== 'text') continue
      const { text } = msg.data
      const artifacts = new Set<string>()
      collectStructuredText(text, artifacts)
      if (artifacts.size === 0 && text.trim().length >= MIN_ARTIFACT_CHARS) {
        artifacts.add(text.trim())
      }
      push(msg.isTrusted, receiverOrigin, msg.origin, artifacts, msg.receivedAt)
    }

    const lastHopOf = new Map<string, CrossSiteWireExchange>()
    for (const entry of witnessedExchangesOf(page.session.wireLog())) {
      const ex = entry.exchange
      const priorHop = lastHopOf.get(entry.requestId)
      lastHopOf.set(entry.requestId, ex)
      if (!ex.sealed) continue
      const exUrl = URL.parse(ex.url)
      if (exUrl === null || exUrl.origin !== page.origin) continue

      const artifacts = new Set<string>()
      let senderOrigin: string
      if (entry.redirectFollowUp) {
        const hop = foreignRedirectLocationOf(priorHop, page.origin, exUrl)
        if (hop === null) continue
        senderOrigin = hop.senderOrigin
        collectUrlArtifacts(hop.location, artifacts)
        collectUrlArtifacts(exUrl, artifacts)
      } else {
        if (ex.initiatorOrigin === '' || ex.initiatorOrigin === page.origin) continue
        senderOrigin = ex.initiatorOrigin
        collectUrlArtifacts(exUrl, artifacts)
      }
      if (ex.requestEntity.kind === 'lossless' && ex.requestEntity.text.length > 0) {
        collectStructuredText(ex.requestEntity.text, artifacts)
      }
      push(true, page.origin, senderOrigin, artifacts, ex.hostSpan.sent)
    }
  }
  return receipts
}

/**
 * The host-witnessed artifacts of every trusted 3A callback receipt the relying party itself delivered (an
 * isolated-world `postMessage` sent by the target origin, a sealed target-origin redirect / navigation `#fragment` /
 * query / form_post parameter landing on the cross-site origin): the exact candidate set the 3A judge can confirm,
 * never a script-forged (`isTrusted: false`), self-origin, opaque-origin (`"null"`) or foreign-sender message.
 */
export function trustedCrossSiteCallbackArtifacts(
  pages: readonly SsoPageRef[],
): ReadonlySet<string> {
  const out = new Set<string>()
  for (const page of pages) {
    for (const r of collect3ACallbackReceipts([page])) {
      if (r.isTrusted && ssoCallbackFromRelyingParty(r, page.targetOrigin)) out.add(r.artifact)
    }
  }
  return out
}

function exchangeCarriesArtifact(ex: SsoExchange, artifact: string): boolean {
  if (ex.url.includes(artifact) || ex.url.includes(encodeURIComponent(artifact))) return true
  if (ex.requestEntity.kind === 'lossless') {
    const body = ex.requestEntity.text
    if (body.includes(artifact) || body.includes(encodeURIComponent(artifact))) return true
  }
  if (ex.requestHeaders.kind === 'lossless') {
    if (ex.requestHeaders.lines.some(l => l.value.includes(artifact))) return true
  }
  return false
}

interface AnonymousPair {
  readonly recorded: RecordedProveExchange
  readonly sso: SsoExchange
  readonly url: URL | null
}

/** One way a redemption may have disclosed the private data, and the further exchanges it cites. */
interface DisclosureCandidate {
  readonly disclosure: RedemptionDisclosure
  readonly exchangeIds: readonly string[]
}

/**
 * The redemption's own answer, then every later anonymous read of an address that was also read between the artifact-free
 * redemption `baseline` and the callback receipt (the kernel binds the credential, the identity and the order).
 */
function disclosuresOf(
  anonPairs: readonly AnonymousPair[],
  [baseline, receipt, redeem]: readonly [SsoExchange, SsoCallbackReceipt, SsoExchange],
): readonly DisclosureCandidate[] {
  const followUps = anonPairs.filter(a => a.sso.hostSpan.sent > redeem.hostSpan.done)
  const derived = followUps.flatMap(followUp =>
    anonPairs
      .filter(
        b =>
          b.sso.hostSpan.sent > baseline.hostSpan.done &&
          b.sso.hostSpan.done < receipt.hostSpan.sent &&
          b.sso.method === followUp.sso.method &&
          b.sso.url === followUp.sso.url,
      )
      .map(base => ({
        disclosure: {
          kind: 'derived_credential' as const,
          followUpRead: followUp.sso,
          baselineRead: base.sso,
        },
        exchangeIds: [base.recorded.exchangeId, followUp.recorded.exchangeId],
      })),
  )
  return [{ disclosure: { kind: 'direct' }, exchangeIds: [] }, ...derived]
}

/** The cited kernel rejection, naming every distinct reject code the round's judged candidates drew (judging order). */
function rejectionOf(
  cited: SsoJudgedOutcome | null,
  codes: ReadonlySet<string>,
): SsoJudgedOutcome | null {
  if (cited === null || codes.size < 2) return cited
  const { judgement } = cited
  const reason = `${judgement.reason} (kernelRejectCodes=[${[...codes].join(', ')}])`
  return { ...cited, judgement: { ...judgement, reason } }
}

/** Judge SSO 3A (`sso_credential_leak`) from recorded round facts through `evaluateBrowserSso`. */
export function judgeCrossSiteSso3A(
  core: ProveHostCore,
  state: RoundState,
  pages: readonly SsoPageRef[],
  spanOf: (ex: RecordedProveExchange) => CrossSiteHostSpan | null,
  judge: CrossSiteKernelJudge,
): SsoJudgedOutcome | null {
  const receipts = collect3ACallbackReceipts(pages)
  const anonPairs = state.exchanges
    .filter(e => e.actorPersona === ANONYMOUS_PERSONA)
    .flatMap((recorded): readonly AnonymousPair[] => {
      const sso = proveExchangeToSso(recorded, spanOf)
      return sso === null ? [] : [{ recorded, sso, url: URL.parse(sso.url) }]
    })
  if (receipts.length === 0 || anonPairs.length === 0) return null

  const canaries = hostCanariesOf(core, state)
  const canaryCandidates = canaries.length > 0 ? canaries : ['']
  // The kernel's leak refusal vetoes a sibling confirmation, so a vetoed round cites the veto itself.
  let leakVeto: SsoJudgedOutcome | null = null
  let firstRejection: SsoJudgedOutcome | null = null
  const rejectCodes = new Set<string>()
  const refusedBaselines: LeakAttempt[] = []
  const judgedReceipts = new Set<string>()

  for (const receipt of receipts) {
    const beforeReceipt = anonPairs.filter(a => a.sso.hostSpan.done < receipt.hostSpan.sent)
    const afterReceipt = anonPairs.filter(a => a.sso.hostSpan.sent > receipt.hostSpan.done)
    // The kernel reads a receipt's time only against these exchanges, and each count names one exact set of them: a
    // repeated callback with the same key can only repeat its verdicts.
    const { artifact, isTrusted, receiverOrigin, senderOrigin } = receipt
    const window = [beforeReceipt.length, afterReceipt.length]
    const key = JSON.stringify([artifact, isTrusted, receiverOrigin, senderOrigin, ...window])
    if (judgedReceipts.has(key)) continue
    judgedReceipts.add(key)
    const carrying = afterReceipt.filter(a => exchangeCarriesArtifact(a.sso, receipt.artifact))
    const redeemList = carrying.length > 0 ? carrying : afterReceipt
    nextRedemption: for (const redeem of redeemList) {
      const redeemUrl = redeem.url
      const sameEndpoint = beforeReceipt.filter(
        ({ url, sso }) =>
          url !== null &&
          redeemUrl !== null &&
          url.origin === redeemUrl.origin &&
          url.pathname === redeemUrl.pathname &&
          sso.method === redeem.sso.method,
      )
      const baseList = sameEndpoint.length > 0 ? sameEndpoint : beforeReceipt
      for (const canary of canaryCandidates) {
        // One anonymous read of the endpoint already disclosing the canary vetoes every sibling control: the artifact
        // adds nothing a credential-free caller could not read, whichever baseline the kernel is handed.
        let confirmed: SsoJudgedOutcome | null = null
        let leaked = false
        for (const baseline of baseList) {
          const arms = [baseline.sso, receipt, redeem.sso] as const
          for (const { disclosure, exchangeIds } of disclosuresOf(anonPairs, arms)) {
            const input: SsoCredentialLeakInput = {
              vulnClass: 'sso_credential_leak',
              rpOrigin: core.targetOrigin,
              victimPrivateCanary: canary,
              callbackReceipt: receipt,
              baselineAnonymousRead: baseline.sso,
              anonymousRedemption: redeem.sso,
              disclosure,
            }
            const v = judge(() => evaluateBrowserSso(input))
            const outcome: SsoJudgedOutcome = {
              judgement: judgementOf(v),
              path: redeemUrl?.pathname ?? null,
              exchangeIds: [
                baseline.recorded.exchangeId,
                redeem.recorded.exchangeId,
                ...exchangeIds,
              ],
              deciding: { decidingExchangeId: redeem.recorded.exchangeId },
              refusedBaselines: [],
            }
            if (v.reasonCode === 'sso_baseline_invalid')
              refusedBaselines.push({ ...outcome, input })
            if (v.reasonCode === 'sso_baseline_leaks_canary') {
              leaked = true
              leakVeto ??= outcome
            }
            if (outcome.judgement.confirmed) {
              confirmed ??= outcome
              if (disclosure.kind === 'derived_credential')
                core.onCounter?.('coding_prove.browser_sso.derived_credential_confirmed')
              continue
            }
            rejectCodes.add(v.reasonCode)
            firstRejection ??= outcome
            // On the direct arm these are decided by the receipt and this redemption alone: no baseline, canary or later
            // read changes them. On a derived arm the kernel also returns `unbound` for that one follow-up read.
            if (
              disclosure.kind === 'direct' &&
              (v.reasonCode === 'sso_redemption_unbound' ||
                v.reasonCode === 'sso_callback_untrusted')
            )
              continue nextRedemption
          }
        }
        if (confirmed !== null && !leaked) return confirmed
      }
    }
  }
  const cited = rejectionOf(leakVeto ?? firstRejection, rejectCodes)
  return cited === null || leakVeto !== null ? cited : { ...cited, refusedBaselines }
}

/**
 * The relying-party cookies the context held before `callback`: what `pre` presented, and how many `Set-Cookie` lines
 * landed after `pre` was sent and before the callback was (an answer still in flight when `pre` left counts; the readback's
 * own does not, since the kernel requires every later cookie to have been presented by it). A request that may have gone
 * unseen before the callback, or one whose URL or raw response lines are unknown, makes the custody `truncated`. A hole
 * that opened after it (a frame of the signed-in page) can hide no earlier cookie.
 */
function preCallbackCookieCustodyOf(
  session: CrossSiteOriginPageSession,
  rpOrigin: string,
  pre: CrossSiteWireExchange,
  callback: CrossSiteWireExchange,
): PreCallbackCookieCustody {
  const log = session.wireLog()
  const tested = requestCookiePairs(wireExchangeToSso(pre))
  if (tested === null || !(unseenSinceOf(log) > callback.hostSpan.sent))
    return { kind: 'truncated' }
  let between = 0
  for (const { exchange: ex } of log.exchanges) {
    const parsed = URL.parse(ex.url)
    if (parsed === null) return { kind: 'truncated' }
    if (parsed.origin !== rpOrigin || ex.hostSpan.sent >= callback.hostSpan.sent) continue
    if (ex.responseHeaders.kind !== 'lossless') return { kind: 'truncated' }
    if (ex.hostSpan.sent === pre.hostSpan.sent && ex.url === pre.url) continue
    // `NaN` (never finished) counts as still in flight.
    if (ex.hostSpan.done <= pre.hostSpan.sent) continue
    between += headerValuesCI(ex.responseHeaders, 'set-cookie').length
  }
  return {
    kind: 'lossless',
    preReadbackTestedPairs: tested,
    betweenPreAndCallbackSetCookieLines: between,
  }
}

/**
 * What the control context may cite from before its tampered callback: its own readback of `url`, which vouches for the
 * cookies that readback presented, and `none`, under which the kernel accepts only a post readback whose every cookie the
 * tampered callback minted. That holds whatever the context held earlier, so an unprovable pre-callback custody does not
 * void it. A readback that already showed a canary, or whose body is unreadable, is contrary evidence: never left out.
 */
function controlPreCallbacksOf(
  session: CrossSiteOriginPageSession,
  rpOrigin: string,
  url: string,
  callback: CrossSiteWireExchange,
  canaries: readonly string[],
): readonly ControlPreCallback[] {
  const pres = witnessedExchangesOf(session.wireLog())
    .map(e => e.exchange)
    .filter(
      ex =>
        ex.sealed &&
        ex.method === 'GET' &&
        ex.url === url &&
        ex.hostSpan.done < callback.hostSpan.sent,
    )
  const pre = pres.at(-1)
  if (pre === undefined) return [{ kind: 'none' }]
  const tested: ControlPreCallback = {
    kind: 'tested',
    preReadback: wireExchangeToSso(pre),
    preCallbackSetCookies: preCallbackCookieCustodyOf(session, rpOrigin, pre, callback),
  }
  const withheld = pres.every(ex => {
    const text = losslessBodyText(wireExchangeToSso(ex).responseEntity)
    return text !== null && !canaries.some(c => carriesCanaryBytes(text, c))
  })
  return withheld ? [tested, { kind: 'none' }] : [tested]
}

interface AttackerCallbackCandidate {
  readonly browserContextId: string
  readonly callbackUrl: string
  /** `location`: a `Location` answer named the URL; `visited`: the context only requested it. */
  readonly minted: 'location' | 'visited'
  readonly minter: CallbackMinter
}

function collectAttackerCallbacks(
  { targetOrigin }: Pick<ProveHostCore, 'targetOrigin'>,
  state: Pick<RoundState, 'exchanges' | 'session'>,
  pages: readonly SsoPageRef[],
): readonly AttackerCallbackCandidate[] {
  const out: AttackerCallbackCandidate[] = []
  const seen = new Set<string>()
  const push = (
    browserContextId: string,
    rawUrl: string,
    base: string,
    minted: AttackerCallbackCandidate['minted'],
    minter: CallbackMinter,
  ): void => {
    const resolved = URL.parse(rawUrl, base)
    if (resolved === null || resolved.origin !== targetOrigin) return
    const key = `${browserContextId}\0${minted}\0${resolved.href}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ browserContextId, callbackUrl: resolved.href, minted, minter })
  }
  for (const page of pages) {
    if (!page.session.authenticated) continue
    const minter: CallbackMinter = { kind: 'page', persona: page.session.persona }
    for (const entry of witnessedExchangesOf(page.session.wireLog())) {
      const ex = entry.exchange
      for (const loc of headerValuesCI(ex.responseHeaders, 'location')) {
        push(page.session.browserContextId, loc, ex.url, 'location', minter)
      }
      push(page.session.browserContextId, ex.url, targetOrigin, 'visited', minter)
    }
  }
  for (const ex of state.exchanges) {
    if (ex.actorPersona === ANONYMOUS_PERSONA) continue
    const ctxId = `ctx_attacker_${ex.actorPersona}_${state.session}`
    const base = new URL(ex.pathAndQuery, ex.origin).href
    // The folded header record carries one `Location`: read it only when custody attests exactly one untruncated line.
    const custody = ex.headerCustody
    if (custody === undefined || custody.headerTruncated || custody.locationCount !== 1) continue
    const loc = Object.entries(ex.responseHeaders).find(
      ([k]) => k.toLowerCase() === 'location',
    )?.[1]
    if (loc !== undefined) {
      push(ctxId, loc.trim(), base, 'location', { kind: 'exchange', exchangeId: ex.exchangeId })
    }
  }
  return out
}

/**
 * Whether an unauthenticated page of the round requested a relying-party URL an authenticated context of it minted: the
 * callback request {@link judgeCrossSiteSso3B} judges. Only a `Location` answer mints one here: a URL two pages merely
 * both visited is no callback.
 */
export function replaysMintedCallback(
  state: Pick<RoundState, 'exchanges' | 'session'>,
  pages: readonly SsoPageRef[],
): boolean {
  return pages.some(page => {
    if (page.session.authenticated) return false
    const minted = collectAttackerCallbacks(page, state, pages).filter(c => c.minted === 'location')
    const urls = new Set(minted.map(c => c.callbackUrl))
    return witnessedExchangesOf(page.session.wireLog()).some(e => urls.has(e.exchange.url))
  })
}

/** Judge SSO 3B (`sso_login_csrf`) from recorded round facts through `evaluateBrowserSso`. */
export function judgeCrossSiteSso3B(
  core: ProveHostCore,
  state: RoundState,
  pages: readonly SsoPageRef[],
  judge: CrossSiteKernelJudge,
): SsoJudgedOutcome | null {
  const unauthPages = pages.filter(p => !p.session.authenticated)
  const attackerCallbacks = collectAttackerCallbacks(core, state, pages)
  if (unauthPages.length === 0 || attackerCallbacks.length === 0) return null

  const canaries = hostCanariesOf(core, state)
  const canaryCandidates = canaries.length > 0 ? canaries : ['']
  let firstRejection: SsoJudgedOutcome | null = null
  const rejectCodes = new Set<string>()

  for (const ownerPage of unauthPages) {
    const ownerExchanges = witnessedExchangesOf(ownerPage.session.wireLog()).map(e => e.exchange)
    const rpGets = ownerExchanges.filter(
      ex => ex.sealed && ex.method === 'GET' && URL.parse(ex.url)?.origin === core.targetOrigin,
    )
    const cbCandidates = ownerExchanges.filter(
      ex =>
        ex.sealed &&
        URL.parse(ex.url)?.origin === core.targetOrigin &&
        attackerCallbacks.some(a => a.callbackUrl === ex.url),
    )

    for (const cb of cbCandidates) {
      const attacker = citableMinterOf(attackerCallbacks.filter(a => a.callbackUrl === cb.url))
      if (attacker === undefined) continue
      const cbUrl = URL.parse(cb.url)
      const preCandidates = rpGets.filter(ex => ex.hostSpan.done < cb.hostSpan.sent)
      const postCandidates = rpGets.filter(ex => ex.hostSpan.sent > cb.hostSpan.done)

      for (const pre of preCandidates) {
        const matchingPosts = postCandidates.filter(p => p.url === pre.url)
        for (const post of matchingPosts) {
          const controls: Array<SsoLoginCsrfInput['invalidCallbackControl']> = []
          for (const ctlPage of unauthPages) {
            if (ctlPage.session.browserContextId === ownerPage.session.browserContextId) continue
            const ctlExchanges = witnessedExchangesOf(ctlPage.session.wireLog()).map(
              e => e.exchange,
            )
            const ctlCb = ctlExchanges.find(ex => {
              if (!ex.sealed) return false
              const u = URL.parse(ex.url)
              return (
                u !== null &&
                cbUrl !== null &&
                u.origin === cbUrl.origin &&
                u.pathname === cbUrl.pathname &&
                ex.url !== cb.url
              )
            })
            if (ctlCb === undefined) continue
            const ctlPosts = ctlExchanges.filter(
              ex =>
                ex.sealed &&
                ex.method === 'GET' &&
                ex.url === pre.url &&
                ex.hostSpan.sent > ctlCb.hostSpan.done,
            )
            const ctlPres = controlPreCallbacksOf(
              ctlPage.session,
              core.targetOrigin,
              pre.url,
              ctlCb,
              canaries,
            )
            for (const ctlPost of ctlPosts) {
              for (const preCallback of ctlPres) {
                controls.push({
                  browserContextId: ctlPage.session.browserContextId,
                  preCallback,
                  callbackNavigation: wireExchangeToSso(ctlCb),
                  postReadback: wireExchangeToSso(ctlPost),
                })
              }
            }
          }
          const controlList = controls.length > 0 ? controls : [null]
          const preCookies = preCallbackCookieCustodyOf(
            ownerPage.session,
            core.targetOrigin,
            pre,
            cb,
          )
          for (const control of controlList) {
            for (const canary of canaryCandidates) {
              const input: SsoLoginCsrfInput = {
                vulnClass: 'sso_login_csrf',
                rpOrigin: core.targetOrigin,
                attackerAccountCanary: canary,
                attackerContext: {
                  browserContextId: attacker.browserContextId,
                  callbackUrl: attacker.callbackUrl,
                },
                victimContext: {
                  browserContextId: ownerPage.session.browserContextId,
                  preCallbackSetCookies: preCookies,
                  rpDispatchedInputs: ownerPage.session.dispatchedInputs(),
                  preReadback: wireExchangeToSso(pre),
                  callbackNavigation: wireExchangeToSso(cb),
                  postReadback: wireExchangeToSso(post),
                },
                invalidCallbackControl: control,
              }
              const v = judge(() => evaluateBrowserSso(input))
              const outcome: SsoJudgedOutcome = {
                judgement: judgementOf(v),
                refusedBaselines: [],
                path: cbUrl?.pathname ?? null,
                ...callbackCitationOf(attacker.minter, state.exchanges, canary, ownerPage, cb),
              }
              if (outcome.judgement.confirmed) return outcome
              rejectCodes.add(v.reasonCode)
              firstRejection ??= outcome
            }
          }
        }
      }
    }
  }
  return rejectionOf(firstRejection, rejectCodes)
}
