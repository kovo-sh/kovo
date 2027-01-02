/**
 * Live page -> round exchange ledger bridge (`layer: verify`): the {@link LiveRoundTap} a proof / explore round hands
 * every `user.newPage()` lease it opens. The lease's hops ride the round's OWN broker jar (`scopeRef`: the round
 * session's broker handle, the very jar its `kovo.http` hops ride), so a page's `Set-Cookie` rotation is the round's
 * and a `kovo.http` rotation is re-mirrored into the page; every operation-bearing page hop (never a static
 * resource or asset hydration) is committed through the SAME `commitRoundExchange` a `kovo.http` hop uses: one `seq`,
 * one exchange id (the run recorder's), canary attribution, and host order ticks on the round's one causal axis (sent
 * when the hop was admitted to the broker, done when its response landed, before Chromium was fulfilled).
 *
 * An image or media a route produced is committed in an explore round only: a proof round's evidence never holds one.
 *
 * Every answered hop is committed losslessly, in the forms a `kovo.http` hop is: a repeated query key keeps each ordered
 * pair in `pathAndQuery` (the kernel view reads it whenever the single-value `query` record cannot carry every pair), and
 * a body that is not UTF-8 text (a binary upload) keeps its exact bytes in `wireRequestBody` beside a content digest as
 * its `requestBody`, which the kernels read as unread. A hop the broker never answered (`onUnrecorded`), or one the host
 * refused at its pre-send point, has no row: it is told to its `kovo.diff` phase, which judges it by its cause.
 *
 * A hop may have planted a sink nonce its row does not show as text, so its request bytes are read for one: a binary body
 * or a repeated query key (`beforeSend`), one the broker never answered, and a passive static resource. Any
 * that may carry a nonce is a breach on the round's nonce ledger, with its page and send time: one that may have delivered
 * the nonce withholds a stored `browser_exec` verdict. A page socket's frames have their own custody
 * (`prove-page-ws-frame-custody.ts`).
 *
 * `kovo.diff` jar forks: a page opened in a `control` / `probe` phase rides the broker's fork of the round jar
 * (`jarFork`: `sessionGroupRole` + `forkFromRound`), cloned from the round jar on first use, so its `Set-Cookie` rotations
 * reach neither a sibling phase nor the round; every other page rides the round jar itself.
 *
 * `kovo.diff` phases: the lease runs `commit` / `beforeSend` in the async context that opened the page, so a committed
 * hop is recorded on the phase that owns the page (with its Chromium redirect link) for two-tier attribution
 * (`prove-diff.ts`). Hook 1 (`beforeSend`): the first state-changing hop a `kovo.diff` probe phase claims
 * (`claimDiffProbeHop`, shared with the dispatcher's script hops) IS the round's probe (a browser hop carries no script
 * role field: its phase is its role), so the staged slots bind and the round's host-brokered pre-probe arms
 * (`runPreProbeSpine`, e.g. a tenancy delete's same-object anonymous control and the canary-less tenancy write's
 * CONTROL_FIRST arms, exactly as a `kovo.http` probe hop) are sent on the credential-free
 * `control` jar strictly before the hop's send tick: `beforeRead < anon < probe` on the round's one causal axis. Every
 * unsafe page hop first warms that `control` jar (`acquireSurfaceCsrfPreWindow`, the very warm-up a `kovo.http` hop
 * runs), so an anonymous arm presents the anonymous principal's own anti-forgery pair, never the prober's.
 *
 * Pre-write twins: a page write of any phase that carries the round's `browserExecNonce` plants it exactly as a
 * `user.fetch` write does, so the viewers' clean twins render (`captureTwinsBeforePausedPageWrite`) while it is held
 * back, on the round's own origin admission. {@link pausedWriteSweepOf} bounds that wait.
 */
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { OriginQuiesceError } from '../../boundary/transport/origin-quiesce-barrier.ts'
import { noAnswerError } from './prove-transport-error.ts'
import type {
  LiveExposedSocketFrame,
  LiveRoundHop,
  LiveRoundJarAssignment,
  LiveRoundJarFork,
  LiveRoundPendingHop,
  LiveRoundTap,
  LiveUnansweredHop,
  LiveUncommittedHop,
  LiveUnsentHop,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { requestSurfaceOf } from '../../boundary/browser/wire-tap-resource-types.ts'
import { isTopLevelDocumentExchange } from '../../boundary/browser/browser-session-hydration.ts'
import { assertNever } from '../../run-status.ts'
import { roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  pageHopDialOf,
  recordForkScope,
  type HopDial,
  type HopDialSource,
} from './prove-fork-universe.ts'
import { UNREAD_FORK_SESSION } from './prove-fork-round-ledger.ts'
import { admitPageHop } from './prove-live-page-write-seal.ts'
import { sessionFieldsOf, voidSessionGaps } from './prove-session-gap.ts'
import { assertNoLivePrincipalWrite } from './prove-live-principal-seal.ts'
import { acquireSurfaceCsrfPreWindow } from './choreography/csrf-surface-custody.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { pageWsFrameRecorder } from './prove-page-ws-frame-custody.ts'
import { queryPairsOf } from './prove-exchange-views.ts'
import {
  extractHandles,
  nonceHandlesIn,
  settlePageReleases,
  tryParseJson,
  type NonceBreach,
  type NonceBreachSender,
} from './prove-handle-subst.ts'
import {
  exchangeCredentialFingerprintOf,
  personaInfoOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  claimDiffProbeHop,
  diffArmJarForkRole,
  noteDiffArmUnrecordedPageHop,
  recordDiffArmPageHop,
  type UnrecordedPageHop,
} from './prove-diff.ts'
import { hostPreProbeLanes, recordedTargetOf } from './prove-host-dispatch.ts'
import {
  captureTwinsBeforePausedPageWrite,
  roundRenderSweepOf,
  type BrowserExecRenderSweep,
} from './prove-browser-exec-settlement.ts'
import { PAUSED_PAGE_WRITE_CAPTURE_MS } from '../../core/budgets/run-safety-budgets-witness.ts'
import { commitRoundExchange, onRoundJarRotated } from './prove-round-exchange-ledger.ts'
import { nextHostTick } from './prove-host-order.ts'
import { runPreProbeSpine } from './choreography/pre-probe-spine.ts'
import { bracketDbRowPreWindow } from './prove-db-row-bracket.ts'
import { isReadOperationRequest } from './prove-request-targets.ts'
import { UNPLANTED_HOP } from './prove-quiet-window.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import { keptPageRequestOf, scrubMints } from './prove-mint-scrub.ts'
import { parseStructuredProveResponse } from './prove-sandbox-api.ts'
import { bodyTruncatedMark } from './prove-web-response.ts'
import type { ProveWireBody } from './prove-http-body.ts'
import { recordedRequestBody } from '../../boundary/transport/broker-wire-body.ts'
import {
  capturedBodyText,
  readCompleteBrokerBody,
  responseBinaryCustodyOf,
} from '../../boundary/transport/broker-response-custody.ts'

/** Counter: a committed page hop sealed the exact bytes of its non-UTF-8 request body (`wireRequestBody`). */
const LIVE_ROUND_BYTES_BODY_SEALED = 'coding_prove.live_round.bytes_body_sealed'
/** Counter: a committed page hop's query repeated a key (every pair is in its `pathAndQuery`). */
const LIVE_ROUND_REPEATED_QUERY_RECORDED = 'coding_prove.live_round.repeated_query_recorded'
/** Counter: an admitted page hop the broker never answered (it may have reached the wire) was kept out of the ledger. */
const LIVE_ROUND_UNANSWERED_UNRECORDED = 'coding_prove.live_round.unanswered_unrecorded'
/** Counter: one page hop committed into the round's exchange ledger. */
const LIVE_ROUND_HOP_COMMITTED = 'coding_prove.live_round.hop_committed'
/** Counter: Hook 1 brokered the round's pre-probe arms before a `kovo.diff` probe phase's page hop was sent. */
const LIVE_ROUND_PRE_PROBE_HOOK = 'coding_prove.live_round.pre_probe_hook'

/** A page opened outside a `kovo.diff` `control` / `probe` phase rides the round jar itself. */
const ROUND_JAR: LiveRoundJarFork = Object.freeze({ kind: 'round' })

/**
 * The broker assignment the round's jar is keyed under: the origin quiesce port's mint for the round's caller (the one
 * its `kovo.http` hops and `user.loginAs` mints ride). Without round custody the key is unknown: pages fail closed.
 */
function roundJarAssignmentOf(core: ProveHostCore, state: RoundState): LiveRoundJarAssignment {
  const port = core.originQuiesce
  switch (port.kind) {
    case 'bound':
      return { kind: 'bound', assignmentId: port.assignmentOf(state.caller) }
    case 'unavailable':
      return { kind: 'unavailable', reason: port.reason }
    default:
      return assertNever(port, 'ProveOriginQuiescePort')
  }
}

const repeatsQueryKey = (url: URL): boolean => {
  const pairs = queryPairsOf(url)
  return new Set(pairs.map(([k]) => k)).size < pairs.length
}

/** A page hop's request body as the round records it (`text`), its exact bytes, and the text its mints are read from. */
interface PageHopBody {
  readonly text: string | undefined
  readonly wire: ProveWireBody | undefined
  readonly scan: string | undefined
}

function pageHopBodyOf({
  body,
  headers,
}: Pick<LiveRoundPendingHop, 'body' | 'headers'>): PageHopBody {
  switch (body.kind) {
    case 'none':
      return { text: undefined, wire: undefined, scan: undefined }
    case 'text':
      return { text: body.text, wire: undefined, scan: body.text }
    case 'bytes': {
      const wire = { bodyBase64: body.base64 }
      const scan = Buffer.from(body.base64, 'base64').toString('latin1')
      return { text: recordedRequestBody(wire, headers), wire, scan }
    }
    default:
      return assertNever(body, 'TappedBody')
  }
}

/** A page hop's request with every mint plaintext masked back to its handle, and the handles it carries. */
function maskedRequestOf(
  state: RoundState,
  hop: Pick<LiveRoundPendingHop, 'url' | 'headers'>,
  body: PageHopBody,
) {
  // Raw bytes stay a digest (a replay sends the sealed bytes): only their handles are read.
  const text = body.wire ? undefined : body.scan
  const kept = keptPageRequestOf({ url: hop.url.href, headers: hop.headers, body: text }, state)
  const { url, headers, keptText } = kept
  const maskedScan = body.wire ? scrubMints(body.scan ?? '', state).text : kept.body
  const usedHandles = new Set([
    ...extractHandles(url, state.mints),
    ...extractHandles(maskedScan, state.mints),
    ...Object.values(headers).flatMap(v => extractHandles(v, state.mints)),
  ])
  return { url, headers, body: body.wire ? body.text : kept.body, keptText, usedHandles }
}

/**
 * The round's render sweep for a page write held at its pre-send point. The held page keeps its browser slot, so a
 * capture visit may queue for another one, and the script's own page action is on Playwright's timer: the whole capture
 * ends within `PAUSED_PAGE_WRITE_CAPTURE_MS`, then the write is sent with the twins it has (none: the round fails closed).
 */
function pausedWriteSweepOf(core: ProveHostCore, state: RoundState): BrowserExecRenderSweep {
  const sweep = roundRenderSweepOf(core, state)
  if (sweep.kind === 'unavailable') return sweep
  const { runtime } = core
  const endsAt = runtime.monotonicNow() + PAUSED_PAGE_WRITE_CAPTURE_MS
  const remainingMs = (): number | null => {
    const left = sweep.budget.remainingMs()
    return left === null ? null : Math.min(left, endsAt - runtime.monotonicNow())
  }
  return { ...sweep, budget: { remainingMs } }
}

/** Counter prefix: a page put (or may have put) a sink nonce on the wire outside the round's exchanges (`.<reason>`). */
const NONCE_BREACH = 'coding_prove.browser_exec.nonce_breach'

function noteBreaches(
  core: ProveHostCore,
  state: RoundState,
  handles: readonly string[],
  breach: Omit<NonceBreach, 'handle'>,
): void {
  for (const handle of handles) {
    state.nonceEgress.breaches.push({ handle, ...breach })
    core.onCounter?.(`${NONCE_BREACH}.${breach.reason}`)
  }
}

/** A page hop whose nonce no round exchange shows as text: a breach when its request may carry one, else nothing. */
function noteUncommittedHop(
  core: ProveHostCore,
  state: RoundState,
  hop: LiveUncommittedHop,
  sender: NonceBreachSender,
  sentAtMs: number,
): void {
  const { url, headers, body } = hop
  const planes = [url.href, ...Object.values(headers), ...(body.kind === 'none' ? [] : [body.text])]
  const reason = 'uncommitted_hop_carried_nonce'
  noteBreaches(core, state, nonceHandlesIn(state, planes), { sender, sentAtMs, reason })
}

/** Hook 1: the claimed state-changing page hop of a `kovo.diff` probe phase brokers the round's pre-probe arms first. */
async function beforeProbePageHop(
  core: ProveHostCore,
  state: RoundState,
  page: HopDial,
  hop: LiveRoundPendingHop,
): Promise<void> {
  // The page's own universe, which the hop's arms below inherit; refused once the round left it.
  const dial = await pageHopDialOf(core, state, page, hop.url.origin)
  await admitPageHop(state, () =>
    assertNoLivePrincipalWrite(core, state, { dial, method: hop.method, url: hop.url }),
  )
  const persona = hop.persona ?? ANONYMOUS_PERSONA
  // Its row shows such a body as a digest and such a query's last value alone: a nonce in the rest would go unseen.
  if (hop.body.kind === 'bytes' || repeatsQueryKey(hop.url)) {
    const sender = { kind: 'page', persona, documentRef: null } as const
    noteUncommittedHop(core, state, hop, sender, Date.now())
  }
  // A safe read brokers no arm.
  if (isReplaySafeReadMethod(hop.method)) return
  const inherit: HopDialSource = { kind: 'inherit', dial }
  // The round's isolated `control` jar holds the anonymous principal's own anti-forgery pair before any anonymous arm
  // (pre-probe here, post-probe at settlement) rides it: an unwarmed jar strips none of the prober's foreign carriers.
  const surface = {
    persona,
    method: hop.method,
    resolvedUrl: hop.url,
    resolvedHeaders: hop.headers,
    dial,
  }
  await acquireSurfaceCsrfPreWindow(core, state, surface)
  const signal = effectiveRoundSignal(state.signal)
  const body = pageHopBodyOf(hop)
  const { usedHandles } = maskedRequestOf(state, hop, body)
  const request = {
    persona,
    method: hop.method,
    resolvedHref: hop.url.href,
    resolvedUrl: hop.url,
    query: recordedTargetOf(hop.url).query,
    resolvedHeaders: hop.headers,
    resolvedBody: body.text,
    resolvedWireBody: body.wire,
    usedHandles,
  }
  // The probe phase's first claimable hop (binds the staged slots); any other hop brokers no arm. Claimed before the
  // capture below, so a sibling hop the page sends meanwhile never takes its place.
  const claimed = claimDiffProbeHop(hop.method)
  await captureTwinsBeforePausedPageWrite(state, request, () => pausedWriteSweepOf(core, state))
  if (!claimed) return
  core.onCounter?.(LIVE_ROUND_PRE_PROBE_HOOK)
  const pre = { ...request, role: 'probe' }
  // DJ-DBDIFF: a bound lab DB brackets the pre-probe arms (`s2PostProbe` is read at settlement for a page probe).
  const lanes = hostPreProbeLanes(core, state, 'control', inherit)
  // CONTROL_FIRST parity with a `kovo.http` probe hop: a canary-less tenancy write / delete page probe gets the same
  // pre-probe anonymous / third-tenant controls and owner reads (`lanes.round`: the round jar, where the personas'
  // sessions live: the claimed page itself rides its probe phase's fork), so its settlement never exits
  // `control_first_anon_missing` for want of them.
  const arms = (): Promise<void> => runPreProbeSpine(core, state, pre, lanes)
  // A page hop takes no refusal as a value yet: it is thrown, and the hop is withheld.
  unwrapOrThrow(
    await bracketDbRowPreWindow(core, state, pre, signal, arms, lanes.hop, UNPLANTED_HOP, dial),
    why => new OriginQuiesceError(why),
  )
}

/** A page hop without an answer, as its phase's attribution reads it. */
function unansweredHopOf(
  hop: Omit<LiveUnansweredHop, 'sentAtMs'>,
): Extract<UnrecordedPageHop, { readonly cause: 'unanswered' }> {
  const { method, resourceType } = hop
  const requestBody = pageHopBodyOf(hop).text
  return {
    ...{ cause: 'unanswered', method, resourceType, ...recordedTargetOf(hop.url) },
    ...{ requestHeaders: hop.headers, requestBody, requestJson: tryParseJson(requestBody) },
    actorPersona: hop.persona ?? ANONYMOUS_PERSONA,
  }
}

/** The round tap a live page of `state` living on `page` binds (`jar: 'round'`). */
export function openPlaywrightRoundRecorder(
  core: ProveHostCore,
  state: RoundState,
  page: HopDial,
): LiveRoundTap {
  // Whose page this is and the document it shows, as its answered hops attest them.
  let lease: NonceBreachSender = { kind: 'unattributed' }
  const senderOf = (send: 'static_resource' | 'other'): NonceBreachSender =>
    lease.kind === 'page' && send === 'other' ? { ...lease, documentRef: null } : lease
  const onSocketFrame = pageWsFrameRecorder(core, state, page, (handles, breach) =>
    noteBreaches(core, state, handles, breach),
  )
  return Object.freeze({
    scopeRef: roundSessionBrokerHandle(state.session),
    assignment: roundJarAssignmentOf(core, state),
    // A `kovo.diff` `control` / `probe` page forks the round jar (isolated from sibling phases and the round itself).
    jarFork: (): LiveRoundJarFork => {
      const role = diffArmJarForkRole()
      return role === null ? ROUND_JAR : { kind: 'fork', sessionGroupRole: role }
    },
    tick: () => nextHostTick(state),
    onJarRotated: (listener: (origin: string) => void) => onRoundJarRotated(state, listener),
    beforeSend: async (hop: LiveRoundPendingHop) => {
      try {
        await beforeProbePageHop(core, state, page, hop)
      } catch (err) {
        // The hop is never sent: its phase must not settle on what else the page did.
        noteDiffArmUnrecordedPageHop({ cause: 'withheld' })
        throw err
      }
    },
    onStaticHop: (hop: LiveUncommittedHop) =>
      noteUncommittedHop(core, state, hop, senderOf('static_resource'), Date.now()),
    onExposedSocketFrame: (frame: LiveExposedSocketFrame) =>
      onSocketFrame(frame, senderOf('other')),
    onUnrecorded: (hop: LiveUnansweredHop) => {
      core.onCounter?.(LIVE_ROUND_UNANSWERED_UNRECORDED)
      noteUncommittedHop(core, state, hop, senderOf('other'), hop.sentAtMs)
      noteDiffArmUnrecordedPageHop(unansweredHopOf(hop))
    },
    onUnsent: (hop: LiveUnsentHop) => {
      const { url, cause, preflightSentAtMs } = hop
      // The preflight showed the app the URL, never the page's header values or body.
      const shown = { url, headers: asRawCallerHeaders({}), body: { kind: 'none' } } as const
      if (preflightSentAtMs !== null)
        noteUncommittedHop(core, state, shown, senderOf('other'), preflightSentAtMs)
      switch (cause) {
        // No browser sends it, so the phase lost nothing; `beforeSend` told the phase itself.
        case 'preflight_refused':
        case 'before_send_refused':
          return
        case 'host_refused': {
          // A withheld write fails the phase; a read without an answer stays background, like any other.
          const lost = unansweredHopOf(hop)
          return noteDiffArmUnrecordedPageHop(
            isReadOperationRequest(lost) ? lost : { cause: 'withheld' },
          )
        }
        default:
          return assertNever(cause, 'LiveUnsentHop cause')
      }
    },
    commit: (hop: LiveRoundHop) => {
      const { request, exchange, url } = hop
      const surface = requestSurfaceOf(request.resourceType)
      // A proof settles on the operations it names: an image its page loads stays out of its evidence.
      if (surface.kind === 'unanswered_media' && !state.explore) return null
      // The broker-attested principal of the hop (a hop the WireTap sent with no persona is anonymous on the wire).
      const persona = exchange.personaHandle ?? ANONYMOUS_PERSONA
      const shown = lease.kind === 'page' ? lease.documentRef : null
      const documentRef = isTopLevelDocumentExchange(exchange) ? hop.exchangeRef : shown
      lease = { kind: 'page', persona, documentRef }
      const body = pageHopBodyOf(request)
      const masked = maskedRequestOf(state, { url, headers: request.headers }, body)
      const usedHandles = masked.usedHandles
      // The wire's own bytes beside the wire `Content-Length`, as a `kovo.http` hop records them: a redaction marker is
      // longer than the token it replaces. Without a raw capture both planes stay the broker's redacted projection.
      const resHeaders = hop.wireView?.headers ?? exchange.respHeaders
      const resBody = hop.wireView?.body ?? capturedBodyText(readCompleteBrokerBody(exchange))
      const pInfo = personaInfoOf(core, persona)
      const attested = exchange.credentialFingerprint
      const credentialFingerprint = unwrapOrThrow(
        exchangeCredentialFingerprintOf(core, persona, { kind: 'http', attested }),
        noAnswerError,
      )
      const recorded = commitRoundExchange(core, state, {
        channel: 'page',
        keptText: masked.keptText,
        recorderExchangeId: hop.exchangeRef,
        persona,
        usedHandles,
        status: exchange.status,
        roleTag: null,
        sentOrder: hop.sentOrder,
        doneOrder: hop.doneOrder,
        build: ({ exchangeId, seq }) => ({
          exchangeId,
          seq,
          ...recordedTargetOf(url),
          method: request.method,
          rawRequestUrl: masked.url,
          rawRequestHeaders: masked.headers,
          rawRequestBody: masked.body,
          requestHeaders: request.headers,
          requestBody: body.text,
          requestJson: tryParseJson(body.text),
          ...(body.wire ? { wireRequestBody: body.wire } : {}),
          status: exchange.status,
          // A broker-cut body rides with the reserved cut mark, so no reader takes the prefix as the whole response.
          responseHeaders: { ...resHeaders, ...bodyTruncatedMark(exchange) },
          responseBody: resBody,
          responseJson: parseStructuredProveResponse(resBody, resHeaders),
          ...responseBinaryCustodyOf(exchange),
          ...(typeof exchange.egressIp === 'string' ? { egressIp: exchange.egressIp } : {}),
          ...(exchange.evidenceInvalid ? { evidenceInvalid: exchange.evidenceInvalid } : {}),
          ...(exchange.sessionDoubt ? { sessionDoubt: true } : {}),
          ...sessionFieldsOf(exchange.personaSession, undefined),
          actorPersona: persona,
          actorTenant: pInfo.tenant,
          actorRole: pInfo.role,
          credentialFingerprint,
          usedHandles: [...usedHandles],
        }),
      })
      settlePageReleases(state, persona, usedHandles, recorded.exchangeId)
      if (exchange.personaSession)
        voidSessionGaps(state.exchanges, exchange.personaSession, core.onCounter)
      const session = exchange.forkSession ?? UNREAD_FORK_SESSION
      recordForkScope(state, recorded.exchangeId, { dial: page }, session)
      recordDiffArmPageHop({ recorded, redirectedFrom: hop.redirectedFrom, surface })
      if (body.wire) core.onCounter?.(LIVE_ROUND_BYTES_BODY_SEALED)
      if (repeatsQueryKey(url)) core.onCounter?.(LIVE_ROUND_REPEATED_QUERY_RECORDED)
      core.onCounter?.(LIVE_ROUND_HOP_COMMITTED)
      return recorded.exchangeId
    },
  })
}
