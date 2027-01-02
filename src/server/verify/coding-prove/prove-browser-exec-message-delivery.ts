/**
 * DJ-CBR-1a: Mode-2 cross-site `postMessage` -> DOM execution as a causal `browser_exec` request (`layer: verify`).
 *
 * A round whose `xs.newPage` page (auto-armed with the round's host-minted `browserExecNonce`) saw a verified C-8
 * callback in a target-origin frame is settled here, before the navigation paths:
 *  - probe: the executing frame (every verified callback's one CDP frame id), its sealed document load in the page's
 *    CDP wire record, and the frame's isolated-world receipt of the nonce-carrying message;
 *  - twin (B4 host replay): on a FRESH host virtual cross-site origin (the script's own closes with the script
 *    phase) the host serves the recorded routes with the nonce swapped for a same-length inert mint (and the probe's
 *    canary origin for the twin's), opens a fresh page of the same persona armed with the SAME nonce, drives it to the
 *    embedder path for the probe's own observed latency, and seals its receipt of the inert token (ZERO new `kovo.*`
 *    methods);
 *  - ledger: the round's sealed exchanges plus every request-lossless CDP exchange of both pages (a request-lossy or
 *    over-ceiling record fails closed), so the kernel's sole-delivery check sees every planting request plane (the
 *    embedder route body is a response plane, never a planting request).
 * The host only records and binds; the kernel's `messageGate` + `browser_sink` leaf judge every fact.
 */
import { setTimeout as delay } from 'node:timers/promises'
import type {
  CrossSiteOriginPageSession,
  CrossSiteServedRoute,
} from '../../boundary/browser/cross-site-origin-server.ts'
import type { CrossSitePostMessage } from '../../boundary/browser/cross-site-cdp-witness.ts'
import { postMessageCarries } from '../../boundary/browser/cross-site-post-message.ts'
import { crossSiteHostNow } from '../../boundary/browser/browser-witness-wire-ledger.ts'
import type {
  CrossSiteRecordedWireExchange,
  CrossSiteWireExchange,
} from '../../core/ports/browser-witness.ts'
import type {
  AttestedCalls,
  FrameBoundAttestedCallback,
} from '../../boundary/browser/scoped-browser-types.ts'
import type {
  BrowserNavigation,
  BrowserSinkCustody,
} from '../../kernel/causal/adapters/browser-exec-parity.ts'
import type {
  MessageReceipt,
  MessageReceiptData,
} from '../../kernel/causal/adapters/browser-message-parity.ts'
import type { BrowserSinkDelivery } from '../../kernel/causal/effects/browser-sink-effect.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { BrowserExecCausalRequest } from '../../kernel/index.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { BrowserExecSettlementRejectCode } from '../leads/reject-codes/browser.ts'
import { completeExchangesOf, losslessRequestOf } from './cross-site-wire-log.ts'
import { inertMintOf } from './prove-browser-exec-twin-controls.ts'
import type {
  BrowserExecCausalPort,
  BrowserExecVulnClass,
  SealedBrowserExecRound,
} from './prove-causal-browser-exec-producer.ts'
import {
  roundCrossSitePagesOf,
  type CrossSitePageRecord,
} from './prove-cross-site-round-records.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { inferPathTemplate, type RoundState } from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import type { ConfirmedRoundReceipt } from './settlement-result.ts'

/** The arming of one round's message delivery: no Mode-2 execution, a named host gap, or the kernel request. */
export type CrossSiteMessageDelivery =
  | { readonly kind: 'none' }
  | { readonly kind: 'unarmed'; readonly reason: BrowserExecSettlementRejectCode }
  | {
      readonly kind: 'armed'
      readonly request: BrowserExecCausalRequest
      readonly receipt: ConfirmedRoundReceipt
    }

/** One sealed page's facts: its CDP exchanges (ledger rows), receipts, verified callbacks and binding calls. */
interface PageFacts {
  /** Host install receipt of the binding on the page's root target. */
  readonly bindingInstalled: boolean
  readonly rows: readonly (RawFactExchangeInput & { readonly wire: CrossSiteWireExchange })[]
  readonly messages: readonly CrossSitePostMessage[]
  readonly callbacks: readonly FrameBoundAttestedCallback[]
  readonly invokingCalls: number
  /** Verified callbacks the attestor counted past its tuple ceiling (`0`: `callbacks` is the complete list). */
  readonly callbacksOmitted: number
  /** Calls that presented the armed nonce but attested nothing: an execution the callbacks do not show. */
  readonly armedNonceRefused: number
}

/** An unarmed page has no binding to call. */
const NO_CALLS: AttestedCalls = { kind: 'settled', callbacks: [], armedNonceRefused: 0 }

const unarmed = (reason: BrowserExecSettlementRejectCode): CrossSiteMessageDelivery => ({
  kind: 'unarmed',
  reason,
})

/** The response's header record, repeated names joined (`{}`: not recorded losslessly). */
function responseHeadersOf({ responseHeaders: h }: CrossSiteWireExchange): Record<string, string> {
  const out = new Map<string, string>()
  for (const line of h.kind === 'lossless' ? h.lines : []) {
    const name = line.name.toLowerCase()
    const prior = out.get(name)
    out.set(name, prior === undefined ? line.value : `${prior}, ${line.value}`)
  }
  return Object.fromEntries(out)
}

/** One CDP exchange as a raw ledger row (`null`: a request plane was not recorded losslessly). */
function rowOf(
  wire: CrossSiteWireExchange,
  exchangeId: string,
): (RawFactExchangeInput & { readonly wire: CrossSiteWireExchange }) | null {
  const request = losslessRequestOf(wire)
  if (request === null) return null
  const response = wire.responseEntity.kind === 'lossless' ? wire.responseEntity.text : null
  return {
    wire,
    exchangeId,
    seq: 0,
    origin: request.origin,
    method: request.method,
    pathAndQuery: request.pathAndQuery,
    status: wire.status,
    requestHeaders: request.requestHeaders,
    requestBody: request.rawRequestBody,
    responseHeaders: responseHeadersOf(wire),
    responseBody: response,
    ...{ sentOrder: Math.floor(wire.hostSpan.sent), doneOrder: Math.ceil(wire.hostSpan.done) },
    ...{ startedAtMs: Math.floor(wire.hostSpan.sent), endedAtMs: Math.ceil(wire.hostSpan.done) },
  }
}

/**
 * A request the session proxy refused before Chromium sent any header (a framed page's third-party asset): the load
 * failed with no request header, response header or status witnessed, and no plane CDP did report is truncated. Any
 * trace of a send or an answer, a load still open, or a redirect follow-up (its unpaired headers may belong to any hop
 * of the chain) is not a refusal.
 */
function refusedBeforeSend({ exchange: ex, redirectFollowUp }: CrossSiteRecordedWireExchange) {
  return (
    !redirectFollowUp &&
    !ex.sealed &&
    ex.status === 0 &&
    ex.requestHeaders.kind === 'truncated' &&
    ex.responseHeaders.kind === 'truncated' &&
    ex.requestEntity.kind === 'lossless' &&
    Number.isFinite(ex.hostSpan.done)
  )
}

/**
 * Seal one page's facts (`null`: a request-lossy, over-ceiling or incomplete record: the ledger could miss a planting
 * request; a binding call still unjudged when `signal` aborted; or an unwitnessed popup or a `partial` message log: a
 * page or frame that ran unwatched or a dropped event could hide an execution, so silence proves nothing). Only a request
 * that never left the browser ({@link refusedBeforeSend}), to neither of `own` (the target and the page's own origin), is
 * left out: a lossy request to any origin the proxy does serve could carry the nonce.
 */
async function pageFactsOf(
  session: CrossSiteOriginPageSession,
  tag: string,
  own: readonly string[],
  signal: AbortSignal,
): Promise<PageFacts | null> {
  const a = session.attestation
  const calls = a.kind === 'armed' ? await a.attestor.settle(signal) : NO_CALLS
  if (calls.kind === 'unsettled') return null
  const exchanges = completeExchangesOf(session.wireLog())
  if (exchanges === null) return null
  const rows: (RawFactExchangeInput & { readonly wire: CrossSiteWireExchange })[] = []
  for (const [i, entry] of exchanges.entries()) {
    const row = rowOf(entry.exchange, `xs:${session.browserContextId}:${tag}:${i}`)
    if (row === null) {
      const origin = URL.parse(entry.exchange.url)?.origin
      if (origin !== undefined && !own.includes(origin) && refusedBeforeSend(entry)) continue
      return null
    }
    rows.push(row)
  }
  const messages: CrossSitePostMessage[] = []
  for (const page of session.witnesses()) {
    if (page.kind === 'unwitnessed') return null
    const log = page.witness.messageLog()
    if (log.kind === 'partial' || page.witness.omitted() > 0) return null
    messages.push(...log.messages)
  }
  const snap = a.kind === 'armed' ? a.attestor.snapshot() : null
  const prior = snap?.priorNonceCalls
  const { callbacks, armedNonceRefused } = calls
  return {
    bindingInstalled: snap !== null && snap.binding.kind === 'attached',
    rows,
    messages,
    callbacks,
    invokingCalls:
      snap === null || prior === undefined
        ? 0
        : snap.callbackCount + snap.rejectedAttempts + prior.settled + prior.unsettled,
    // The attestor keeps counting past its tuple ceiling (`maxCallbackTuples`): the difference is the dropped tail.
    callbacksOmitted: snap === null ? 0 : snap.callbackCount - callbacks.length,
    armedNonceRefused,
  }
}

function dataOf({ data }: CrossSitePostMessage, nonce: string, inert: string): MessageReceiptData {
  switch (data.kind) {
    case 'text':
      if (data.text.includes(nonce)) return { kind: 'nonce' }
      return data.text.includes(inert) ? { kind: 'twin_token' } : { kind: 'neither' }
    case 'empty':
      return { kind: 'neither' }
    case 'over_ceiling':
    case 'unserializable':
      return { kind: 'unreadable' }
    default:
      return assertNever(data)
  }
}

/** The receipt of one witnessed message, bound to its receiving CDP frame. */
function receiptOf(
  msg: CrossSitePostMessage,
  navigationId: string,
  data: MessageReceiptData,
): MessageReceipt {
  const r = msg.receiver
  return {
    world: 'isolated',
    isTrusted: msg.isTrusted,
    senderOrigin: msg.origin,
    // The CDP security origin, only when the listener's own `self.origin` agrees (else opaque: fail closed).
    receiverOrigin: r.securityOrigin === r.selfOrigin ? r.securityOrigin : 'null',
    navigationId,
    frameId: r.frameId,
    receiverUrl: msg.frameUrl,
    windowName: r.windowName,
    data,
    hostSpan: { sent: msg.receivedAt, done: msg.receivedAt },
  }
}

/** The frame's latest sealed document load sent at or before `atMs` (`null`: the page's record never saw one). */
function documentLoadOf(facts: PageFacts, frameId: string, atMs: number) {
  return (
    facts.rows
      .filter(
        r =>
          r.wire.frameId === frameId &&
          r.wire.resourceType === 'document' &&
          r.wire.hostSpan.sent <= atMs,
      )
      .at(-1) ?? null
  )
}

/** One sink navigation of the executing frame on its sealed load (witnesses: the verified callbacks, floored ms). */
function navigationOf(
  id: string,
  load: RawFactExchangeInput & { readonly wire: CrossSiteWireExchange },
  facts: PageFacts,
  nonce: string,
  carriesNonce: boolean,
  endedAt: number,
): BrowserNavigation {
  return {
    navigationId: id,
    frameLoad: load.exchangeId,
    startedAtMs: Math.floor(load.wire.hostSpan.sent),
    endedAtMs: Math.ceil(endedAt),
    bindingInstalled: facts.bindingInstalled,
    bindingInvoked: facts.invokingCalls > 0,
    carriesNonce,
    committedUrls: [load.wire.url],
    witnesses: facts.callbacks.map(c => ({
      context: c.channel,
      nonce,
      origin: c.runtimeOrigin ?? '',
      navigationId: id,
      // Floored: a witness instant never moves later than the host observed it (strict host order stays sound).
      observedAtMs: Math.floor(c.attestedAt),
    })),
    executingContexts: {
      tuples: facts.callbacks.map(c => ({ frameUrl: c.frameUrl, runtimeOrigin: c.runtimeOrigin })),
      omitted: facts.callbacksOmitted,
    },
  }
}

/** The recorded routes with each `[from, to]` swap applied to every path, header value and body. */
function swappedRoutes(
  routes: ReadonlyMap<string, CrossSiteServedRoute>,
  swaps: readonly (readonly [string, string])[],
): ReadonlyMap<string, CrossSiteServedRoute> {
  const swap = (t: string) => swaps.reduce((acc, [from, to]) => acc.split(from).join(to), t)
  return new Map(
    [...routes].map(([path, r]) => [
      swap(path),
      {
        status: r.status,
        headerEntries: r.headerEntries.map(([k, v]) => [k, swap(v)] as const),
        body: swap(r.body),
      },
    ]),
  )
}

/** The B4 replay twin's sealed facts and its own canary origin (`facts: null`: a request-lossy record). */
interface ReplayedTwin {
  readonly origin: string
  readonly facts: PageFacts | null
  readonly endedAt: number
}

/**
 * Drive the B4 replay twin: the embedder path on a fresh origin's same-persona page, for the probe's own latency. A twin
 * whose page never settled is unrun (`null`): a callback it had yet to make would read as silence. An answered XHR held
 * open is no such gap: the twin already ran for the probe's latency and the whole drain, and a stream may never end.
 */
async function replayTwin(
  record: CrossSitePageRecord,
  nonce: string,
  inert: string,
  embedderPath: string,
  latencyMs: number,
  signal: AbortSignal,
): Promise<ReplayedTwin | null> {
  try {
    return await record.twinReplay.replay(signal, async replay => {
      const swaps = [[nonce, inert] as const, [record.origin, replay.origin] as const]
      replay.setRoutes(swappedRoutes(record.twinReplay.routes, swaps))
      const session = await replay.newPage({ kind: 'armed', nonce })
      try {
        const started = crossSiteHostNow()
        await session.page.goto(`${replay.origin}${embedderPath}`)
        const remaining = started + latencyMs - crossSiteHostNow()
        if (remaining > 0) await delay(remaining, undefined, { signal })
        const drained = await session.drain(signal)
        if (drained.kind === 'deadline' && drained.pending.some(p => p !== 'stream'))
          throw new Error(`twin page unsettled: ${drained.pending.join(', ')}`)
        // Judged while the page is open: closing it cuts the frame read of a call that did execute.
        const a = session.attestation
        const calls = a.kind === 'armed' ? await a.attestor.settle(signal) : NO_CALLS
        if (calls.kind === 'unsettled')
          throw new Error(`twin page unsettled: ${calls.pendingReads} binding call(s)`)
      } finally {
        await session.close()
      }
      const endedAt = crossSiteHostNow()
      return {
        origin: replay.origin,
        facts: await pageFactsOf(session, 'twin', [record.targetOrigin, replay.origin], signal),
        endedAt,
      }
    })
  } catch (err) {
    process.emitWarning(`browser_exec message twin replay failed: ${String(err)}`, {
      code: 'KOVO_BROWSER_EXEC_MESSAGE_TWIN',
    })
    return null
  }
}

/**
 * Build the round's Mode-2 message delivery request: `none` when every armed `xs.newPage` page settled without a verified
 * callback (the navigation paths judge the round), else the kernel request or the host gap that prevents arming it. The script
 * phase's signal already aborted: the replay twin runs under the host phase's own signal.
 */
export function buildCrossSiteMessageDelivery(
  state: RoundState,
  causal: BrowserExecCausalPort,
): Promise<CrossSiteMessageDelivery> {
  return messageDeliveryOf(
    roundCrossSitePagesOf(state),
    causal.ledgerOf(state, []),
    new Set(state.browserExecNonces.map(m => m.nonce)),
    effectiveRoundSignal(state.signal),
  )
}

async function messageDeliveryOf(
  pages: readonly CrossSitePageRecord[],
  roundLedger: readonly RawFactExchangeInput[],
  mintedNonces: ReadonlySet<string>,
  signal: AbortSignal,
): Promise<CrossSiteMessageDelivery> {
  // Settled before any page is ruled out: a call whose frame is still being read is not on the callback list yet.
  const settled = await Promise.all(
    pages.map(async record => {
      const a = record.session.attestation
      return { record, calls: a.kind === 'armed' ? await a.attestor.settle(signal) : NO_CALLS }
    }),
  )
  const record = settled.find(p => p.calls.callbacks.length > 0)?.record
  if (record === undefined || record.session.attestation.kind !== 'armed')
    return settled.some(p => p.calls.kind === 'unsettled')
      ? unarmed('browser_exec_message_ledger_lossy')
      : { kind: 'none' }
  const nonce = record.session.attestation.attestor.nonce
  if (!mintedNonces.has(nonce)) return unarmed('browser_exec_nonce_not_minted')
  const drained = await record.session.drain(signal)
  // A frame still attaching may have sent requests no record holds. Any other pending part is already on the ledger.
  if (drained.kind === 'deadline' && drained.pending.includes('attach'))
    return unarmed('browser_exec_message_ledger_lossy')
  const own = [record.targetOrigin, record.origin]
  const probeFacts = await pageFactsOf(record.session, 'probe', own, signal)
  // A callback past the attestor's tuple ceiling could name another frame or a nonce-carrying URL: fail closed.
  if (probeFacts === null || probeFacts.callbacksOmitted !== 0)
    return unarmed('browser_exec_message_ledger_lossy')
  const frames = new Set(probeFacts.callbacks.map(c => c.frameId))
  const [frameId] = frames
  if (frames.size !== 1 || frameId === undefined)
    return unarmed('browser_exec_message_frame_ambiguous')
  const firstCall = Math.min(...probeFacts.callbacks.map(c => c.attestedAt))
  const inert = inertMintOf(nonce)
  const probeNav = `${record.session.browserContextId}:message-probe`
  const nonceMsg = probeFacts.messages.find(
    m => m.receiver.frameId === frameId && postMessageCarries(m.data, nonce),
  )
  if (nonceMsg === undefined) return unarmed('browser_exec_message_unwitnessed')
  const probeReceipt = receiptOf(nonceMsg, probeNav, dataOf(nonceMsg, nonce, inert))
  const probeLoad = documentLoadOf(probeFacts, frameId, probeReceipt.hostSpan.sent)
  if (probeLoad === null) return unarmed('browser_exec_probe_load_unsealed')
  const embedder = probeFacts.rows.find(
    r => r.wire.resourceType === 'document' && r.origin === record.origin,
  )
  if (embedder === undefined) return unarmed('browser_exec_message_twin_unrun')
  const latency = firstCall - embedder.wire.hostSpan.sent
  const embedderUrl = URL.parse(embedder.wire.url)
  if (embedderUrl === null) return unarmed('browser_exec_message_twin_unrun')
  const embedderPath = `${embedderUrl.pathname}${embedderUrl.search}`
  const twin = await replayTwin(record, nonce, inert, embedderPath, latency, signal)
  if (twin === null) return unarmed('browser_exec_message_twin_unrun')
  if (twin.facts === null || twin.facts.callbacksOmitted !== 0)
    return unarmed('browser_exec_message_ledger_lossy')
  const twinFacts = twin.facts
  // The armed nonce executed on the twin in a frame the host could not attest: the kernel would read it as inert.
  if (twinFacts.armedNonceRefused > 0) return unarmed('browser_exec_message_ledger_lossy')
  const twinNav = `${record.session.browserContextId}:message-twin`
  const toTarget = twinFacts.messages.filter(
    m => m.receiver.securityOrigin === record.targetOrigin && m.origin === twin.origin,
  )
  const twinMsg = toTarget.find(m => postMessageCarries(m.data, inert)) ?? toTarget[0]
  if (twinMsg === undefined) return unarmed('browser_exec_message_twin_vacuous')
  const twinReceipt = receiptOf(twinMsg, twinNav, dataOf(twinMsg, nonce, inert))
  const twinLoad = documentLoadOf(twinFacts, twinReceipt.frameId, twinReceipt.hostSpan.sent)
  if (twinLoad === null) return unarmed('browser_exec_twin_load_unsealed')
  const endedAt = crossSiteHostNow()
  const carries = (...urls: string[]) => urls.some(u => u.includes(nonce))
  const probe = navigationOf(
    probeNav,
    probeLoad,
    probeFacts,
    nonce,
    carries(probeLoad.wire.url),
    endedAt,
  )
  const twinCarries = carries(twinLoad.wire.url, twinReceipt.receiverUrl)
  const twinNavigation = navigationOf(
    twinNav,
    twinLoad,
    twinFacts,
    nonce,
    twinCarries,
    twin.endedAt,
  )
  const sinkCustody: BrowserSinkCustody = {
    mint: { nonce, mintedByHost: true },
    execution: {
      kind: 'cross_origin_message',
      message: {
        senderOrigin: record.origin,
        twinSenderOrigin: twin.origin,
        probeNavigationStart: {
          sent: probeLoad.wire.hostSpan.sent,
          done: probeLoad.wire.hostSpan.sent,
        },
        executingFrameId: frameId,
        probeReceipt,
        twinReceipt,
      },
    },
    probe,
    twin: twinNavigation,
  }
  const lastSeq = roundLedger.reduce((n, r) => Math.max(n, r.seq), 0)
  const xsRows = [...probeFacts.rows, ...twinFacts.rows]
    .sort((a, b) => a.wire.hostSpan.sent - b.wire.hostSpan.sent)
    .map(({ wire: _, ...row }, i) => ({ ...row, seq: lastSeq + i + 1 }))
  const request = {
    family: 'browser_exec',
    delivery: 'direct_navigation',
    ledger: [...roundLedger, ...xsRows],
    probe: probeLoad.exchangeId,
    controlTwin: twinLoad.exchangeId,
    sinkCustody,
    premises: [],
  } as const
  // The receipt names the browser_sink effect's own delivery tag (a kernel rename is a compile error here).
  const delivery = 'cross_origin_message' satisfies BrowserSinkDelivery<never>['kind']
  // The execution planted no HTTP write, so the finding is attributed to the executing frame's own document page
  // (`hostReceiptTargetOf`), never to an exchange. `rowOf` parsed this load's URL already.
  const receipt = {
    vulnClass: 'xss_dom' satisfies BrowserExecVulnClass,
    delivery,
    senderOrigin: record.origin,
    receiverOrigin: probeReceipt.receiverOrigin,
    navigationIds: [probeNav, twinNav],
    executingPage: {
      navigationId: probeNav,
      origin: probeReceipt.receiverOrigin,
      path: new URL(probeLoad.wire.url).pathname,
    },
    exchangeIds: [],
  }
  return { kind: 'armed', request, receipt }
}

/**
 * The sealing hook (`sealHostBrowserExecRound`): a Mode-2 message round is sealed here (`null`: the round has no armed
 * cross-site execution, so the navigation paths seal it).
 */
export function sealCrossSiteMessageDelivery(
  built: CrossSiteMessageDelivery,
  state: RoundState,
  input: ProofScriptInput,
): SealedBrowserExecRound | null {
  const path = inferPathTemplate(input, state)
  switch (built.kind) {
    case 'none':
      return null
    case 'unarmed':
      return { kind: 'settled', result: rejectedSettlement(path, built.reason, '') }
    case 'armed':
      return {
        ...built,
        path,
        reasonFacts: () => null,
        twinGap: null,
        nonceReflection: 'unattested',
      }
    default:
      return assertNever(built)
  }
}

function assertNever(x: never): never {
  throw new TypeError(`unknown message delivery ${JSON.stringify(x)}`)
}
