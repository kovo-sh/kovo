/**
 * DJ-CBR-1a: the `browser_exec` cross-origin `postMessage` delivery gate (`layer: kernel` k2; pure, sync, zero-I/O,
 * zero-LLM, zero-regex). A Mode-2 execution whose sink nonce reached the executing frame ONLY as the data of a trusted
 * cross-site `message` event is judged on the host's sealed message receipts; the gate only VETOES (the caller's
 * `browserSinkGate` and the `browser_sink` leaf still decide):
 *  - receipt custody: seen by the receiving frame's isolated-world listener (`world: 'isolated'`, page scripts cannot
 *    reach it) as a browser-dispatched event (`isTrusted`: a script-built `MessageEvent` is `false`);
 *  - origins: sent by the host's canary origin (`MessageEvent.origin`), received by the frame load's own http(s) origin
 *    (CDP `securityOrigin`; an opaque `"null"` sandboxed receiver never attests), the two provably cross-site;
 *  - binding: the receipt belongs to the probe navigation and to the very CDP frame every verified callback ran in;
 *  - sole delivery: the message data carried the nonce, while neither the probe navigation, nor the receiver's URL
 *    (fragment included) / `window.name` at receipt, nor any executing context's frame URL did;
 *  - causal host order: probe navigation start, then the receipt, then the first nonce witness (strict, `host-order`);
 *  - control: a non-vacuous twin receipt (same custody from the twin's own host canary origin, also cross-site, on the
 *    twin navigation, carrying the inert twin token) on a clean twin that never presented the nonce, so the channel
 *    provably delivered without the nonce executing.
 */
import { strictHostChain, type HostSpanRecord } from '../../support/browser-stack-custody.ts'
import { normalizeHttpOrigin } from '../../support/host-exchange-witness.ts'
import { compareSchemefulSite } from '../../support/schemeful-site.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import type { EffectRejectCode } from '../effects/effect-module-contract.ts'

/** What the host found in a received message's data (`unreadable`: over-ceiling or unserializable). */
export type MessageReceiptData =
  | { readonly kind: 'nonce' }
  | { readonly kind: 'twin_token' }
  | { readonly kind: 'neither' }
  | { readonly kind: 'unreadable' }

/** One `message` event the receiving frame's host listener reported, bound to its CDP frame and navigation. */
export interface MessageReceipt {
  readonly world: 'isolated' | 'main'
  readonly isTrusted: boolean
  /** `MessageEvent.origin` (`"null"`: an opaque sender). */
  readonly senderOrigin: string
  /** The receiving frame's CDP security origin (`"null"`: opaque, e.g. a sandboxed iframe). */
  readonly receiverOrigin: string
  readonly navigationId: string
  /** CDP frame id owning the listener's isolated-world execution context. */
  readonly frameId: string
  /** The receiver's `location.href` (fragment included) and `window.name` when the event reached the listener. */
  readonly receiverUrl: string
  readonly windowName: string
  readonly data: MessageReceiptData
  readonly hostSpan: HostSpanRecord
}

/** The host's sealed cross-origin message delivery of one probe navigation and its clean twin. */
export interface SealedMessageDelivery {
  /** The host's own canary (Mode-2 virtual cross-site) origin that posted the probe's message. */
  readonly senderOrigin: string
  /** The host canary origin of the replay twin (a fresh virtual cross-site origin serving the inert-swapped routes). */
  readonly twinSenderOrigin: string
  readonly probeNavigationStart: HostSpanRecord
  /** The CDP frame id every verified probe callback executed in (host-bound `executionContextId -> frameId`). */
  readonly executingFrameId: string
  readonly probeReceipt: MessageReceipt
  readonly twinReceipt: MessageReceipt
}

/** The structural slice of a `BrowserNavigation` the gate reads (no import cycle with `browser-exec-parity.ts`). */
export interface MessageGateNavigation {
  readonly navigationId: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly carriesNonce: boolean
  readonly witnesses: readonly {
    readonly nonce: string
    readonly navigationId: string
    readonly observedAtMs: number
  }[]
  readonly executingContexts: { readonly tuples: readonly { readonly frameUrl: string }[] }
}

/** A veto: the caller wraps it in its own typed miss. */
export interface MessageGateFail {
  readonly rejectCode: EffectRejectCode
  readonly reason: string
}

const fail = (rejectCode: EffectRejectCode, reason: string): MessageGateFail =>
  Object.freeze({ rejectCode, reason })
const unwitnessed = (reason: string) => fail('causal_effect_unwitnessed', reason)
const uncontrolled = (reason: string) => fail('causal_boundary_uncontrolled', reason)

const isObj = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const spanOk = (s: unknown): s is HostSpanRecord =>
  isObj(s) && finite(s.sent) && finite(s.done) && s.sent <= s.done
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0

function receiptShapeOk(r: unknown): r is MessageReceipt {
  return (
    isObj(r) &&
    (r.world === 'isolated' || r.world === 'main') &&
    typeof r.isTrusted === 'boolean' &&
    typeof r.senderOrigin === 'string' &&
    typeof r.receiverOrigin === 'string' &&
    nonEmpty(r.navigationId) &&
    nonEmpty(r.frameId) &&
    typeof r.receiverUrl === 'string' &&
    typeof r.windowName === 'string' &&
    isObj(r.data) &&
    typeof r.data.kind === 'string' &&
    spanOk(r.hostSpan)
  )
}

/** A canonical http(s) serialized origin, verbatim (`null`: opaque, malformed or non-canonical). */
const canaryOrigin = (raw: string): string | null => {
  const origin = normalizeHttpOrigin(raw)
  return origin !== null && origin === raw ? origin : null
}

/** A plane carries (or, undecodable, may carry) the nonce verbatim or percent-encoded. */
const planeCarries = (raw: string, nonce: string): boolean => {
  if (raw.includes(nonce)) return true
  if (!raw.includes('%')) return false
  const decoded = decodeComponentOrNull(raw)
  return decoded === null || decoded.includes(nonce)
}

/**
 * Receipt custody shared by the probe and twin receipts: isolated-world trusted event from the canary origin, received
 * by the target origin, on `navigationId`, carrying `data`. `null`: every custody check holds.
 */
function receiptCustodyMiss(
  r: MessageReceipt,
  sender: string,
  target: string,
  navigationId: string,
): string | null {
  if (r.world !== 'isolated' || r.isTrusted !== true) return 'message_untrusted'
  if (r.senderOrigin !== sender) return 'message_sender_not_canary'
  if (normalizeHttpOrigin(r.receiverOrigin) !== target || r.receiverOrigin !== target)
    return 'message_receiver_origin_mismatch'
  return r.navigationId === navigationId ? null : 'message_receipt_unbound'
}

/**
 * Veto-only cross-origin message delivery gate over the admitted probe / twin navigations (`targetOrigin`: the sealed
 * probe frame load's normalized origin, `nonce`: the gate-admitted host sink nonce). `null`: every guard holds.
 */
export function messageGate(
  m: SealedMessageDelivery,
  nonce: string,
  targetOrigin: string,
  probe: MessageGateNavigation,
  twin: MessageGateNavigation,
): MessageGateFail | null {
  if (
    !isObj(m) ||
    !receiptShapeOk(m.probeReceipt) ||
    !receiptShapeOk(m.twinReceipt) ||
    !spanOk(m.probeNavigationStart) ||
    !nonEmpty(m.executingFrameId) ||
    typeof m.senderOrigin !== 'string' ||
    typeof m.twinSenderOrigin !== 'string'
  )
    return unwitnessed('message_delivery_malformed')
  const sender = canaryOrigin(m.senderOrigin)
  if (sender === null) return unwitnessed('message_sender_not_canary')
  if (compareSchemefulSite(sender, targetOrigin).kind !== 'cross-site')
    return unwitnessed('message_sender_not_cross_site')
  const r = m.probeReceipt
  const custody = receiptCustodyMiss(r, sender, targetOrigin, probe.navigationId)
  if (custody !== null) return unwitnessed(custody)
  if (r.frameId !== m.executingFrameId) return unwitnessed('message_receipt_frame_unbound')
  if (r.data.kind !== 'nonce') return unwitnessed('message_lacks_sink_nonce')
  // A navigation that itself carried the nonce is a reflected / DOM delivery, never a message one.
  if (probe.carriesNonce !== false) return unwitnessed('message_probe_carries_nonce')
  const offChannel =
    planeCarries(r.receiverUrl, nonce) ||
    planeCarries(r.windowName, nonce) ||
    probe.executingContexts.tuples.some(t => planeCarries(t.frameUrl, nonce))
  if (offChannel) return unwitnessed('sink_nonce_delivered_off_probe')
  // The first nonce witness of the probe navigation (`browserSinkGate` already admitted one on the probe's channel).
  let first: number | null = null
  for (const w of probe.witnesses)
    if (w.nonce === nonce && w.navigationId === probe.navigationId && finite(w.observedAtMs))
      first = first === null ? w.observedAtMs : Math.min(first, w.observedAtMs)
  if (first === null) return unwitnessed('message_witness_unbound')
  const start = m.probeNavigationStart
  const inWindow = start.sent >= probe.startedAtMs && r.hostSpan.done <= probe.endedAtMs
  const order = strictHostChain([
    { label: 'probeNavigationStart', hostSpan: start },
    { label: 'probeReceipt', hostSpan: r.hostSpan },
    { label: 'witness', hostSpan: { sent: first, done: first } },
  ])
  if (!inWindow || !order.ok) return unwitnessed('message_host_order_broken')
  // The control: the same channel delivered the inert twin token to the silent twin's frame (never vacuous).
  const t = m.twinReceipt
  const twinSender = canaryOrigin(m.twinSenderOrigin)
  if (twinSender === null || compareSchemefulSite(twinSender, targetOrigin).kind !== 'cross-site')
    return uncontrolled('message_twin_vacuous')
  const twinCustody = receiptCustodyMiss(t, twinSender, targetOrigin, twin.navigationId)
  if (twinCustody !== null || t.data.kind !== 'twin_token')
    return uncontrolled('message_twin_vacuous')
  const twinInWindow = t.hostSpan.sent >= twin.startedAtMs && t.hostSpan.done <= twin.endedAtMs
  return twinInWindow ? null : uncontrolled('message_twin_vacuous')
}
