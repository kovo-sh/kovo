/**
 * Host producer of the kernel `oob_custody` boundary slot `directInternalControl` (the co-hosted redirect tier's
 * negative control): a host-recorded structural twin of the probe that carried a fresh `internal`-role broker sentinel
 * (`carrier: 'internal'`, `<internal>/s/<sentinel>/<token>`) directly in the probe's slot, plus every broker receipt
 * the round's host-minted tokens drew over that control's watch. Facts only, never a verdict: the raw wire status and
 * the receipts go to the untouched kernel, which alone decides refusal (`wireRefused`) and listener silence. Fails
 * closed (null) on any gap: no or several candidate twins, a multi-send sentinel, or no recorded wire status.
 */
import type { HostExchangeFact } from '../../../host-fact-log.ts'
import {
  LISTENER_DROPPED_RECEIPT_KIND,
  type OobDirectInternalControl,
  type OobSentinelReceipt,
} from '../../../kernel/support/oob-custody-trigger.ts'
import type {
  HostOobCarrierCustody,
  HostOobCarrierRole,
  HostOobCollectorCustody,
} from './oob-custody-assembly.ts'

/** One host-minted carrier the round's recorded request planes carried (the assembly's carrier scan). */
export interface DirectInternalRoundCarrier {
  readonly fact: Readonly<HostExchangeFact>
  readonly token: string
  readonly slot: string
  readonly role: HostOobCarrierRole
  readonly custody: HostOobCarrierCustody
}

/** The assembly's own structural-twin rule, request-plane text and host exchange clock (one rule, never a copy). */
export interface DirectInternalAssemblyRules {
  readonly twinOfProbe: (c: DirectInternalRoundCarrier) => boolean
  /** `null`: the exchange's request header plane is unrecorded (no control is assembled from it). */
  readonly requestText: (f: Readonly<HostExchangeFact>) => string | null
  readonly startMs: (f: Readonly<HostExchangeFact>) => number
  readonly endMs: (f: Readonly<HostExchangeFact>) => number
  readonly pathTemplate: (f: Readonly<HostExchangeFact>) => string
  /** The collector's dropped listener receipts over a window (`HostOobCollectorCustody.listenerDropsBetween`). */
  readonly dropsBetween: HostOobCollectorCustody['listenerDropsBetween']
}

/** Receipt kind stamped on a plain (receipt-less) broker callback on the control's own tokens. */
const PLAIN_CALLBACK_KIND = 'callback'
/** The external listener's 3xx hop: a receipt on the probe's own callback, never an internal-listener ingress. */
const EXTERNAL_HOP_KIND = 'redirect_served'

/**
 * The round's single refused-direct-internal candidate: an `internal`-role sentinel carrier on an exchange other than
 * the probe's / inert control's, in the probe's structural slot, sent exactly once. Several candidates fail closed
 * (the host never picks the refused twin over a reached one).
 */
function candidateOf(
  carriers: readonly DirectInternalRoundCarrier[],
  probe: DirectInternalRoundCarrier,
  controlExchangeId: string | null,
  rules: DirectInternalAssemblyRules,
): DirectInternalRoundCarrier | null {
  const own = (c: DirectInternalRoundCarrier): boolean =>
    c.fact.exchangeId === probe.fact.exchangeId || c.fact.exchangeId === controlExchangeId
  const byToken = new Map<string, DirectInternalRoundCarrier>()
  for (const c of carriers)
    if (c.role === 'internal' && !own(c) && rules.twinOfProbe(c)) byToken.set(c.token, c)
  const [only, ...more] = byToken.values()
  return only && more.length === 0 && only.custody.sends === 1 ? only : null
}

/**
 * Every broker record over the control's watch: ALL callbacks on the control exchange's own tokens (any kind, any
 * time: a fresh control token drawing anything is an ingress), every non-3xx receipt any other round token (or a
 * live carrier's host-held redirect sentinel) drew inside `[openMs, closeMs]`, and one `listener_dropped` receipt per
 * receipt run the broker dropped inside it (throttled, or past a token's hit ceiling: the silence is unobserved, never
 * vouched for). Over-inclusion only fails closed.
 */
function listenerReceiptsOf(
  carriers: readonly DirectInternalRoundCarrier[],
  controlFact: Readonly<HostExchangeFact>,
  openMs: number,
  closeMs: number,
  dropsBetween: DirectInternalAssemblyRules['dropsBetween'],
): OobSentinelReceipt[] {
  const sources = new Map<string, Pick<HostOobCarrierCustody, 'hits' | 'receipts'>>()
  const controlTokens = new Set<string>()
  for (const c of carriers) {
    sources.set(c.token, c.custody)
    if (c.fact.exchangeId === controlFact.exchangeId) controlTokens.add(c.token)
    const s = c.custody.redirectSentinel
    if (s) sources.set(s.token, { hits: [], receipts: s.receipts })
  }
  const out: OobSentinelReceipt[] = []
  for (const [token, custody] of sources) {
    if (controlTokens.has(token)) {
      for (const h of custody.hits)
        out.push({ token, receiptKind: PLAIN_CALLBACK_KIND, servedSecretSha256: '', ...h })
      for (const r of custody.receipts ?? []) out.push(receiptOf(token, r))
      continue
    }
    for (const r of custody.receipts ?? [])
      if (r.kind !== EXTERNAL_HOP_KIND && openMs <= r.receivedAtMs && r.receivedAtMs <= closeMs)
        out.push(receiptOf(token, r))
  }
  // One receipt per coalesced drop run (any one fails the silence closed; its count adds nothing).
  for (const d of dropsBetween(openMs, closeMs)) {
    const dropped = { token: '', receiptKind: LISTENER_DROPPED_RECEIPT_KIND, protocol: d.cause }
    out.push({ ...dropped, receivedAtMs: d.atMs, servedSecretSha256: '' })
  }
  return out
}

const receiptOf = (
  token: string,
  r: NonNullable<HostOobCarrierCustody['receipts']>[number],
): OobSentinelReceipt => ({
  token,
  receiptKind: r.kind,
  protocol: r.protocol,
  receivedAtMs: r.receivedAtMs,
  servedSecretSha256: r.servedSecretSha256,
})

/**
 * The kernel's `directInternalControl` from the round's host-recorded carriers, or null (fail closed). The watch
 * closes at the EARLIEST collector read among the round's custody records (every receipt up to it is in hand).
 */
export function directInternalControlOf(
  carriers: readonly DirectInternalRoundCarrier[],
  probe: DirectInternalRoundCarrier,
  controlExchangeId: string | null,
  rules: DirectInternalAssemblyRules,
): OobDirectInternalControl | null {
  const c = candidateOf(carriers, probe, controlExchangeId, rules)
  if (!c || c.fact.status === null) return null
  const startedAtMs = rules.startMs(c.fact)
  const endedAtMs = rules.endMs(c.fact)
  if (!Number.isSafeInteger(startedAtMs) || !Number.isSafeInteger(endedAtMs)) return null
  const requestText = rules.requestText(c.fact)
  if (requestText === null) return null
  const observedUntilMs = Math.min(...carriers.map(x => x.custody.observedUntilMs))
  return {
    exchangeId: c.fact.exchangeId,
    origin: c.fact.origin,
    method: c.fact.method,
    pathTemplate: rules.pathTemplate(c.fact),
    carrierSlot: c.slot,
    sentinelToken: c.token,
    startedAtMs,
    endedAtMs,
    observedUntilMs,
    requestText,
    status: c.fact.status,
    listenerReceipts: listenerReceiptsOf(
      carriers,
      c.fact,
      startedAtMs,
      observedUntilMs,
      rules.dropsBetween,
    ),
  }
}
