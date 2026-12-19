/**
 * Host-only pre-redaction custody of one rendered-visit broker exchange (Canary-10 v8 Host #2). The wire tap binds
 * the broker's `onRawResponse` capture to the exchange object it hands its record sink; the run's host fact-log
 * recorder takes it once, so `HostFactLog` stamps the wire's own body + headers (redaction markers are longer than the
 * secrets they replace: a redacted body never matches the wire `Content-Length`) exactly as `live-egress.ts` does for
 * `kovo.get` hops. Raw bytes never ride `WireTapEvent` / `WireTapRecord`: every LLM-facing browser surface keeps
 * reading the redacted `exchange`. Keyed weakly by exchange identity, so an untaken capture dies with its exchange.
 */
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type { RawUpstreamResponse } from './wire-tap-page-response.ts'

const custody = new WeakMap<BrokerExchangeResult, RawUpstreamResponse>()

/** Bind the broker's pre-redaction capture (none when the broker delivered no fail-closed capture) to its exchange. */
export function bindVisitRawCustody(
  exchange: BrokerExchangeResult,
  raw: RawUpstreamResponse | null,
): void {
  if (raw) custody.set(exchange, raw)
}

/** Take (and release) the pre-redaction capture bound to `exchange`; `null` when the wire tap bound none. */
export function takeVisitRawCustody(exchange: BrokerExchangeResult): RawUpstreamResponse | null {
  const raw = custody.get(exchange) ?? null
  custody.delete(exchange)
  return raw
}

/** Read the pre-redaction capture bound to `exchange` WITHOUT releasing it (the fact-log recorder still takes it). */
export function peekVisitRawCustody(exchange: BrokerExchangeResult): RawUpstreamResponse | null {
  return custody.get(exchange) ?? null
}
