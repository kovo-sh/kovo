/**
 * Host custody of a recorded response the fact log could keep only in part (layer `verify`): its body was binary, so
 * `octetFaithfulResponseBody` spelled each octet no UTF-8 text holds as `?` (a WebSocket frame: its bytes as base64) and
 * the fact alone no longer says a value was lost. The recorder that held the bytes says so here, once, as the fact lands.
 *
 * Kept beside the frozen fact and keyed on it (a `WeakMap`, as `fact-credential-custody.ts`): disposed with its run log.
 */
import type { HostExchangeFact } from '../host-fact-log.ts'

const FACT_RESPONSE_BINARY = new WeakMap<Readonly<HostExchangeFact>, true>()

/** Record that `fact`'s response body was binary on the wire. Write-once: nothing ever clears it. */
export function recordFactResponseBinary(fact: Readonly<HostExchangeFact>): void {
  FACT_RESPONSE_BINARY.set(fact, true)
}

/** Whether `fact`'s response body was binary on the wire, so its recorded text may miss a value it held. */
export function isFactResponseBinary(fact: Readonly<HostExchangeFact>): boolean {
  return FACT_RESPONSE_BINARY.has(fact)
}
