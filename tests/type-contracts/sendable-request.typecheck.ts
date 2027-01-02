/**
 * Compile-time suite (type-only; never executed): a recorded request is replayed only once `SendableRequest.of` let it
 * through. Checked by `tsconfig.json` and `tsconfig.strict.json`.
 */
import {
  replayRequestOf,
  swappedRequestOf,
} from '../../src/server/verify/coding-prove/prove-control-replay.ts'
import { HostHop } from '../../src/server/verify/coding-prove/prove-host-hop.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { SendableRequest } from '../../src/server/verify/coding-prove/prove-sendable-request.ts'

declare const exchange: RecordedProveExchange
declare const sendable: SendableRequest

export const replayed = replayRequestOf(sendable)
export const swapped = swappedRequestOf(sendable, [])
// @ts-expect-error a recorded exchange nobody asked about
export const plain = replayRequestOf(exchange)
// @ts-expect-error the same, with swaps
export const plainSwapped = swappedRequestOf(exchange, [])
// @ts-expect-error an object made by hand
export const byHand = replayRequestOf({ exchange })
// @ts-expect-error a refusal is no request
export const unasked = replayRequestOf(SendableRequest.of(exchange))
// @ts-expect-error only `of` makes one
export const constructed = new SendableRequest(exchange)
// @ts-expect-error a hop says how its request text was kept
export const unstated = new HostHop({ kind: 'unstamped', reason: 'cdp_observed' })
