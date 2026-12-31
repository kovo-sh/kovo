/**
 * How one intercepted page hop ended, as its site is told ({@link WireTapDelivery}). A hop the app refused at its CORS
 * preflight never left, in Chromium or here, so nothing of it can be lost; one handed to the broker without an answer
 * may have reached the app. The two are told apart by whether the send was dispatched, never by an error's text.
 */
import type { BrokerExchangeResult } from '../transport/broker.ts'
import { CorsPreflightRefused } from './cors-fulfill-parity.ts'
import type { WireTapCapturedFrame } from './wire-tap.ts'

export type WireTapDelivery =
  | {
      readonly kind: 'answered'
      readonly exchange: BrokerExchangeResult
      /** Present when the site installed a capture sink and the request was operation-bearing. */
      readonly frame?: WireTapCapturedFrame
      /** The raw 3xx target Chromium is handed with this document's response (`null`: it follows none). */
      readonly redirect: URL | null
    }
  /** The app's preflight answer does not permit the request: Chromium never sends one either. */
  | { readonly kind: 'preflight_refused'; readonly error: CorsPreflightRefused }
  /** The host never sent the request (unknown cookies, a refusing pre-send gate, a preflight with no answer). */
  | { readonly kind: 'host_refused'; readonly error: unknown }
  /** Handed to the broker, and the page got no whole answer: the app may have acted on it. */
  | { readonly kind: 'broker_unanswered'; readonly error: unknown }

export type WireTapUndelivered = Exclude<WireTapDelivery, { readonly kind: 'answered' }>

/** The delivery of a hop that failed with `error`; `dispatched`: its own request had been handed to the broker. */
export function undeliveredOf(error: unknown, dispatched: boolean): WireTapUndelivered {
  if (dispatched) return { kind: 'broker_unanswered', error }
  if (error instanceof CorsPreflightRefused) return { kind: 'preflight_refused', error }
  return { kind: 'host_refused', error }
}

/** The broker exchange of an answered hop, else `null`. */
export const answeredExchangeOf = (event: {
  readonly delivery: WireTapDelivery
}): BrokerExchangeResult | null =>
  event.delivery.kind === 'answered' ? event.delivery.exchange : null
