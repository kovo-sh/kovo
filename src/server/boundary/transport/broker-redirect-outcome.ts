/**
 * How a brokered exchange's last response settled with respect to its redirect. A followed `3xx` whose target the broker
 * refuses is an answer the target really gave: it settles as the exchange's own response (status, `Location`,
 * `Set-Cookie`, body) with the refusal named beside it, and nothing is sent to the refused target.
 */
import type { BrokerLocalDenialCode } from './broker-http.ts'
import type { AdmissionReasonCode } from './request-admission-types.ts'

export type RedirectRefusalCode = AdmissionReasonCode | BrokerLocalDenialCode

export type RedirectOutcome =
  /** The response is no redirect, or one the request asked not to follow. */
  | { readonly kind: 'final' }
  | {
      readonly kind: 'redirect_refused'
      readonly reasonCode: RedirectRefusalCode
      /** The refused target's URL, or the `Location` text no URL could be read from (redacted). */
      readonly refusedTarget: string
    }

export const FINAL_REDIRECT_OUTCOME: RedirectOutcome = Object.freeze({ kind: 'final' })
