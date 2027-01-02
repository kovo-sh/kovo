/**
 * The host-recorded arms of an `anti_abuse_parity` round and the one reading of a guess's answer. No evaluator judges
 * them: an app that alerts, queues or locks out of band answers a guessing burst like one with no limiter, so the wire
 * cannot tell the two apart. The prove route leaves every sealed round open for the Tier-2 policy review
 * (`verify/coding-prove/projector/anti-abuse-settlement.ts`).
 */
import type {
  AuthCustodyRoute,
  ObservedAuthCustodyFacts,
} from '../../core/http/auth-custody-facts.ts'
import { redirectLocation } from '../support/anti-abuse-readback-control.ts'
import {
  isAuthFailureClass,
  type AntiAbuseWireParityFacts,
} from '../support/anti-abuse-wire-parity.ts'
import { foldStatus, outcomeIsOk } from '../support/typed-outcome.ts'
import type { HostVerifiedExchangeWitness } from '../support/host-exchange-witness.ts'

export type RateLimitHeadersLike = Readonly<Record<string, string>> | null | undefined
export interface AntiAbuseExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly timestampMs?: number | null
  readonly requestHeaders?: RateLimitHeadersLike
  readonly requestBody?: unknown
  readonly responseHeaders?: RateLimitHeadersLike
  readonly responseBody?: string | null
  readonly responseJson?: unknown
  readonly hostWitness?: HostVerifiedExchangeWitness | null
  /** Host-measured ms (<= 1 day), on all burst exchanges or none. */
  readonly latencyMs?: number | null
  /** BH83 prove-host event-order stamps (transport hand-off / response landed); `null` = unstamped. */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
}
/** A readback + its host liveness bracket: the negative control (only the credential slot swapped), then the replay. */
export interface AntiAbuseTokenReadback {
  readonly readback: AntiAbuseExchange
  readonly negativeControl: AntiAbuseExchange | null
  readonly livenessReplay: AntiAbuseExchange | null
}
export interface AntiAbuseParityInput {
  readonly invalidBurst: readonly AntiAbuseExchange[]
  readonly validControl: AntiAbuseExchange | null | undefined
  readonly authCustody: ObservedAuthCustodyFacts | null
  /**
   * C107: a read carrying a control-minted JSON-body token + its bracket; `null`: unsent, never credits. DJ-AFL: on a
   * wire-proven `2xx` / redirect burst, the post-control's session readback + its cookie-ablation bracket (required).
   */
  readonly tokenReadback?: AntiAbuseTokenReadback | null
  /** DJ-AFL: the valid credential sent before the burst (twin of `validControl`) and its session-cookie readback. */
  readonly preControl?: AntiAbuseExchange | null
  readonly preControlReadback?: AntiAbuseTokenReadback | null
  /** DJ-AFL: broker wire custody proving a `2xx` / redirect burst arm a failed guess (`anti-abuse-wire-parity.ts`). */
  readonly wireParity?: AntiAbuseWireParityFacts | null
  /** Host-recorded `GET`s that may render the login form (the drive's priming reads): the hidden fields it declares. */
  readonly loginPageReads?: readonly AntiAbuseExchange[]
}
/**
 * One guess's answer: an auth-denial status, a `2xx` page (the form re-rendered) or a same-origin redirect. Only the first
 * is a failed guess on its own; the others need the wire-parity gate. The host drive shares this one reading.
 */
export type BurstAnswer =
  | { readonly kind: 'auth_denied' }
  | { readonly kind: 'page_2xx' }
  /** `location`: the resolved `origin + pathname + search`. */
  | { readonly kind: 'login_redirect'; readonly location: string }

/** The answer class of one guess (`null`: none of them, never a failed guess). */
export function burstAnswerOf(
  status: number | null,
  location: string | null,
  request: Pick<AuthCustodyRoute, 'origin' | 'path'>,
): BurstAnswer | null {
  const wire = foldStatus(status)
  if (isAuthFailureClass(wire)) return { kind: 'auth_denied' }
  if (outcomeIsOk(wire)) return { kind: 'page_2xx' }
  const target = redirectLocation(status, location, request)
  return target === null ? null : { kind: 'login_redirect', location: target }
}
