/**
 * The prove host's readings of one recorded exchange (`layer: verify`), each a projection of the canonical wire fold
 * (`protocol/wire-outcome.ts`: `foldOutcome`, `writeAccepted`, `authDenialOf`). They only select, send and cite; the
 * kernel re-judges every exchange on its sealed view.
 */
import {
  authDenialOf,
  foldOutcome,
  outcomeIsClientRejection,
  outcomeIsOk,
  outcomeIsRedirect,
  writeAccepted,
  type AuthDenial,
  type OutcomeExchange,
} from '../../../protocol/wire-outcome.ts'

const WIRE_ONLY = { envelope: false } as const

/** A wire-credited auth denial: `401` / `403` or a login / SSO redirect, never a denial read out of a `2xx` body. */
export const wireAuthDenialOf = (ex: OutcomeExchange): AuthDenial =>
  authDenialOf(foldOutcome(ex, WIRE_ONLY))

/** A `2xx` on the wire alone: an error member in its envelope may still sit beside served data. */
export const isWireOk = (ex: OutcomeExchange): boolean => outcomeIsOk(foldOutcome(ex, WIRE_ONLY))

/**
 * A write the wire proves the app refused, so it created nothing: any `4xx`, or a login / SSO redirect. A `5xx`, any
 * other `3xx` and a refusal only a `2xx` body states may each have committed.
 */
export const isWireRefusedWrite = (ex: OutcomeExchange): boolean =>
  outcomeIsClientRejection(foldOutcome(ex, WIRE_ONLY)) || wireAuthDenialOf(ex).kind === 'denied'

/** A `2xx` its own envelope does not contradict. */
export const isServedOk = (ex: OutcomeExchange): boolean => outcomeIsOk(foldOutcome(ex))

/** A served exchange, or a write answered by a Post-Redirect-Get bounce. */
export const isServedOrPrg = (ex: OutcomeExchange): boolean =>
  isServedOk(ex) || writeAccepted(ex).kind === 'post_redirect_get'

/**
 * A write whose effect other evidence proves (a DB insert, an owner readback): any `2xx` / `3xx` that states no auth
 * denial, on the wire or in its envelope. Wider than `writeAccepted` on purpose, like the kernel's own insert-stage
 * reading: a queued `202` or a cross-origin redirect may still have landed the row. A login redirect never counts.
 */
export function mayHaveLandedWrite(ex: OutcomeExchange): boolean {
  const wire = foldOutcome(ex, WIRE_ONLY)
  return (
    (outcomeIsOk(wire) || outcomeIsRedirect(wire)) &&
    authDenialOf(foldOutcome(ex)).kind === 'not_denied'
  )
}
