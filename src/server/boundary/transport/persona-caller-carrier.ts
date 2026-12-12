/**
 * Caller credential-carrier isolation (C-LIVENESS-CARRIER, split from `persona-auth-custody.ts`): which credential an
 * exchange's verdict belongs to. A prove / explore script may set its OWN credential header beside the persona's vault
 * carrier (an `X-API-Key` or `Authorization` override probing an API-key carrier on a cookie persona). That exchange's
 * `2xx` / `401` answers for the caller's credential, not the persona's vault session: it never confirms the session
 * dead, never re-mints / re-fences / quarantines, and never becomes liveness, escrow or own-principal evidence.
 *
 * The caller-set names come from the broker's wire provenance (`callerAuthHeaderNames`: credential headers on the wire
 * the persona vault did not inject), so the split is structural — the broker's credential vocabulary, not a guess.
 */
import type { CustodyHost } from './persona-custody-host.ts'

/** The slice of a custody exchange the carrier isolation reads (structural: no import of the custody module). */
export interface CarrierExchange {
  readonly handle: string
  readonly method: string
  readonly template: string
  readonly status: number
  /** Lowercased credential headers the caller set beyond the persona vault (empty = vault carrier only). */
  readonly callerAuthHeaders: readonly string[]
}

/** True when the exchange rode ONLY the persona's vault credential carrier (its verdict is the session's evidence). */
export function vaultCarried(x: Pick<CarrierExchange, 'callerAuthHeaders'>): boolean {
  return x.callerAuthHeaders.length === 0
}

/**
 * An expiry on an exchange carrying a caller-set credential override: the rejection is that override's evidence, so
 * the persona session sentinel stops (no fence re-arm, refresh, re-mint, death confirmation or quarantine). Reports it
 * once per exchange and answers `true`; `false` for a vault-only exchange (real session-death handling proceeds).
 */
export function callerCarrierRejected(x: CarrierExchange, host: CustodyHost): boolean {
  if (vaultCarried(x)) return false
  host.event(
    'broker.persona_auth.caller_carrier_rejected',
    `Persona "${x.handle}" ${x.method.toUpperCase()} ${x.template} answered ${x.status} on a caller-set credential; ` +
      'session untouched.',
    {
      persona: x.handle,
      template: x.template,
      status: x.status,
      callerAuthHeaders: [...x.callerAuthHeaders],
    },
  )
  return true
}
