/**
 * Caller credential-carrier isolation (C-LIVENESS-CARRIER, split from `persona-auth-custody.ts`): which credential an
 * exchange's verdict belongs to. A prove / explore script may set its OWN credential header beside the persona's vault
 * carrier (an `X-API-Key` or `Authorization` override probing an API-key carrier on a cookie persona). That exchange's
 * `2xx` / `401` answers for the caller's credential, not the persona's vault session: it never confirms the session
 * dead, never re-mints / re-fences / quarantines, and never becomes liveness, escrow or own-principal evidence.
 *
 * The same holds for a hop the broker sent WITHOUT the persona's credential (a document load of a header-only persona):
 * its `401` answers for that omission, even when the session jar added an incidental cookie.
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
  /** Lowercased vault headers the broker left out of a hop that carried no persona credential (empty = none). */
  readonly withheldAuthHeaders: readonly string[]
}

/** True when the exchange rode ONLY the persona's vault credential carrier (its verdict is the session's evidence). */
export function vaultCarried(
  x: Pick<CarrierExchange, 'callerAuthHeaders' | 'withheldAuthHeaders'>,
): boolean {
  return x.callerAuthHeaders.length === 0 && x.withheldAuthHeaders.length === 0
}

/**
 * An expiry on an exchange carrying a caller-set credential override, or none of the persona's: no session evidence, so
 * the persona session sentinel stops (no fence re-arm, refresh, re-mint, death confirmation or quarantine). Reports it
 * once per exchange and answers `true`; `false` for a vault-only exchange (real session-death handling proceeds).
 */
export function callerCarrierRejected(x: CarrierExchange, host: CustodyHost): boolean {
  if (vaultCarried(x)) return false
  if (x.callerAuthHeaders.length === 0) {
    host.event(
      'broker.persona_auth.withheld_carrier_rejected',
      `Persona "${x.handle}" ${x.method.toUpperCase()} ${x.template} answered ${x.status} to a document load without ` +
        'its credential; session untouched.',
      {
        persona: x.handle,
        template: x.template,
        status: x.status,
        withheldAuthHeaders: [...x.withheldAuthHeaders],
      },
    )
    return true
  }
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
