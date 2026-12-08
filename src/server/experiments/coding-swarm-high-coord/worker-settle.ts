/**
 * Experiment `coding-swarm-high-coord` — worker kernel-verdict settlement and persona validation.
 *
 * Scoring invariants (same as the shared floor and `coding-swarm-accelerated`):
 *   - a kernel confirmation scores only with a non-empty `receiptId` (receipt-less confirmations fail closed: counted,
 *     recorded as a `receipt/confirmed_without_receipt` rejection, never scored);
 *   - each receipt id scores at most once run-wide; the board's receipt set is pre-seeded with every deterministic
 *     floor receipt, so agentic mode never re-scores an operation the floor already settled;
 *   - a lead scores at most once (a second confirmation of an already-confirmed lead is counted, never scored).
 */
import { HIGH_COORD_COUNTER } from './coordinator-tools.ts'
import type { RejectionRecord, VerificationLead } from './lead-planner.ts'
import type { SwarmContext } from './escalation-swarm.ts'

export type ToolEffect =
  | { readonly kind: 'none' }
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'rejected'; readonly repeated: boolean }
  | { readonly kind: 'escalate'; readonly note: string }
  | { readonly kind: 'finish'; readonly note: string }

/** Settlement result: the session effect plus the host scoring note surfaced to the worker when not scored. */
export interface Settlement {
  readonly effect: ToolEffect
  readonly scoring?: 'duplicate_receipt' | 'lead_already_confirmed' | 'confirmed_without_receipt'
}

/** The broker's unauthenticated persona id (named in the shared proof-script API preamble). */
export const UNAUTHENTICATED_PERSONA_ID = 'anonymous'

export function settle(
  ctx: SwarmContext,
  lead: VerificationLead,
  oracle: string,
  confirmed: boolean,
  rej: Omit<RejectionRecord, 'oracle' | 'method'>,
  receiptId: string | undefined,
): Settlement {
  const rejected = (r: Omit<RejectionRecord, 'oracle' | 'method'>): ToolEffect => {
    ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.kernel_rejected`)
    const repeated = ctx.board.recordRejection(lead, { oracle, method: lead.method, ...r })
    return { kind: 'rejected', repeated }
  }
  if (!confirmed) return { effect: rejected(rej) }
  const receipt = receiptId?.trim() ?? ''
  if (!receipt) {
    // A confirmation without a host receipt id cannot be audited: fail closed (count, never score).
    ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.confirmed_without_receipt`)
    const effect = rejected({
      pathTemplate: rej.pathTemplate,
      failedStage: 'receipt',
      reasonCode: 'confirmed_without_receipt',
    })
    return { effect, scoring: 'confirmed_without_receipt' }
  }
  if (lead.status === 'confirmed') {
    ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.lead_already_confirmed`)
    return { effect: { kind: 'confirmed' }, scoring: 'lead_already_confirmed' }
  }
  if (!ctx.board.claimReceipt(receipt)) {
    // Already scored (by the floor or an earlier worker): never count twice, and do not re-open the lead.
    ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.duplicate_receipt`)
    return { effect: { kind: 'none' }, scoring: 'duplicate_receipt' }
  }
  ctx.confirmedByOracle[oracle] = (ctx.confirmedByOracle[oracle] ?? 0) + 1
  ctx.board.recordConfirmed(lead, {
    oracle,
    opId: lead.opId ?? `${lead.method} ${lead.pathTemplate}`,
    receiptId: receipt,
  })
  ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.confirmed`)
  return { effect: { kind: 'confirmed' } }
}

/** Valid `http_request` persona ids: the run's configured personas plus the unauthenticated alias. */
export function validPersonaIds(ctx: SwarmContext): string[] {
  const ids = (ctx.rt.personas ?? []).map(p => p.id)
  return ids.includes(UNAUTHENTICATED_PERSONA_ID) ? ids : [...ids, UNAUTHENTICATED_PERSONA_ID]
}
