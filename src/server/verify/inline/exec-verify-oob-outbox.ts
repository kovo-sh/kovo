/**
 * DA2-L08 P0-1: run-scoped outbox for claim-once OOB promotions.
 *
 * `OobRelay.promoteLate()` marks a subscription `promoted` exactly once, so a promotion whose
 * conversion into a finding hits a transient storage error (SQLITE_BUSY, closed handle, I/O) can
 * never be re-observed from the relay. Every such promotion is parked here, unacked, and retried at
 * the head of each later conversion pass; it leaves the outbox only after the conversion settles
 * (finding written, or a terminal typed rejection). Every deferral emits `oob.promotion_write_deferred`
 * telemetry, and residue left at drain end surfaces as an explicit report coverage gap.
 */
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import type { Store } from '../../store.ts'

export type OobPromotion = ReturnType<CanaryBroker['promoteLate']>[number]

/** Where the transient failure interrupted the conversion of a claimed promotion. */
export type OobOutboxDeferPhase = 'run_lookup' | 'convert'

interface OutboxEntry {
  readonly promotion: OobPromotion
  attempts: number
  lastError: string
}

function errorText(error: unknown): string {
  if (error instanceof Error) {
    const code = (error as { code?: unknown }).code
    return typeof code === 'string' && code ? `${error.message} [${code}]` : error.message
  }
  return String(error)
}

export class OobPromotionOutbox {
  /** runId → subscriptionId → unacked claimed promotion (bounded by the relay's per-run subscriptions). */
  private readonly byRun = new Map<string, Map<string, OutboxEntry>>()

  /** Snapshot the run's unacked promotions (left in place) so the caller retries them before new ones. */
  unackedPromotions(runId: string): OobPromotion[] {
    const entries = this.byRun.get(runId)
    return entries ? [...entries.values()].map(entry => entry.promotion) : []
  }

  /** Clear a promotion once its conversion settled (finding written or terminal typed rejection). */
  ack(runId: string, subscriptionId: string): void {
    const entries = this.byRun.get(runId)
    if (!entries) return
    entries.delete(subscriptionId)
    if (entries.size === 0) this.byRun.delete(runId)
  }

  /** Park claimed promotions that failed to convert; emits deferral telemetry for each. */
  defer(
    storage: Store,
    runId: string,
    promotions: readonly OobPromotion[],
    phase: OobOutboxDeferPhase,
    error: unknown,
  ): void {
    let entries = this.byRun.get(runId)
    if (!entries) {
      entries = new Map()
      this.byRun.set(runId, entries)
    }
    const message = errorText(error)
    for (const promotion of promotions) {
      const subscriptionId = promotion.subscription.id
      const entry = entries.get(subscriptionId) ?? { promotion, attempts: 0, lastError: message }
      entry.attempts += 1
      entry.lastError = message
      entries.set(subscriptionId, entry)
      emitDeferred(storage, runId, promotion, phase, entry, entries.size)
    }
  }

  /** Count of claimed promotions still awaiting a confirmed write for `runId`. */
  unacked(runId: string): number {
    return this.byRun.get(runId)?.size ?? 0
  }

  /** Deterministic per-run disposal (R7). */
  clear(runId: string): void {
    this.byRun.delete(runId)
  }
}

function emitDeferred(
  storage: Store,
  runId: string,
  promotion: OobPromotion,
  phase: OobOutboxDeferPhase,
  entry: OutboxEntry,
  unacked: number,
): void {
  const { subscription } = promotion
  const detail = {
    canaryId: subscription.canaryId,
    subscriptionId: subscription.id,
    phase,
    attempts: entry.attempts,
    error: entry.lastError,
    unacked,
  }
  try {
    storage.event(
      runId,
      'oob.promotion_write_deferred',
      `OOB promotion for canary ${subscription.canaryId} deferred (${phase}, attempt ${entry.attempts}): ${entry.lastError}`,
      detail,
    )
  } catch (eventError) {
    // The store itself is failing: the outbox still holds the promotion; surface on stderr.
    console.warn(
      `[oob] promotion ${subscription.id} deferred (${phase}, attempt ${entry.attempts}): ${entry.lastError}; ` +
        `event not recorded: ${errorText(eventError)}`,
    )
  }
}
