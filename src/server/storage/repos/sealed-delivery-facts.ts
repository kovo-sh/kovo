/**
 * The mails and webhooks a round close sealed to the probe that alone caused them (`SealedDeliveryFact`), one run event
 * each. Written before the round's capsule is saved, and read back when the review settles that probe. A row that does not
 * decode throws: it is corrupt, and a delivery is never guessed.
 */
import { z } from 'zod'
import type { SealedDeliveryFact } from '../../core/ports/sealed-effect-witness.ts'
import type { Store } from '../../store.ts'

const SEALED_DELIVERY_EVENT = 'prove.delivery.sealed'

const sealedDeliverySchema = z.strictObject({
  forkId: z.string().min(1),
  causeExchangeId: z.string().min(1),
  plane: z.enum(['smtp', 'webhook']),
  deliveryId: z.string().min(1),
  contentSha256: z.string().length(64),
  link: z.enum(['cause_only_address', 'cause_only_mint']),
}) satisfies z.ZodType<SealedDeliveryFact>

export function recordSealedDeliveries(
  storage: {
    event(runId: string, kind: string, message: string, detail: Record<string, unknown>): unknown
  },
  runId: string,
  facts: readonly SealedDeliveryFact[],
): void {
  for (const fact of facts)
    storage.event(runId, SEALED_DELIVERY_EVENT, 'Delivery sealed to the probe that caused it.', {
      ...fact,
    })
}

export class SealedDeliveryFactsRepository {
  readonly #storage: Pick<Store, 'client'>
  readonly #runId: string

  constructor(storage: Pick<Store, 'client'>, runId: string) {
    this.#storage = storage
    this.#runId = runId
  }

  ofProbe(probeExchangeId: string): readonly SealedDeliveryFact[] {
    return this.#storage.client
      .prepare(
        `SELECT detail FROM events
         WHERE run_id = ? AND kind = ? AND json_extract(detail, '$.causeExchangeId') = ?`,
      )
      .all(this.#runId, SEALED_DELIVERY_EVENT, probeExchangeId)
      .map(({ detail }) => sealedDeliverySchema.parse(JSON.parse(String(detail))))
  }
}
