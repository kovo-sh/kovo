/**
 * Host custody for recorded inline-key webhook deliveries. A recorded body carries the key its signature was computed
 * with, so a test cannot swap in a fresh `mintWebhookKey` value; this stamps the RECORDED key on the host ledger as the
 * prove host stamped the live one (same payload, same run / origin / method / route / exchange binding). The kernel then
 * verifies a real ledger stamp. An entry without an inline key and signature stays unstamped.
 */
import { randomUUID } from 'node:crypto'
import { inlineWebhookSignature } from '../../src/server/kernel/causal/adapters/webhook-causal-adapter.ts'
import { exactPathnameOf } from '../../src/server/kernel/support/origin-and-body-primitives.ts'
import {
  defaultHostMintedOracle,
  type HostMintedOracle,
  type ReceiptTranscriptEntry,
} from '../../src/server/proof-receipt.ts'

export interface StampedWebhookTranscript {
  readonly runId: string
  readonly entries: ReceiptTranscriptEntry[]
}

/** The transcript of one run whose inline webhook keys the host minted. */
export function withHostMintedWebhookKeys(
  entries: readonly ReceiptTranscriptEntry[],
  oracle: HostMintedOracle = defaultHostMintedOracle,
  runId = `webhook_key_run_${randomUUID()}`,
): StampedWebhookTranscript {
  const stamped = entries.map((entry): ReceiptTranscriptEntry => {
    const inline = inlineWebhookSignature(entry.step)
    if (inline === null || !entry.origin) return entry
    const base = { challengeId: `whk_${randomUUID()}`, key: inline.key, mintedAtMs: 0 }
    const root = oracle.ledger.mintStamp({ runId, oracleId: 'webhook_key' }, base, {
      stampId: base.challengeId,
      mintedAtMs: base.mintedAtMs,
    })
    const bound = oracle.bindWebhookKeyToExchange(
      { ...base, nonceStamp: root },
      {
        origin: entry.origin,
        method: entry.step.method,
        route: exactPathnameOf(entry.step.pathAndQuery ?? entry.step.route ?? '/'),
        exchangeId: entry.exchangeId,
      },
    )
    if (bound === null) throw new Error(`webhook key stamp refused for ${entry.exchangeId}`)
    return { ...entry, hostWebhookKey: bound }
  })
  return { runId, entries: stamped }
}
