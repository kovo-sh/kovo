/**
 * Host custody for recorded inline-key webhook deliveries. A recorded body carries the key its signature was computed
 * with, so a test cannot swap in a fresh `mintWebhookKey` value; this stamps the RECORDED key on the host ledger as the
 * prove host stamped the live one (same payload, same run / origin / method / route / exchange binding). The kernel then
 * verifies a real ledger stamp. An entry without an inline key and signature stays unstamped. The mint is ordered before
 * a write only by its clock: a caller that passes none leaves it unstamped, and every such write then vetoes.
 */
import { randomUUID } from 'node:crypto'
import { BASE_TS } from '../../scripts/lib/corpus-entry-builder.mts'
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
  mintedAtMs = 0,
): StampedWebhookTranscript {
  const stamped = entries.map((entry): ReceiptTranscriptEntry => {
    const inline = inlineWebhookSignature(entry.step)
    if (inline === null || !entry.origin) return entry
    const base = { challengeId: `whk_${randomUUID()}`, key: inline.key, mintedAtMs }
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

/** What a corpus case records about its inline webhook key and its exchanges' host clocks (offsets from `BASE_TS`). */
export interface RecordedWebhookCase {
  readonly exchanges: readonly {
    readonly id: string
    readonly startedAtOffsetMs?: number
    readonly endedAtOffsetMs?: number
  }[]
  readonly proofReceipt?: { readonly webhookKeyMintedAtOffsetMs?: number }
}

/** The recorded host clock of the key's mint; `0` (unstamped) when the case records none. */
export function recordedMintClock(c: RecordedWebhookCase): number {
  const offset = c.proofReceipt?.webhookKeyMintedAtOffsetMs
  return offset === undefined ? 0 : BASE_TS + offset
}

/** The entry on one host clock, its step stamped with that clock and the entry's origin, as the host fact log stamps both. */
const onClock = (
  entry: ReceiptTranscriptEntry,
  clock: { readonly startedAt: number; readonly endedAt: number },
): ReceiptTranscriptEntry => ({
  ...entry,
  ...clock,
  step: { ...entry.step, ...(entry.origin ? { origin: entry.origin } : {}), ...clock },
})

/** `entries` on the host clocks the case records; an exchange that records no whole span keeps what it had. */
export function onRecordedClocks(
  entries: readonly ReceiptTranscriptEntry[],
  c: RecordedWebhookCase,
): ReceiptTranscriptEntry[] {
  const recorded = new Map(c.exchanges.map(e => [e.id, e]))
  return entries.map(entry => {
    const { startedAtOffsetMs: start, endedAtOffsetMs: end } = recorded.get(entry.exchangeId) ?? {}
    return start === undefined || end === undefined
      ? entry
      : onClock(entry, { startedAt: BASE_TS + start, endedAt: BASE_TS + end })
  })
}

/** The transcript of a corpus case whose inline webhook keys the host minted, on its recorded clocks. */
export function withRecordedWebhookKeys(
  entries: readonly ReceiptTranscriptEntry[],
  c: RecordedWebhookCase,
  oracle?: HostMintedOracle,
  runId?: string,
): StampedWebhookTranscript {
  return withHostMintedWebhookKeys(
    onRecordedClocks(entries, c),
    oracle,
    runId,
    recordedMintClock(c),
  )
}
