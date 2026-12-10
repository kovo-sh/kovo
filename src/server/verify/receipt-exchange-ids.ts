/**
 * Shared receipt exchange-id bounding for composite proof receipts (`exec-verify` row serialization and the
 * `composite.verify` RPC relay). Bounded by the registered `MAX_PLAN_EXCHANGES` ceiling; the terminal exchange id is
 * ALWAYS retained (a dropped terminal would detach the receipt from the exchange that carries the impact), and any
 * truncation emits explicit structured telemetry instead of silently slicing.
 */
import { MAX_PLAN_EXCHANGES } from '../run-safety-budgets.ts'

/** Structured truncation telemetry for one bounded receipt id list. */
export interface ReceiptExchangeIdTruncation {
  readonly site: string
  readonly cap: number
  readonly total: number
  readonly dropped: number
  readonly terminalRetained: boolean
}

export function emitReceiptExchangeIdTruncation(t: ReceiptExchangeIdTruncation): void {
  console.warn(`[kovo] receipt_exchange_ids_truncated ${JSON.stringify(t)}`)
}

/**
 * Deduplicate (first occurrence wins) and bound receipt exchange ids to `MAX_PLAN_EXCHANGES`, keeping
 * `terminalExchangeId` (appended when absent) even when the cap would otherwise drop it.
 */
export function boundReceiptExchangeIds(
  ids: Iterable<string>,
  terminalExchangeId: string | null,
  site: string,
  onTruncated: (t: ReceiptExchangeIdTruncation) => void = emitReceiptExchangeIdTruncation,
): string[] {
  const terminal = terminalExchangeId?.trim() || null
  const unique = [...new Set([...ids, ...(terminal ? [terminal] : [])])]
  if (unique.length <= MAX_PLAN_EXCHANGES) return unique
  const head = unique
    .filter(id => id !== terminal)
    .slice(0, terminal ? MAX_PLAN_EXCHANGES - 1 : MAX_PLAN_EXCHANGES)
  const kept = terminal ? [...head, terminal] : head
  onTruncated({
    site,
    cap: MAX_PLAN_EXCHANGES,
    total: unique.length,
    dropped: unique.length - kept.length,
    terminalRetained: terminal !== null,
  })
  return kept
}

/** The out-of-hop citation lists of a composite receipt's `terminalImpact` (host-schema shape). */
export interface TerminalImpactCitations {
  readonly preChainControlExchangeIds: readonly string[]
  readonly postChainReadbackExchangeIds: readonly string[]
  readonly textExportCorroborationExchangeIds?: readonly string[] | undefined
}

/**
 * Every exchange id a composite `terminalImpact` cites outside its hops: pre-chain controls, post-chain readbacks, and
 * the dedicated text-export owner-corroboration channel. The ONE enumeration every receipt consumer (row
 * serialization, persistence, portable export) uses, so a citation channel the kernel reads is never dropped downstream.
 */
export function terminalImpactExchangeIds(ti: TerminalImpactCitations): string[] {
  return [
    ...ti.preChainControlExchangeIds,
    ...ti.postChainReadbackExchangeIds,
    ...(ti.textExportCorroborationExchangeIds ?? []),
  ]
}
