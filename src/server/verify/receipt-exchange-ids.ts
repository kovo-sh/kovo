/**
 * Composite receipt citation enumeration shared by every receipt consumer (persistence, portable export).
 */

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
