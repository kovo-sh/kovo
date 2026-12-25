/**
 * Pure multi-step composite chain DAG deduplication & upstream-overlap helpers for the findings store chokepoint
 * (`src/server/storage/repos/findings*.ts`).
 *
 * Extracted from the oversized repository/verifier files to satisfy the monotone size ratchet
 * (`R3-10`) without altering any confirmation semantics or introducing import cycles.
 */
import type { Finding } from '../../../domain.ts'
import { mergeChainFindings } from '../../../report-summary.ts'
import { DEFAULT_ORIGIN_POLICY } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'
import { resolveFindingChainPromotion, withAssessmentSnapshot } from './finding-chain-promotion.ts'
import { rollupRootViolationBlastRadius } from './composite-chain-dedup-root-violation.ts'
import type { HopActorMap, RootViolationFindingLike } from './composite-chain-dedup-root-violation.ts'
import { extractCompositeChainDedupSignature } from './composite-chain-dedup-signature.ts'

export { isGenericSharedAuthOrUtilityEndpoint } from './root-violation-edge.ts'
export { brokerOriginExchangesOf, canonicalAliasOrigin, originPolicyFromBrokerExchanges } from './origin-policy.ts'
export type { BrokerExchangeOriginLike, OriginPolicy } from './origin-policy.ts'
export {
  compositeChainRichnessScore, extractCompositeChainDedupSignature,
} from './composite-chain-dedup-signature.ts'
export type { CompositeChainDedupSignature } from './composite-chain-dedup-signature.ts'
export { classifyRootViolationQuotientPair, planRestoredChainRededup, rollupRootViolationBlastRadius } from './composite-chain-dedup-root-violation.ts'
export type { RootViolationFindingLike } from './composite-chain-dedup-root-violation.ts'

/**
 * Chain-finding merge. When both confirmed findings flow from one equivalent host-anchored `RootViolationEdge`,
 * the higher-impact terminal is promoted (`compareImpactDepth`) and the other terminal is rolled into the
 * primary's `evidence.blastRadius`; otherwise a strictly richer incoming composite upgrades the evidence. Which side
 * won is the pure `resolveFindingChainPromotion` decision (callers that persist the merge read it from there), and the
 * winner's whole assessment snapshot (severity + CVSS triple + rationale + evidence refs) is applied atomically.
 */
export function mergeChainFindingWithCompositeUpgrade(existing: Finding, incoming: Finding, policy: OriginPolicy = DEFAULT_ORIGIN_POLICY): Finding {
  const merged = mergeChainFindings(existing, incoming)
  const promotion = resolveFindingChainPromotion(existing, incoming, policy)
  if (promotion.basis === 'status_rank') return merged
  const inEv = (incoming as Finding & { evidence?: Record<string, unknown> }).evidence
  const exEv = (existing as Finding & { evidence?: Record<string, unknown> }).evidence
  const sharedRoot = promotion.basis === 'root_violation_impact'
  const promote = promotion.kind !== 'unchanged'
  // The winning side's whole assessment (severity + CVSS triple + rationale + evidence refs), never a mix.
  const base = withAssessmentSnapshot(!promote ? merged : {
    ...merged,
    replaySpecId: incoming.replaySpecId ?? merged.replaySpecId,
    verification: incoming.verification,
    reason: incoming.reason,
    impact: incoming.impact,
    ...(inEv ? { evidence: inEv } : {}),
  } as Finding, promotion.snapshot)
  const baseEv = (base as Finding & { evidence?: Record<string, unknown> }).evidence
  // F8: secondary confirmed composite receipts preserved on either side survive the merge (never silently dropped).
  const secondaryEv = mergeSecondaryCompositeReceipts(baseEv, [inEv, exEv])
  if (!sharedRoot) return secondaryEv === baseEv ? base : { ...base, evidence: secondaryEv } as Finding
  const [primary, lateral] = promote ? [incoming, existing] : [existing, incoming]
  const evidence = rollupRootViolationBlastRadius({ ...primary, evidence: secondaryEv ?? null } as RootViolationFindingLike, lateral as RootViolationFindingLike, policy)
  return { ...base, evidence } as Finding
}

/** A distinct confirmed composite proof preserved on the surviving finding (`evidence.secondaryCompositeReceipts[]`). */
interface SecondaryCompositeReceipt {
  readonly chainSignature: string
  readonly chainId: string | null
  readonly hopCount: number
  readonly compositeReceipt: unknown
  readonly compositeVerification?: unknown
  readonly hopActors?: HopActorMap | null
  readonly terminalEndpoint?: string | null
  readonly terminalOracleFamily?: string | null
}

/**
 * Origin- and run-agnostic chain signature of a composite evidence object (hop count + terminal key + sorted
 * non-generic hop keys; never the per-run chainId); `null` without a >=2-hop composite receipt.
 */
export function compositeChainSignatureKey(evidence: Record<string, unknown> | null | undefined): string | null {
  const sig = extractCompositeChainDedupSignature({ origin: null, evidence: evidence ?? null })
  if (!sig || sig.hopCount < 2 || !sig.terminalKey) return null
  return [sig.hopCount, sig.terminalKey, [...sig.nonGenericHopKeys].sort().join(',')].join('|')
}

const secondaryReceiptsOf = (ev: Record<string, unknown> | null | undefined): SecondaryCompositeReceipt[] =>
  Array.isArray(ev?.secondaryCompositeReceipts) ? (ev.secondaryCompositeReceipts as SecondaryCompositeReceipt[]).filter(r => r && typeof r.chainSignature === 'string') : []

/**
 * Union the secondary composite receipts of `sources` into `target`, keyed by
 * chain signature: never duplicating `target`'s primary chain or an already-preserved signature. Returns `target`
 * unchanged (same reference) when nothing new is preserved.
 */
function mergeSecondaryCompositeReceipts(
  target: Record<string, unknown> | undefined,
  sources: ReadonlyArray<Record<string, unknown> | null | undefined>,
): Record<string, unknown> | undefined {
  const primarySig = compositeChainSignatureKey(target)
  const current = secondaryReceiptsOf(target)
  const seen = new Set([primarySig, ...current.map(r => r.chainSignature)])
  const added: SecondaryCompositeReceipt[] = []
  for (const r of sources.flatMap(secondaryReceiptsOf)) {
    if (seen.has(r.chainSignature)) continue
    seen.add(r.chainSignature)
    added.push(r)
  }
  if (added.length === 0) return target
  const secondaryCompositeReceipts = [...current, ...added]
    .sort((a, b) => (b.hopCount - a.hopCount) || (a.chainSignature < b.chainSignature ? -1 : a.chainSignature > b.chainSignature ? 1 : 0))
  return { ...(target ?? {}), secondaryCompositeReceipts }
}
