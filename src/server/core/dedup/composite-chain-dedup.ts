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
import { compareImpactDepth, extractRootViolationEdge, isGenericSharedAuthOrUtilityEndpoint, rootViolationEdgeKey } from './root-violation-edge.ts'
import { dedupe, rootViolationQuotient } from './spi.ts'
import { isSameTerminalCompositeClassCompatible } from './composite-chain-dedup-class-compat.ts'
import { chainFindingSubject, rollupRootViolationBlastRadius } from './composite-chain-dedup-root-violation.ts'
import type { HopActorMap, RootViolationFindingLike } from './composite-chain-dedup-root-violation.ts'
import {
  compositeChainRichnessScore, compositeMethodsCompatible, extractCompositeChainDedupSignature,
  extractRowCompositeSignature, setIntersectionCount, classifyCompositeChainOverlap,
} from './composite-chain-dedup-signature.ts'
import type { CompositeChainDedupSignature } from './composite-chain-dedup-signature.ts'

export { isGenericSharedAuthOrUtilityEndpoint } from './root-violation-edge.ts'
export { brokerOriginExchangesOf, canonicalAliasOrigin, originPolicyFromBrokerExchanges, originPolicyFromVerifyTranscript } from './origin-policy.ts'
export type { BrokerExchangeOriginLike, OriginPolicy } from './origin-policy.ts'
export {
  classifyCompositeChainOverlap, compositeChainRichnessScore, extractCompositeChainDedupSignature, extractRowCompositeSignature,
} from './composite-chain-dedup-signature.ts'
export type { CompositeChainDedupSignature, CompositeChainOverlapDecision } from './composite-chain-dedup-signature.ts'
export { classifyRootViolationQuotientPair, planRestoredChainRededup, rollupRootViolationBlastRadius } from './composite-chain-dedup-root-violation.ts'
export type { RootViolationFindingLike } from './composite-chain-dedup-root-violation.ts'
export { isSameTerminalCompositeClassCompatible } from './composite-chain-dedup-class-compat.ts'

/** Serialized anchored root-edge key of a chain finding for live frontier closure (`null` when unanchored). */
export function chainFindingRootViolationKey(f: RootViolationFindingLike): string | null {
  return rootViolationEdgeKey(extractRootViolationEdge(chainFindingSubject(f)))
}

/**
 * Chain-finding merge. When both confirmed findings flow from one equivalent host-anchored `RootViolationEdge`,
 * the higher-impact terminal is promoted (`compareImpactDepth`) and the other terminal is rolled into the
 * primary's `evidence.blastRadius`; otherwise a strictly richer incoming composite upgrades the evidence.
 */
export function mergeChainFindingWithCompositeUpgrade(existing: Finding, incoming: Finding, policy: OriginPolicy = DEFAULT_ORIGIN_POLICY): Finding {
  const merged = mergeChainFindings(existing, incoming)
  if (existing.status !== 'confirmed' || incoming.status !== 'confirmed') return merged
  const inEv = (incoming as Finding & { evidence?: Record<string, unknown> }).evidence
  const exEv = (existing as Finding & { evidence?: Record<string, unknown> }).evidence
  const inSubject = chainFindingSubject(incoming), exSubject = chainFindingSubject(existing)
  const sharedRoot = rootViolationQuotient.matches(inSubject, exSubject, { origin: policy })
  const inScore = compositeChainRichnessScore(extractCompositeChainDedupSignature({ origin: incoming.origin, evidence: inEv }))
  const exScore = compositeChainRichnessScore(extractCompositeChainDedupSignature({ origin: existing.origin, evidence: exEv }))
  const promote = sharedRoot ? compareImpactDepth(inSubject, exSubject) > 0 : inScore > exScore
  const base = !promote ? merged : {
    ...merged,
    replaySpecId: incoming.replaySpecId ?? merged.replaySpecId,
    verification: incoming.verification,
    reason: incoming.reason,
    impact: incoming.impact,
    ...(inEv ? { evidence: inEv } : {}),
  } as Finding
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

/** Bound on preserved secondary composite receipts per finding (mirrors the blast-radius rollup bound). */
const MAX_SECONDARY_COMPOSITE_RECEIPTS = 16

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
    .slice(0, MAX_SECONDARY_COMPOSITE_RECEIPTS)
  return { ...(target ?? {}), secondaryCompositeReceipts }
}

export function matchesSameClassCompositeDuplicateRow(
  candidateOrigin: string,
  candidateSig: CompositeChainDedupSignature | null,
  row: { finding: Finding; sourceOrigins?: readonly string[] | null },
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): { matched: boolean; rowSig: CompositeChainDedupSignature | null } {
  if (!candidateSig || candidateSig.hopCount < 2) return { matched: false, rowSig: null }
  const rowSig = extractRowCompositeSignature(row)
  if (!rowSig || rowSig.hopCount < 2) return { matched: false, rowSig }
  const originsEquivalent = dedupe(
    { origin: candidateOrigin },
    { origin: row.finding.origin, sourceOrigins: row.sourceOrigins },
    { origin: policy },
  ).duplicate
  const decision = classifyCompositeChainOverlap(candidateSig, rowSig, {
    originsEquivalent,
    vulnClassesEquivalent: true,
  })
  return { matched: decision === 'collapse_in_place', rowSig }
}

/**
 * Same-terminal cross-class composite duplicate (store chokepoint): two >=2-hop composites with DIFFERENT CWEs collapse
 * only when both CWEs are same-terminal compatible (`isSameTerminalCompositeClassCompatible`: authz / privesc /
 * economic / integrity forgery; injection-class CWEs never), the terminals are the exact same route + method on
 * policy-equivalent origins, and the two chains SHARE a real (non-generic) upstream hop. Different classes reaching one
 * terminal over fully disjoint upstream routes are distinct defects and never collapse.
 */
export function matchesSameTerminalCrossClassCompositeRow(
  candidate: { origin: string; cwe?: string | null },
  candidateSig: CompositeChainDedupSignature | null,
  row: { finding: Finding; sourceOrigins?: readonly string[] | null },
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): { matched: boolean; rowSig: CompositeChainDedupSignature | null } {
  if (!candidateSig || candidateSig.hopCount < 2) return { matched: false, rowSig: null }
  if (!isSameTerminalCompositeClassCompatible({ cwe: row.finding.cwe }, { cwe: candidate.cwe })) return { matched: false, rowSig: null }
  const rowSig = extractRowCompositeSignature(row)
  const sameTerminal = Boolean(rowSig && rowSig.hopCount >= 2
    && candidateSig.terminalNormalizedEndpoint && candidateSig.terminalNormalizedEndpoint === rowSig.terminalNormalizedEndpoint
    && !isGenericSharedAuthOrUtilityEndpoint(candidateSig.terminalNormalizedEndpoint)
    && compositeMethodsCompatible(candidateSig.terminalMethod, rowSig.terminalMethod))
  if (!rowSig || !sameTerminal || setIntersectionCount(candidateSig.upstreamNonGenericKeys, rowSig.upstreamNonGenericKeys) === 0) return { matched: false, rowSig }
  const originsEquivalent = dedupe(
    { origin: candidate.origin },
    { origin: row.finding.origin, sourceOrigins: row.sourceOrigins },
    { origin: policy },
  ).duplicate
  return { matched: originsEquivalent, rowSig }
}

export function sortChainDuplicateRows<T extends { id: string; finding: Finding }>(
  matches: T[],
  statusOrder: Readonly<Record<Finding['status'], number>>,
  sigLookup: (row: T) => CompositeChainDedupSignature | null,
): T[] {
  return matches.sort((a, b) =>
    (statusOrder[a.finding.status] - statusOrder[b.finding.status])
    || (compositeChainRichnessScore(sigLookup(b)) - compositeChainRichnessScore(sigLookup(a))),
  )
}
