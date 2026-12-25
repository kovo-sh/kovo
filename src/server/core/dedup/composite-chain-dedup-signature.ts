/** Composite chain dedup signature extraction and endpoint/method parsing (split from `composite-chain-dedup.ts`). */
import { mintOperationKey, type CanonicalOperationKey } from '../../protocol/operation-key.ts'
import { normalizeEndpointTemplate } from './finding-fingerprint.ts'
import { isGenericSharedAuthOrUtilityEndpoint } from './root-violation-edge.ts'

const LEADING_VERB_RE = /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE)\s+(.+)$/i

export function normalizeCompositeMethod(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const upper = raw.trim().toUpperCase()
  return upper && upper !== 'ANY' ? upper : null
}

export function parseCompositeEndpoint(
  raw: unknown,
): { endpoint: string; method: string | null } | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  const match = LEADING_VERB_RE.exec(trimmed)
  if (match?.[1] && match[2]?.trim()) {
    return { endpoint: match[2].trim(), method: match[1].toUpperCase() }
  }
  return { endpoint: trimmed, method: null }
}

export interface CompositeChainDedupSignature {
  chainId: string | null
  hopCount: number
  verifiedEdgeCount: number
  isModeA: boolean
  origin: string | null
  terminalMethod: string | null
  terminalNormalizedEndpoint: string | null
  terminalKey: string | null
  nonGenericHopKeys: ReadonlySet<string>
}

export interface RawCompositeHopLike {
  hopId?: unknown
  entityId?: unknown
  target?: { origin?: unknown; method?: unknown; pathAndQuery?: unknown } | null
  exchangeIds?: unknown
  producedCapabilities?: unknown
}

export interface RawCompositeReceiptLike {
  chainId?: unknown
  terminalVulnClass?: unknown
  replayMode?: unknown
  hops?: RawCompositeHopLike[]
  causalEdges?: unknown[]
  terminalImpact?: { terminalHopId?: unknown; terminalExchangeId?: unknown } | null
}

export function extractCompositeChainDedupSignature(input: {
  origin?: string | null
  evidence?: Record<string, unknown> | null
  compositeReceipt?: unknown
  compositeVerification?: unknown
  hostExchanges?: ReadonlyMap<
    string,
    { origin?: string; method?: string | null; pathAndQuery?: string }
  >
}): CompositeChainDedupSignature | null {
  const ev = input.evidence && typeof input.evidence === 'object' ? input.evidence : undefined
  const receipt = (input.compositeReceipt ?? ev?.compositeReceipt) as
    | RawCompositeReceiptLike
    | undefined
  if (
    !receipt ||
    typeof receipt !== 'object' ||
    !Array.isArray(receipt.hops) ||
    !receipt.hops.length
  )
    return null
  const ver = (input.compositeVerification ?? ev?.compositeVerification) as
    | { terminalEndpoint?: unknown; verifiedEdges?: unknown[] }
    | undefined
  const chainId =
    typeof receipt.chainId === 'string' && receipt.chainId.trim() ? receipt.chainId.trim() : null
  const hopCount = receipt.hops.length
  const verifiedEdgeCount = Array.isArray(ver?.verifiedEdges)
    ? ver.verifiedEdges.length
    : Array.isArray(receipt.causalEdges)
      ? receipt.causalEdges.length
      : 0

  const nonGenericHopKeys = new Set<CanonicalOperationKey>()
  for (const hop of receipt.hops) {
    let rawPath: unknown = hop?.target?.pathAndQuery
    let rawMethod: unknown = hop?.target?.method
    if (input.hostExchanges && Array.isArray(hop?.exchangeIds)) {
      for (const exId of hop.exchangeIds) {
        const ex = typeof exId === 'string' ? input.hostExchanges.get(exId) : undefined
        if (ex?.pathAndQuery) {
          rawPath = ex.pathAndQuery
          rawMethod = ex.method ?? rawMethod
          break
        }
      }
    }
    const parsed = parseCompositeEndpoint(rawPath)
    if (!parsed) continue
    const normalizedEndpoint = normalizeEndpointTemplate(parsed.endpoint)
    const method = parsed.method ?? normalizeCompositeMethod(rawMethod)
    const key = mintOperationKey({ method, endpoint: normalizedEndpoint })
    if (!isGenericSharedAuthOrUtilityEndpoint(normalizedEndpoint)) nonGenericHopKeys.add(key)
  }

  const termHopId =
    typeof receipt.terminalImpact?.terminalHopId === 'string'
      ? receipt.terminalImpact.terminalHopId
      : null
  const termHop =
    (termHopId ? receipt.hops.find(h => h?.hopId === termHopId) : undefined) ??
    receipt.hops[receipt.hops.length - 1]
  const termEx =
    typeof receipt.terminalImpact?.terminalExchangeId === 'string' && input.hostExchanges
      ? input.hostExchanges.get(receipt.terminalImpact.terminalExchangeId)
      : undefined
  const termParsed =
    parseCompositeEndpoint(ver?.terminalEndpoint) ??
    parseCompositeEndpoint(ev?.terminalEndpoint) ??
    parseCompositeEndpoint(termEx?.pathAndQuery) ??
    parseCompositeEndpoint(termHop?.target?.pathAndQuery)
  const terminalNormalizedEndpoint = termParsed
    ? normalizeEndpointTemplate(termParsed.endpoint)
    : null
  const terminalMethod =
    termParsed?.method ??
    normalizeCompositeMethod(termEx?.method) ??
    normalizeCompositeMethod(termHop?.target?.method) ??
    null
  const terminalKey = terminalNormalizedEndpoint
    ? mintOperationKey({ method: terminalMethod, endpoint: terminalNormalizedEndpoint })
    : null
  if (
    terminalKey &&
    terminalNormalizedEndpoint &&
    !isGenericSharedAuthOrUtilityEndpoint(terminalNormalizedEndpoint)
  ) {
    nonGenericHopKeys.add(terminalKey)
  }
  return {
    chainId,
    hopCount,
    verifiedEdgeCount,
    isModeA: receipt.replayMode === 'fresh_clean_replay',
    origin: input.origin?.trim() || null,
    terminalMethod,
    terminalNormalizedEndpoint,
    terminalKey,
    nonGenericHopKeys,
  }
}

export function compositeChainRichnessScore(
  sig: CompositeChainDedupSignature | null | undefined,
): number {
  return sig ? sig.hopCount * 100 + sig.verifiedEdgeCount * 10 + (sig.isModeA ? 5 : 0) : 0
}
