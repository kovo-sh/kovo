import type { UsageCostSource } from '../ports/llm-judge.ts'

/**
 * One served LLM turn's billed usage + latency: the `data.usage` record the v9 durable transcript writer persists on
 * each turn row, and the codec every reader (seam transcript binding, `session-query`) parses it with.
 *
 * `inputTokens` is the provider's prompt total INCLUDING `cachedInputTokens` (cached <= input).
 */
export type Option7TurnUsage = {
  readonly model: string
  readonly durationMs: number
  readonly inputTokens: number
  readonly cachedInputTokens: number
  readonly outputTokens: number
  /** Provider-reported reasoning tokens (part of `outputTokens`); absent when none were reported and on older rows. */
  readonly reasoningTokens?: number
  readonly costUsd: number
  /** Where `costUsd` came from; absent on older rows. */
  readonly costSource?: UsageCostSource
  /** The upstream a router's response stream named; absent when it named none. */
  readonly upstreamProvider?: string
}

/** How far a cost can be trusted, `0` the most; `null` for a value that is no cost source. */
function costSourceRank(source: unknown): number | null {
  const known = source as UsageCostSource
  switch (known) {
    case 'provider_reported':
      return 0
    case 'token_rates':
      return 1
    case 'abort_delta_estimate':
      return 2
    default:
      known satisfies never
      return null
  }
}

/** The source of a sum of two costs: the less certain of them. */
export function costSourceOfSum(
  a: UsageCostSource | undefined,
  b: UsageCostSource | undefined,
): UsageCostSource | undefined {
  return (costSourceRank(a) ?? -1) > (costSourceRank(b) ?? -1) ? a : b
}

const isFiniteNonNegative = (v: unknown): v is number =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0

/** `metadata.usage` as a well-formed `Option7TurnUsage`; `undefined` when absent or malformed (never a partial record). */
export function readTurnUsage(
  metadata: Readonly<Record<string, unknown>> | undefined,
): Option7TurnUsage | undefined {
  const u = metadata?.['usage']
  if (u === null || typeof u !== 'object' || Array.isArray(u)) return undefined
  const r = u as Record<string, unknown>
  const model = r['model']
  if (typeof model !== 'string') return undefined
  const nums = [
    'durationMs',
    'inputTokens',
    'cachedInputTokens',
    'outputTokens',
    'costUsd',
  ] as const
  if (!nums.every(k => isFiniteNonNegative(r[k]))) return undefined
  const reasoningTokens = r['reasoningTokens']
  if (reasoningTokens !== undefined && !isFiniteNonNegative(reasoningTokens)) return undefined
  const { costSource, upstreamProvider } = r
  if (costSource !== undefined && costSourceRank(costSource) === null) return undefined
  if (upstreamProvider !== undefined && typeof upstreamProvider !== 'string') return undefined
  return {
    model,
    durationMs: r['durationMs'] as number,
    inputTokens: r['inputTokens'] as number,
    cachedInputTokens: r['cachedInputTokens'] as number,
    outputTokens: r['outputTokens'] as number,
    ...(reasoningTokens ? { reasoningTokens } : {}),
    costUsd: r['costUsd'] as number,
    ...(costSource ? { costSource: costSource as UsageCostSource } : {}),
    ...(upstreamProvider ? { upstreamProvider } : {}),
  }
}
