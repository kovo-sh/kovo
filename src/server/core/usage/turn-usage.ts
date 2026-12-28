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
  return {
    model,
    durationMs: r['durationMs'] as number,
    inputTokens: r['inputTokens'] as number,
    cachedInputTokens: r['cachedInputTokens'] as number,
    outputTokens: r['outputTokens'] as number,
    ...(reasoningTokens ? { reasoningTokens } : {}),
    costUsd: r['costUsd'] as number,
  }
}
