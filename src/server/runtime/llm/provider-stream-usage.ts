import type { ProviderSettings } from '../../../domain.ts'
import { decodeSseDeltas } from './provider-stream-inbound.ts'
import { fields } from './provider-stream-scrub.ts'
import { providerTelemetryLabel } from './token-telemetry.ts'

function nonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value !== '' ? value : null
}

export function readFiniteNonNegativeNumber(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) return value
  if (typeof value === 'string' && value.trim()) {
    const parsed = Number(value)
    if (Number.isFinite(parsed) && parsed >= 0) return parsed
  }
  return undefined
}

/**
 * What a call cost, given the cost its usage or generation record reports. With the user's own provider key (`is_byok`)
 * the reported cost is only the router's fee: the upstream's own charge comes on top, and a record without it is no price
 * (`undefined`), so the caller falls back to token rates. Chat usage names the two parts prompt / completions, Responses
 * usage input / output; a generation record carries the upstream charge at its top level.
 */
export function billedCostUsd(
  record: Readonly<Record<string, unknown>> | undefined,
  reportedUsd: number | undefined,
): number | undefined {
  if (reportedUsd === undefined || record?.is_byok !== true) return reportedUsd
  const details = fields(record.cost_details) ?? record
  const sumOf = (input: string, output: string): number | undefined => {
    const inputUsd = readFiniteNonNegativeNumber(details[input])
    const outputUsd = readFiniteNonNegativeNumber(details[output])
    return inputUsd === undefined || outputUsd === undefined ? undefined : inputUsd + outputUsd
  }
  const upstreamUsd =
    readFiniteNonNegativeNumber(details.upstream_inference_cost) ??
    sumOf('upstream_inference_prompt_cost', 'upstream_inference_completions_cost') ??
    sumOf('upstream_inference_input_cost', 'upstream_inference_output_cost')
  return upstreamUsd === undefined ? undefined : reportedUsd + upstreamUsd
}

export interface SseUsageSnapshot {
  /** Total prompt tokens (uncached + cache reads + cache writes). */
  inputTokens: number
  cachedInputTokens: number
  /** Prompt tokens written to the provider prompt cache (cache-write rate); present only when non-zero. */
  cacheWriteInputTokens?: number
  outputTokens: number
}

export class SseUsageAccumulator {
  private rawInputTokens = 0
  private cachedInputTokens = 0
  private outputTokens = 0
  private anthropicCacheRead = 0
  private anthropicCacheWrite = 0
  private openaiCacheWrite = 0
  private reasoningTokens = 0
  private providerReportedCostUsd: number | undefined
  private upstreamProvider: string | null = null
  private responseId: string | null = null
  private streamedDeltaChars = 0

  feedData(data: Record<string, unknown> | '[DONE]' | undefined): void {
    if (!data || data === '[DONE]') return
    for (const { channel, mirrored, part } of decodeSseDeltas(data)) {
      // Signatures are not billed output text; mirrored reasoning is the same text under a second field name.
      if (channel !== 'signature' && !mirrored) this.streamedDeltaChars += part.text.length
    }

    const responseObj = fields(data.response)
    this.upstreamProvider ??=
      providerTelemetryLabel(responseObj?.provider) ?? providerTelemetryLabel(data.provider)
    this.responseId ??= nonEmptyString(responseObj?.id) ?? nonEmptyString(data.id)
    const responseUsage = fields(responseObj?.usage)
    const topUsage = fields(data.usage)
    const choiceUsage = Array.isArray(data.choices)
      ? fields(fields(data.choices[0])?.usage)
      : undefined
    const msgUsage = fields(fields(data.message)?.usage)
    const usage = responseUsage ?? topUsage ?? choiceUsage ?? msgUsage

    const reportedCost = billedCostUsd(
      usage,
      readFiniteNonNegativeNumber(usage?.cost) ??
        readFiniteNonNegativeNumber(usage?.total_cost) ??
        readFiniteNonNegativeNumber(usage?.cost_usd) ??
        readFiniteNonNegativeNumber(responseObj?.cost) ??
        readFiniteNonNegativeNumber(data.cost),
    )
    if (reportedCost !== undefined) {
      if (
        this.providerReportedCostUsd === undefined ||
        reportedCost > this.providerReportedCostUsd
      ) {
        this.providerReportedCostUsd = reportedCost
      }
    }

    if (!usage) return
    const inp = Number(usage.input_tokens ?? usage.prompt_tokens ?? 0)
    const out = Number(usage.output_tokens ?? usage.completion_tokens ?? 0)
    const inputDetails = fields(usage.input_tokens_details)
    const promptDetails = fields(usage.prompt_tokens_details)
    const outputDetails = fields(usage.output_tokens_details)
    const completionDetails = fields(usage.completion_tokens_details)
    const openaiCached = Number(
      inputDetails?.cached_tokens ??
        promptDetails?.cached_tokens ??
        usage.prompt_cache_hit_tokens ??
        usage.cached_tokens ??
        0,
    )
    const msgCached = Number(usage.cache_read_input_tokens ?? 0)
    // Anthropic Messages: `cache_creation_input_tokens` (prompt-cache writes, excluded from `input_tokens`).
    const msgCacheWrite = Number(usage.cache_creation_input_tokens ?? 0)
    // OpenAI-shaped relays (OpenRouter): cache writes reported inside the inclusive prompt-token count.
    const openaiCacheWrite = Number(
      inputDetails?.cache_write_tokens ??
        promptDetails?.cache_write_tokens ??
        inputDetails?.cache_creation_tokens ??
        promptDetails?.cache_creation_tokens ??
        0,
    )
    const reasoning = Number(
      outputDetails?.reasoning_tokens ??
        completionDetails?.reasoning_tokens ??
        usage.reasoning_tokens ??
        usage.thinking_tokens ??
        0,
    )
    if (Number.isFinite(inp) && inp > this.rawInputTokens) this.rawInputTokens = inp
    if (Number.isFinite(out) && out > this.outputTokens) this.outputTokens = out
    if (Number.isFinite(openaiCached) && openaiCached > this.cachedInputTokens)
      this.cachedInputTokens = openaiCached
    if (Number.isFinite(msgCached) && msgCached > this.anthropicCacheRead)
      this.anthropicCacheRead = msgCached
    if (Number.isFinite(msgCacheWrite) && msgCacheWrite > this.anthropicCacheWrite)
      this.anthropicCacheWrite = msgCacheWrite
    if (Number.isFinite(openaiCacheWrite) && openaiCacheWrite > this.openaiCacheWrite)
      this.openaiCacheWrite = openaiCacheWrite
    if (Number.isFinite(reasoning) && reasoning > this.reasoningTokens)
      this.reasoningTokens = reasoning
  }

  reasoningSnapshot(): number {
    return this.reasoningTokens
  }

  reportedCostSnapshot(): number | undefined {
    return this.providerReportedCostUsd
  }

  /** The upstream provider a router (OpenRouter) named on a frame or JSON body; `null` when none did. */
  upstreamProviderSnapshot(): string | null {
    return this.upstreamProvider
  }

  /** The provider's id of this response (`gen-...` on OpenRouter); `null` when no frame carried one. */
  responseIdSnapshot(): string | null {
    return this.responseId
  }

  streamedDeltaCharsSnapshot(): number {
    return this.streamedDeltaChars
  }

  snapshot(protocol: ProviderSettings['protocol'] = 'responses'): SseUsageSnapshot {
    if (protocol === 'messages' && (this.anthropicCacheRead > 0 || this.anthropicCacheWrite > 0)) {
      // Anthropic Messages reports `input_tokens` excluding both `cache_read_input_tokens` and
      // `cache_creation_input_tokens`; total prompt tokens are the sum of all three.
      return {
        inputTokens: this.rawInputTokens + this.anthropicCacheRead + this.anthropicCacheWrite,
        cachedInputTokens: this.anthropicCacheRead,
        ...(this.anthropicCacheWrite > 0
          ? { cacheWriteInputTokens: this.anthropicCacheWrite }
          : {}),
        outputTokens: this.outputTokens,
      }
    }
    const effectiveCached = Math.min(
      this.rawInputTokens,
      Math.max(this.cachedInputTokens, this.anthropicCacheRead),
    )
    const cacheWriteInputTokens = Math.min(
      Math.max(0, this.rawInputTokens - effectiveCached),
      Math.max(this.openaiCacheWrite, this.anthropicCacheWrite),
    )
    return {
      inputTokens: this.rawInputTokens,
      cachedInputTokens: effectiveCached,
      ...(cacheWriteInputTokens > 0 ? { cacheWriteInputTokens } : {}),
      outputTokens: this.outputTokens,
    }
  }
}
