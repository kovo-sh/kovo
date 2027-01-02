/**
 * Patch workflow generation: fresh-provider LLM calls with strict JSON decoding for the patch author.
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import type { LlmSpendMeter } from '../core/ports/llm-spend.ts'
import { providerOptionsFor } from '../provider-runtime-policy.ts'
import { redactExactValues, type NamedSecret } from '../redact.ts'
import {
  isProfileHealthy,
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../runtime/llm/model-settings.ts'
import { providerPool, type TelemetryCallback } from '../runtime/llm/provider.ts'
import type { PatchLlmCall } from './patch-workflow-types.ts'

/**
 * Decode one patch-author reply as STRICT JSON (the author prompt demands it). No markdown-fence or prose slicing: a
 * non-JSON reply throws with the decoder's own error, which the author session feeds back verbatim for repair.
 */
export function extractJsonBlock(raw: string): unknown {
  let json: unknown
  try {
    json = JSON.parse(raw)
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err)
    throw new Error(`Patch author reply is not strict JSON (${detail}); send one bare JSON object.`)
  }
  if (json === null || typeof json !== 'object' || Array.isArray(json))
    throw new Error('Patch author reply must be one JSON object.')
  return json
}

export function makeFreshProviderCall(
  profiles: readonly ResolvedModelProfile[],
  scenario: string,
  options: {
    runId?: string
    signal?: AbortSignal
    secrets?: readonly NamedSecret[]
    spend: LlmSpendMeter | undefined
    onTelemetry?: TelemetryCallback
  },
): PatchLlmCall {
  return async ({ systemPrompt, userPrompt }) => {
    const routed = resolveProfilePoolForRole('reasoning', profiles)
    const primary = routed.find(p => isProfileHealthy(p, Date.now())) ?? routed[0]
    const { models, model } = providerPool(
      routed,
      scenario,
      providerOptionsFor(options.runId, 'reasoning', 'patch-author', {
        signal: options.signal,
        secrets: options.secrets,
        spend: options.spend,
        onTelemetry: options.onTelemetry,
        maxCalls: 2,
        thinkingLevel: primary?.thinkingLevel === 'off' ? 'off' : 'high',
      }),
    )
    // Code-bearing prompts (cited source, diffs, tool output): exact-value secret redaction ONLY. Prose `redact()`
    // rewrites ordinary code (`password = ...`, header literals) and clips long text, so the author would echo a
    // `fixBefore` that never matches the file verbatim. The provider egress scrub re-applies exact secrets anyway.
    const stream = models.stream(model, {
      systemPrompt: redactExactValues(systemPrompt, options.secrets),
      messages: [
        {
          role: 'user',
          content: redactExactValues(userPrompt, options.secrets),
          timestamp: Date.now(),
        },
      ],
      tools: [],
    })
    let out = ''
    for await (const ev of stream)
      if (ev.type === 'text_delta' && typeof ev.delta === 'string') out += ev.delta
    const res = await stream.result()
    // A failed provider turn (size ceiling, transport, abort) surfaces its typed reason; never erased into ''.
    if (res.stopReason === 'error' || res.stopReason === 'aborted') {
      options.signal?.throwIfAborted()
      throw new Error(
        `Patch author provider call failed (${res.stopReason}): ${res.errorMessage ?? 'no provider error message'}`,
      )
    }
    if (!out && Array.isArray(res.content)) {
      out = res.content
        .filter(
          (p): p is { type: 'text'; text: string } =>
            p.type === 'text' && typeof p.text === 'string',
        )
        .map(p => p.text)
        .join('')
    }
    return out.trim()
  }
}
