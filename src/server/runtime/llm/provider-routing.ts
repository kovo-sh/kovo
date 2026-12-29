/**
 * Optional OpenRouter provider routing of a model profile (`ProviderSettings.providerRouting`): the `model_profiles`
 * column codec, and the one place that puts it on the wire as OpenRouter's standard `provider` request field;
 * plus the lookup of the upstream provider that served a finished generation.
 */
import { type ProviderRouting, providerRoutingSchema } from '../../../domain.ts'
import { OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS } from '../../core/budgets/run-safety-budgets-llm.ts'
import type { LlmCallRates, LlmSpendMeter } from '../../core/ports/llm-spend.ts'
import type { AttemptUsageSettlement, ProviderConfig } from './provider-core-options.ts'
import { redactProviderText } from './provider-stream-scrub.ts'
import { readFiniteNonNegativeNumber } from './provider-stream-usage.ts'
import { providerTelemetryLabel, type ProviderUsageTelemetryInput } from './token-telemetry.ts'

const OPENROUTER_ORIGIN = 'https://openrouter.ai'

/** `routing` when it sets at least one preference, else `null` (no routing). */
function configuredRouting(routing: ProviderRouting | null | undefined): ProviderRouting | null {
  if (!routing) return null
  return Object.values(routing).some(preference => preference !== undefined) ? routing : null
}

/** The `provider_routing` column value; schema key order makes equal routings equal strings. */
export function serializeProviderRouting(
  routing: ProviderRouting | null | undefined,
): string | null {
  const configured = configuredRouting(routing)
  return configured === null ? null : JSON.stringify(providerRoutingSchema.parse(configured))
}

/** A stored `provider_routing` value; `invalid` is never read as "no routing". */
export type StoredProviderRouting =
  | { readonly kind: 'valid'; readonly routing: ProviderRouting | null }
  | { readonly kind: 'invalid'; readonly message: string }

export function parseProviderRouting(stored: string | null): StoredProviderRouting {
  if (stored === null) return { kind: 'valid', routing: null }
  let value: unknown
  try {
    value = JSON.parse(stored)
  } catch {
    return { kind: 'invalid', message: 'its stored provider routing is not valid JSON' }
  }
  const parsed = providerRoutingSchema.safeParse(value)
  if (parsed.success) return { kind: 'valid', routing: configuredRouting(parsed.data) }
  const fields = parsed.error.issues.map(issue => issue.path.join('.') || issue.code).join(', ')
  return { kind: 'invalid', message: `its stored provider routing is invalid (${fields})` }
}

/**
 * `request` with the profile's routing as `provider`, for the OpenRouter origin only; otherwise the same object. Called
 * on the scrubbed request after its integrity check, which compares the caller's own top-level keys.
 */
export function withProviderRouting(
  settings: Pick<ProviderConfig, 'providerRouting'>,
  endpointOrigin: string,
  request: Record<string, unknown>,
): Record<string, unknown> {
  if (endpointOrigin !== OPENROUTER_ORIGIN) return request
  const provider = configuredRouting(settings.providerRouting)
  return provider === null ? request : { ...request, provider }
}

const usdPerMtok = (price: unknown): number => (readFiniteNonNegativeNumber(price) ?? 0) * 1_000_000

/**
 * The dearest rates OpenRouter lists for `model` over all its upstream providers (`GET /models/<model>/endpoints`): it may
 * fail over to any of them inside one call. Best effort like the lookup below: `null` leaves the profile's own prices.
 */
async function lookUpDearestRates(
  model: string,
  apiKey: string,
  fetchFn: WireFetch,
): Promise<LlmCallRates | null> {
  try {
    const [slug = model] = model.split(':') // a `:variant` routes over the same upstreams
    const response = await fetchFn(`${OPENROUTER_ORIGIN}/api/v1/models/${slug}/endpoints`, {
      method: 'GET',
      headers: { authorization: `Bearer ${apiKey}` },
      redirect: 'error',
      signal: AbortSignal.timeout(OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS),
    })
    if (!response.ok) {
      await response.body?.cancel()
      return null
    }
    const { data } = (await response.json()) as {
      data?: { endpoints?: ReadonlyArray<{ pricing?: Record<string, unknown> }> }
    }
    const prices = (data?.endpoints ?? []).map(endpoint => endpoint.pricing ?? {})
    if (prices.length === 0) return null
    return {
      inputPerMtok: Math.max(
        ...prices.flatMap(p => [p.prompt, p.input_cache_read, p.input_cache_write].map(usdPerMtok)),
      ),
      outputPerMtok: Math.max(
        ...prices.flatMap(p => [p.completion, p.internal_reasoning].map(usdPerMtok)),
      ),
    }
  } catch {
    return null
  }
}

/** {@link lookUpDearestRates} of an OpenRouter profile, asked once per run and model; `null` on any other origin. */
export function dearestListedRates(
  settings: Pick<ProviderConfig, 'endpoint' | 'model' | 'key'>,
  known: LlmSpendMeter['listedRates'],
  fetchFn: WireFetch,
): Promise<LlmCallRates | null> {
  if (new URL(settings.endpoint).origin !== OPENROUTER_ORIGIN) return Promise.resolve(null)
  let rates = known.get(settings.model)
  if (rates === undefined) {
    rates = lookUpDearestRates(settings.model, settings.key, fetchFn)
    known.set(settings.model, rates)
  }
  return rates
}

/** What OpenRouter's generation record says of one served response. */
export interface OpenRouterGenerationMeta {
  readonly upstreamProvider: string
  readonly costUsd?: number
}

export type WireFetch = (url: string, init: RequestInit) => Promise<Response>

/**
 * The upstream provider (and actual cost) of a finished generation, from `GET /api/v1/generation?id=`. Best effort: any
 * other origin, an HTTP error, a timeout or an unexpected body is `null`, never a throw.
 */
export async function resolveOpenRouterGenerationMeta(
  endpointOrigin: string,
  apiKey: string,
  generationId: string | null,
  fetchFn: WireFetch,
): Promise<OpenRouterGenerationMeta | null> {
  if (endpointOrigin !== OPENROUTER_ORIGIN || !generationId) return null
  try {
    const url = `${OPENROUTER_ORIGIN}/api/v1/generation?${new URLSearchParams({ id: generationId })}`
    const response = await fetchFn(url, {
      method: 'GET',
      headers: { authorization: `Bearer ${apiKey}` },
      redirect: 'error',
      signal: AbortSignal.timeout(OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS),
    })
    if (!response.ok) {
      await response.body?.cancel()
      return null
    }
    const { data } = (await response.json()) as { data?: Record<string, unknown> }
    const name = providerTelemetryLabel(data?.provider_name)
    if (name === null) return null
    const costUsd = readFiniteNonNegativeNumber(data?.total_cost)
    return {
      upstreamProvider: redactProviderText(name, apiKey),
      ...(costUsd !== undefined ? { costUsd } : {}),
    }
  } catch {
    return null // the attempt is already recorded; it only stays without an upstream name
  }
}

/**
 * Names the upstream of an already recorded attempt whose stream did not (the Responses API omits it). It runs after
 * the turn is served, so the lookup never delays or fails one.
 */
export async function attributeOpenRouterUpstream(
  lookup: readonly [origin: string, apiKey: string, generationId: string | null, fetch: WireFetch],
  usage: AttemptUsageSettlement['usage'],
  record: (event: Omit<ProviderUsageTelemetryInput, 'runId'>) => void,
): Promise<void> {
  if (usage.upstreamProvider !== undefined) return
  const meta = await resolveOpenRouterGenerationMeta(...lookup)
  if (meta === null) return
  const { costUsd, costSource } = usage
  const charged = costSource !== 'provider_reported' && meta.costUsd ? meta.costUsd : null
  record({
    countCall: false,
    upstreamProvider: meta.upstreamProvider,
    lateUpstreamCost:
      charged === null
        ? { costUsd, reported: costSource === 'provider_reported' }
        : { costUsd: charged, reported: true },
  })
}
