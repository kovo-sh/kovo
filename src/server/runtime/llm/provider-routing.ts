/**
 * Optional OpenRouter provider routing of a model profile (`ProviderSettings.providerRouting`): the `model_profiles`
 * column codec, and the one place that puts it on the wire as OpenRouter's standard `provider` request field;
 * plus the lookup of the upstream provider that served a finished generation.
 */
import { type ProviderRouting, providerRoutingSchema } from '../../../domain.ts'
import { OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS } from '../../core/budgets/run-safety-budgets-llm.ts'
import type { LlmCallRates, LlmPriceList } from '../../core/ports/llm-spend.ts'
import type { AttemptUsageSettlement, ProviderConfig } from './provider-core-options.ts'
import { redactProviderText } from './provider-stream-scrub.ts'
import { readFiniteNonNegativeNumber } from './provider-stream-usage.ts'
import { providerTelemetryLabel, type ProviderUsageTelemetryInput } from './token-telemetry.ts'

const OPENROUTER_ORIGIN = 'https://openrouter.ai'

/** `routing` when it sets at least one preference, else `null` (no routing). */
function configuredRouting<T extends ProviderRouting>(routing: T | null | undefined): T | null {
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

/**
 * `settings` for one call that may not be served dearer than `ceiling`, the rates it was set aside at (OpenRouter's
 * `max_price`, USD per million tokens). Any other provider does not know the field: the same object.
 */
export function cappedAt(settings: ProviderConfig, ceiling: LlmCallRates): ProviderConfig {
  if (new URL(settings.endpoint).origin !== OPENROUTER_ORIGIN) return settings
  const max_price = { prompt: ceiling.inputPerMtok, completion: ceiling.outputPerMtok }
  return { ...settings, providerRouting: { ...settings.providerRouting, max_price } }
}

/** Listed per token. Without the dust of the product: a cap a hair below the listed price would refuse that very provider. */
const usdPerMtok = (price: unknown): number =>
  Number(((readFiniteNonNegativeNumber(price) ?? 0) * 1_000_000).toPrecision(12))

type PriceLookup =
  | { readonly kind: 'listed'; readonly rates: LlmCallRates }
  | { readonly kind: 'failed'; readonly why: string }

/** One upstream of `GET /models/<model>/endpoints`; `tag` is its slug, `provider[/variant][/region][/tier]`. */
interface ListedEndpoint {
  readonly tag?: unknown
  readonly provider_name?: unknown
  readonly pricing?: Record<string, unknown>
}

const lowerCased = (value: unknown): string | null =>
  typeof value === 'string' && value !== '' ? value.toLowerCase() : null

/**
 * Whether a routing slug names `endpoint`. As OpenRouter documents it, a slug matches its own tag and every tag below it:
 * `x` and `x/fp8` both match `x/fp8/us`. A bare slug may also be the display name (`Google` is tagged `google-vertex`).
 */
function slugMatches(slug: string, endpoint: ListedEndpoint): boolean {
  const wanted = slug.toLowerCase()
  const tag = lowerCased(endpoint.tag)
  if (tag !== null && (tag === wanted || tag.startsWith(`${wanted}/`))) return true
  return !wanted.includes('/') && lowerCased(endpoint.provider_name) === wanted
}

/**
 * The endpoints `routing` lets serve a call: `only` first, then `ignore`. One without a tag cannot be ruled out by `only`.
 * When nothing is left the listing was not understood, so all of them count: a price too high is safe, one too low is not.
 */
function routableEndpoints(
  endpoints: readonly ListedEndpoint[],
  routing: ProviderRouting | null | undefined,
): readonly ListedEndpoint[] {
  const { only = [], ignore = [] } = routing ?? {}
  const left = endpoints.filter(endpoint => {
    const named = (slug: string): boolean => slugMatches(slug, endpoint)
    const allowed = only.length === 0 || lowerCased(endpoint.tag) === null || only.some(named)
    return allowed && !ignore.some(named)
  })
  return left.length > 0 ? left : endpoints
}

/** Under which `LlmPriceList` keeps a profile's rates: the bare model, unless its routing narrows the upstreams. */
function priceKey({ model, providerRouting }: PricedProfile): string {
  const normalized = (slugs: readonly string[] = []): string[] =>
    [...new Set(slugs.map(slug => slug.toLowerCase()))].sort()
  const only = normalized(providerRouting?.only)
  const ignore = normalized(providerRouting?.ignore)
  if (only.length === 0 && ignore.length === 0) return model
  return `${model} ${JSON.stringify({ only, ignore })}`
}

/**
 * The dearest rates OpenRouter lists for the model (`GET /models/<model>/endpoints`) over the upstream providers the
 * profile's routing allows: it may fail over to any of them inside one call.
 */
async function lookUpDearestRates(
  { model, key: apiKey, providerRouting }: PricedProfile,
  fetchFn: WireFetch,
): Promise<PriceLookup> {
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
      return { kind: 'failed', why: `HTTP ${response.status}` }
    }
    const { data } = (await response.json()) as {
      data?: { endpoints?: readonly ListedEndpoint[] }
    }
    const routable = routableEndpoints(data?.endpoints ?? [], providerRouting)
    const prices = routable.map(endpoint => endpoint.pricing ?? {})
    if (prices.length === 0) return { kind: 'failed', why: 'no provider listed' }
    const inputPerMtok = Math.max(
      ...prices.flatMap(p => [p.prompt, p.input_cache_read, p.input_cache_write].map(usdPerMtok)),
    )
    const outputPerMtok = Math.max(
      ...prices.flatMap(p => [p.completion, p.internal_reasoning].map(usdPerMtok)),
    )
    return { kind: 'listed', rates: { inputPerMtok, outputPerMtok } }
  } catch (error) {
    return { kind: 'failed', why: error instanceof Error ? error.name : typeof error }
  }
}

type PricedProfile = Pick<ProviderConfig, 'endpoint' | 'model' | 'key' | 'providerRouting'>

/** Look the prices up now, once for all calls that ask meanwhile. A failure leaves a trace, and the next call asks again. */
function askListedRates(
  settings: PricedProfile,
  prices: LlmPriceList,
  fetchFn: WireFetch,
): Promise<LlmCallRates | null> {
  const key = priceKey(settings)
  const underWay = prices.asking.get(key)
  if (underWay !== undefined) return underWay
  const asked = lookUpDearestRates(settings, fetchFn).then(found => {
    prices.asking.delete(key)
    if (found.kind === 'failed') {
      prices.lookupFailed(settings.model, found.why)
      return null
    }
    prices.known.set(key, found.rates)
    return found.rates
  })
  prices.asking.set(key, asked)
  return asked
}

/** The dearest listed rates an OpenRouter profile can be served at; `null` on any other origin, and while they cannot be read. */
export async function dearestListedRates(
  settings: PricedProfile,
  prices: LlmPriceList,
  fetchFn: WireFetch,
): Promise<LlmCallRates | null> {
  if (new URL(settings.endpoint).origin !== OPENROUTER_ORIGIN) return null
  return prices.known.get(priceKey(settings)) ?? askListedRates(settings, prices, fetchFn)
}

/**
 * The listed rates after OpenRouter answered `status` to a call capped at the rates `used`: no provider may fit the cap any
 * more. OpenRouter names no code for it (503 by its documents, 404 for a routing nobody serves), so the price list decides.
 * `null`: the answer means something else, or the prices could not be read.
 */
export async function listedRatesAfterRefusal(
  settings: PricedProfile,
  status: number,
  used: LlmCallRates | null,
  prices: LlmPriceList,
  fetchFn: WireFetch,
): Promise<LlmCallRates | null> {
  if (new URL(settings.endpoint).origin !== OPENROUTER_ORIGIN) return null
  if (status !== 404 && status !== 503) return null
  const known = prices.known.get(priceKey(settings)) ?? null
  // Another call may have looked since.
  return known !== null && known !== used ? known : askListedRates(settings, prices, fetchFn)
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
