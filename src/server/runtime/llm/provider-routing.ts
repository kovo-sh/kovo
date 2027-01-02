/**
 * Which OpenRouter hosts may serve a model profile (its provider routing, prompt storage and region): the
 * `provider_routing` column codec, the look at OpenRouter's list of hosts and prices, and the one place that builds
 * OpenRouter's `provider` request field; plus the lookup of the upstream provider that served a finished generation.
 */
import {
  type HostRegion,
  isOpenRouterOrigin,
  OPENROUTER_ORIGIN,
  type ProviderRouting,
  providerRoutingSchema,
} from '../../../domain.ts'
import { OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS } from '../../core/budgets/run-safety-budgets-llm.ts'
import type { LlmCallRates, LlmHostLookup, LlmPriceList } from '../../core/ports/llm-spend.ts'
import { assertNever } from '../../run-status.ts'
import { resolveStatusFailureRule } from './failure-policy.ts'
import { ProviderFailureError } from './provider-core-errors.ts'
import type { AttemptUsageSettlement, ProviderConfig } from './provider-core-options.ts'
import { redactProviderText } from './provider-stream-scrub.ts'
import { billedCostUsd, readFiniteNonNegativeNumber } from './provider-stream-usage.ts'
import { providerTelemetryLabel, type ProviderUsageTelemetryInput } from './token-telemetry.ts'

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

/** What decides which hosts may serve a profile. An absent `retention` is `none`, an absent `region` is `any`. */
type RoutedProfile = Pick<
  ProviderConfig,
  'endpoint' | 'model' | 'key' | 'providerRouting' | 'retention' | 'region'
>

/**
 * OpenRouter's `provider` request field, the one place that builds it: the profile's routing, the hosts of its region,
 * no host that keeps prompts unless the user allows it, and none dearer than `ceiling`, the rates the call was set aside
 * at (`max_price`, USD per million tokens). `null`: nothing restricts the call.
 */
function openRouterProvider(
  { providerRouting, retention }: Pick<RoutedProfile, 'providerRouting' | 'retention'>,
  regionHosts: readonly string[] | null,
  ceiling: LlmCallRates | null,
): Readonly<Record<string, unknown>> | null {
  const provider = {
    ...configuredRouting(providerRouting),
    ...(regionHosts === null ? {} : { only: regionHosts }),
    ...(retention === 'allowed' ? {} : { zdr: true, data_collection: 'deny' }),
    ...(ceiling === null
      ? {}
      : { max_price: { prompt: ceiling.inputPerMtok, completion: ceiling.outputPerMtok } }),
  }
  return Object.keys(provider).length === 0 ? null : provider
}

/** How one call may be served. */
export type CallRoute =
  /** Not OpenRouter: the request has no `provider` field. */
  | { readonly kind: 'direct' }
  | {
      readonly kind: 'openrouter'
      readonly provider: Readonly<Record<string, unknown>> | null
      /** What the profile asks of a host, in words that name the setting. */
      readonly limits: readonly string[]
    }
  /** The profile's region cannot be kept: nothing is sent. */
  | { readonly kind: 'refused'; readonly failure: ProviderFailureError }

const placeOf = (region: Exclude<HostRegion, 'any'>): string => `the ${region.toUpperCase()}`

/** The route of a call set aside at `ceiling` (`null`: no run pays for it), from what OpenRouter lists for its profile. */
export function routeOf(
  settings: RoutedProfile,
  lookup: LlmHostLookup,
  ceiling: LlmCallRates | null,
): CallRoute {
  if (!isOpenRouterOrigin(new URL(settings.endpoint).origin)) return { kind: 'direct' }
  const { region = 'any', retention, providerRouting } = settings
  const isListed = lookup.kind === 'listed'
  if (region !== 'any' && !isListed)
    return { kind: 'refused', failure: regionRefusal(region, lookup) }
  const { only, ignore, allow_fallbacks } = providerRouting ?? {}
  const limits = [
    ...(retention === 'allowed' ? [] : ['stores no prompts (prompt storage)']),
    ...(region === 'any' ? [] : [`is in ${placeOf(region)} (region)`]),
    ...(only || ignore || allow_fallbacks === false ? ['fits its provider routing'] : []),
    // With the list read, a price above the cap is told apart by `listedRatesAfterRefusal`.
    ...(ceiling !== null && !isListed ? ['costs no more than its saved price'] : []),
  ]
  const regionHosts = isListed ? lookup.hosts.regionHosts : null
  return {
    kind: 'openrouter',
    provider: openRouterProvider(settings, regionHosts, ceiling),
    limits,
  }
}

/** Why a call that must stay in `region` is not sent: nobody is there, or the list that would tell cannot be read. */
function regionRefusal(
  region: Exclude<HostRegion, 'any'>,
  lookup: Exclude<LlmHostLookup, { kind: 'listed' }>,
): ProviderFailureError {
  const place = placeOf(region)
  switch (lookup.kind) {
    case 'nobody_in_region':
      return new ProviderFailureError(
        `Nothing was sent: no OpenRouter host this model may use is in ${place} (region). ` +
          'You can change that under Settings, Models.',
        { kind: 'no_allowed_host' },
      )
    case 'failed':
    case 'not_asked': {
      const why = lookup.kind === 'failed' ? lookup.why : 'not asked'
      const status = lookup.kind === 'failed' ? lookup.status : null
      const retryable = status === null || resolveStatusFailureRule(status)?.retryable === true
      return new ProviderFailureError(
        `Nothing was sent: this model may only run in ${place} (region), and OpenRouter's list of its hosts ` +
          `could not be read (${why}).`,
        { kind: 'server', ...(status === null ? {} : { status }), retryable, hard: !retryable },
      )
    }
    default:
      return assertNever(lookup, 'LlmHostLookup')
  }
}

/**
 * `request` with the route's `provider`. Called on the scrubbed request after its integrity check, which compares the
 * caller's own top-level keys.
 */
export function withProviderRouting(
  route: Exclude<CallRoute, { kind: 'refused' }>,
  request: Record<string, unknown>,
): Record<string, unknown> {
  if (route.kind === 'direct' || route.provider === null) return request
  return { ...request, provider: route.provider }
}

/**
 * The failure behind an HTTP 404: OpenRouter answers so when what the profile asks leaves no host. `null`: another
 * status, or nothing was asked, so the model itself was not found.
 */
export function noHostLeft(route: CallRoute, status: number): ProviderFailureError | null {
  if (status !== 404 || route.kind !== 'openrouter' || route.limits.length === 0) return null
  return new ProviderFailureError(
    `OpenRouter has no host for this model that ${route.limits.join(' and ')}. ` +
      'You can change that under Settings, Models.',
    { kind: 'no_allowed_host', status },
  )
}

/** Listed per token. Without the dust of the product: a cap a hair below the listed price would refuse that very provider. */
export const usdPerMtok = (price: unknown): number =>
  Number(((readFiniteNonNegativeNumber(price) ?? 0) * 1_000_000).toPrecision(12))

/** One upstream of `GET /models/<model>/endpoints`; `tag` is its slug, `provider[/variant][/region][/tier]`. */
export interface ListedEndpoint {
  readonly tag?: unknown
  readonly provider_name?: unknown
  readonly pricing?: Record<string, unknown>
}

export const lowerCased = (value: unknown): string | null =>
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

/** The endpoints `routing` lets serve a call: `only` first, then `ignore`. One without a tag cannot be ruled out by `only`. */
export function allowedEndpoints(
  endpoints: readonly ListedEndpoint[],
  routing: ProviderRouting | null | undefined,
): readonly ListedEndpoint[] {
  const { only = [], ignore = [] } = routing ?? {}
  return endpoints.filter(endpoint => {
    const named = (slug: string): boolean => slugMatches(slug, endpoint)
    const allowed = only.length === 0 || lowerCased(endpoint.tag) === null || only.some(named)
    return allowed && !ignore.some(named)
  })
}

/**
 * The endpoints whose prices count for a call. When `routing` leaves nothing the listing was not understood, so all of
 * them count: a price too high is safe, one too low is not.
 */
function routableEndpoints(
  endpoints: readonly ListedEndpoint[],
  routing: ProviderRouting | null | undefined,
): readonly ListedEndpoint[] {
  const left = allowedEndpoints(endpoints, routing)
  return left.length > 0 ? left : endpoints
}

/**
 * The slugs of the endpoints whose own tag ends in `region` (`x/us`, `x/fp8/eu`) and that the profile's own `only` and
 * `ignore` allow too. An endpoint without a tag is in no known region.
 */
export function hostsInRegion(
  endpoints: readonly ListedEndpoint[],
  region: string,
  routing: ProviderRouting | null | undefined,
): readonly string[] {
  const { only = [], ignore = [] } = routing ?? {}
  const tags = endpoints.flatMap(endpoint => {
    const named = (slug: string): boolean => slugMatches(slug, endpoint)
    const tag = lowerCased(endpoint.tag)
    if (tag === null || !tag.endsWith(`/${region}`)) return []
    return (only.length === 0 || only.some(named)) && !ignore.some(named) ? [tag] : []
  })
  return [...new Set(tags)]
}

/** Under which `LlmPriceList` keeps a profile's hosts: the bare model, unless its routing or region narrows them. */
export function priceKey({
  model,
  providerRouting,
  region = 'any',
}: Pick<RoutedProfile, 'model' | 'providerRouting' | 'region'>): string {
  const normalized = (slugs: readonly string[] = []): string[] =>
    [...new Set(slugs.map(slug => slug.toLowerCase()))].sort()
  const only = normalized(providerRouting?.only)
  const ignore = normalized(providerRouting?.ignore)
  if (only.length === 0 && ignore.length === 0 && region === 'any') return model
  return `${model} ${JSON.stringify({ only, ignore, region })}`
}

/**
 * The hosts OpenRouter lists for the model (`GET /models/<model>/endpoints`) that the profile's routing and region allow,
 * and their dearest rates: a call may fail over to any of them. The list does not say which hosts store prompts, so
 * those still count: the price is never too low.
 */
async function lookUpHosts(
  { model, key: apiKey, providerRouting, region = 'any' }: RoutedProfile,
  fetchFn: WireFetch,
): Promise<LlmHostLookup> {
  try {
    const [slug = model] = model.split(':') // a `:variant` routes over the same upstreams
    const response = await fetchFn(`${OPENROUTER_ORIGIN}/api/v1/models/${slug}/endpoints`, {
      method: 'GET',
      headers: { authorization: `Bearer ${apiKey}` },
      redirect: 'error',
      signal: AbortSignal.timeout(OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS),
    })
    const { status } = response
    if (!response.ok) {
      await response.body?.cancel()
      return { kind: 'failed', why: `HTTP ${status}`, status }
    }
    const { data } = (await response.json()) as {
      data?: { endpoints?: readonly ListedEndpoint[] }
    }
    const endpoints = data?.endpoints
    const regionHosts =
      region === 'any' || endpoints === undefined
        ? null
        : hostsInRegion(endpoints, region, providerRouting)
    if (regionHosts?.length === 0) return { kind: 'nobody_in_region' }
    if (!endpoints?.length) return { kind: 'failed', why: 'no provider listed', status: null }
    const routing =
      regionHosts === null ? providerRouting : { ...providerRouting, only: [...regionHosts] }
    const prices = routableEndpoints(endpoints, routing).map(endpoint => endpoint.pricing ?? {})
    const inputPerMtok = Math.max(
      ...prices.flatMap(p => [p.prompt, p.input_cache_read, p.input_cache_write].map(usdPerMtok)),
    )
    const outputPerMtok = Math.max(
      ...prices.flatMap(p => [p.completion, p.internal_reasoning].map(usdPerMtok)),
    )
    return { kind: 'listed', hosts: { inputPerMtok, outputPerMtok, regionHosts } }
  } catch (error) {
    const why = error instanceof Error ? error.name : typeof error
    return { kind: 'failed', why, status: null }
  }
}

/** Look the hosts up now, once for all calls that ask meanwhile. A failure leaves a trace, and the next call asks again. */
function askHosts(
  settings: RoutedProfile,
  prices: LlmPriceList,
  fetchFn: WireFetch,
): Promise<LlmHostLookup> {
  const key = priceKey(settings)
  const underWay = prices.asking.get(key)
  if (underWay !== undefined) return underWay
  const asked = lookUpHosts(settings, fetchFn).then(found => {
    prices.asking.delete(key)
    if (found.kind === 'failed') prices.lookupFailed(settings.model, found.why)
    if (found.kind === 'listed') prices.known.set(key, found.hosts)
    return found
  })
  prices.asking.set(key, asked)
  return asked
}

/**
 * What OpenRouter lists for the profile's calls, kept in the run's `prices`. A call no run pays for (`null`) needs no
 * price, so it asks only when the profile names a region.
 */
export async function listedHosts(
  settings: RoutedProfile,
  prices: LlmPriceList | null,
  fetchFn: WireFetch,
): Promise<LlmHostLookup> {
  if (!isOpenRouterOrigin(new URL(settings.endpoint).origin)) return { kind: 'not_asked' }
  if (prices === null) {
    const needsRegion = (settings.region ?? 'any') !== 'any'
    return needsRegion ? lookUpHosts(settings, fetchFn) : { kind: 'not_asked' }
  }
  const known = prices.known.get(priceKey(settings))
  return known === undefined
    ? askHosts(settings, prices, fetchFn)
    : { kind: 'listed', hosts: known }
}

/**
 * The listed rates after OpenRouter answered `status` to a call capped at the rates `used`: no provider may fit the cap any
 * more. OpenRouter names no code for it (503 by its documents, 404 for a routing nobody serves), so the price list decides.
 * `null`: the answer means something else, or the prices could not be read.
 */
export async function listedRatesAfterRefusal(
  settings: RoutedProfile,
  status: number,
  used: LlmCallRates | null,
  prices: LlmPriceList,
  fetchFn: WireFetch,
): Promise<LlmCallRates | null> {
  if (!isOpenRouterOrigin(new URL(settings.endpoint).origin)) return null
  if (status !== 404 && status !== 503) return null
  const known = prices.known.get(priceKey(settings)) ?? null
  // Another call may have looked since.
  if (known !== null && known !== used) return known
  const found = await askHosts(settings, prices, fetchFn)
  return found.kind === 'listed' ? found.hosts : null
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
    const costUsd = billedCostUsd(data, readFiniteNonNegativeNumber(data?.total_cost))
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
  record: (
    event: Omit<ProviderUsageTelemetryInput, 'runId'> & { readonly upstreamProvider: string },
  ) => void,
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
