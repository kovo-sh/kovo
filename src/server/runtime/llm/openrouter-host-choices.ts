/**
 * How many of the hosts OpenRouter lists for a model each choice of prompt storage and region leaves, and their prices:
 * what the model sheet says before a save. It narrows the list the way a call does (`provider-routing.ts`). That list
 * does not say who stores prompts, so OpenRouter's public list of the hosts that store none is read beside it.
 */
import {
  OPENROUTER_ORIGIN,
  type HostChoices,
  type HostRegion,
  type HostsLeft,
  type PromptRetention,
  type ProviderRouting,
} from '../../../domain.ts'
import { isPrivacySwitchOn } from '../../../domain/env-switch.ts'
import { MODEL_CATALOG_PROBE_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import { defaultRuntimeEnv } from '../../core/fx/runtime-env.ts'
import { providerEgressGet } from './provider.ts'
import {
  allowedEndpoints,
  hostsInRegion,
  lowerCased,
  usdPerMtok,
  type ListedEndpoint,
} from './provider-routing.ts'

/** Reads one of OpenRouter's public lists; no key is sent. */
export type ListFetch = (url: string) => Promise<Response>

const readList: ListFetch = url =>
  providerEgressGet(url, { accept: 'application/json' }, MODEL_CATALOG_PROBE_BOUNDS)

function range(prices: readonly unknown[]): readonly [number, number] {
  const usd = prices.map(usdPerMtok)
  return [Math.min(...usd), Math.max(...usd)]
}

function hostsLeft(endpoints: readonly ListedEndpoint[]): HostsLeft {
  if (endpoints.length === 0) return { kind: 'none' }
  // One host may serve the model in several variants.
  const names = new Set(endpoints.map(({ provider_name, tag }) => lowerCased(provider_name) ?? tag))
  return {
    kind: 'some',
    hosts: names.size,
    input: range(endpoints.map(({ pricing }) => pricing?.prompt)),
    output: range(endpoints.map(({ pricing }) => pricing?.completion)),
  }
}

function inRegion(
  endpoints: readonly ListedEndpoint[],
  region: HostRegion,
  routing: ProviderRouting | null,
): readonly ListedEndpoint[] {
  if (region === 'any') return allowedEndpoints(endpoints, routing)
  const only = [...hostsInRegion(endpoints, region, routing)]
  return only.length === 0 ? [] : allowedEndpoints(endpoints, { ...routing, only })
}

export async function readOpenRouterHostChoices(
  model: string,
  routing: ProviderRouting | null,
  fetchList: ListFetch = readList,
): Promise<HostChoices> {
  if (isPrivacySwitchOn(defaultRuntimeEnv().env.KOVO_OFFLINE))
    return { kind: 'unreadable', why: 'offline' }
  const [slug = model] = model.split(':') // a `:variant` routes over the same upstreams
  try {
    const [listed, storeNone] = await Promise.all([
      fetchList(`${OPENROUTER_ORIGIN}/api/v1/models/${slug}/endpoints`),
      fetchList(`${OPENROUTER_ORIGIN}/api/v1/endpoints/zdr`),
    ])
    if (listed.status === 404) return { kind: 'unknown_model' }
    const refused = [listed, storeNone].find(response => !response.ok)
    if (refused) return { kind: 'unreadable', why: `HTTP ${refused.status}` }
    const { data } = (await listed.json()) as { data?: { endpoints?: readonly ListedEndpoint[] } }
    const { data: keepNone } = (await storeNone.json()) as {
      data?: ReadonlyArray<ListedEndpoint & { readonly model_id?: unknown }>
    }
    if (!Array.isArray(data?.endpoints) || !Array.isArray(keepNone))
      return { kind: 'unreadable', why: 'unexpected answer' }
    const endpoints: readonly ListedEndpoint[] = data.endpoints
    const storingNone = new Set(
      keepNone.filter(entry => entry.model_id === slug).map(entry => lowerCased(entry.tag)),
    )
    const leftFor = (retention: PromptRetention): Record<HostRegion, HostsLeft> => {
      const left = (region: HostRegion): HostsLeft =>
        hostsLeft(
          inRegion(endpoints, region, routing).filter(({ tag }) => {
            const name = lowerCased(tag)
            return retention === 'allowed' || (name !== null && storingNone.has(name))
          }),
        )
      return { any: left('any'), us: left('us'), eu: left('eu') }
    }
    return { kind: 'listed', left: { none: leftFor('none'), allowed: leftFor('allowed') } }
  } catch (error) {
    return { kind: 'unreadable', why: error instanceof Error ? error.name : typeof error }
  }
}
