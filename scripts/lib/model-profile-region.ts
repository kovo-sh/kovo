/** `--region` of `scripts/configure-model-pool.ts`: which providers offer it, and which stored prices survive a change. */
import { knownProviderAt, knownProviders, listedPrice, regionsAt } from '../../src/domain.ts'
import type { HostRegion, ModelPrice, PublicModelProfile } from '../../src/domain.ts'

/** The providers with a choice of region, for the help text: "OpenRouter: any, us, eu; ...". */
export const regionChoices = (): string =>
  knownProviders
    .map(({ name, endpoint }) => ({ name, regions: regionsAt(endpoint) }))
    .filter(({ regions }) => regions.length > 1)
    .map(({ name, regions }) => `${name}: ${regions.join(', ')}`)
    .join('; ')

/** Refuses a region the provider does not offer: saved, it would be a false promise. */
export function assertRegionOffered(
  provider: { readonly name: string; readonly endpoint: string },
  region: HostRegion,
): void {
  const { name, endpoint } = provider
  const offered = regionsAt(endpoint)
  if (offered.includes(region)) return
  const who = knownProviderAt(endpoint)?.name ?? name
  throw new Error(`${who} at ${endpoint} offers --region ${offered.join(', ')}, not ${region}.`)
}

/**
 * The stored prices to send with an update: those that differ from the provider's list price, so set by hand. A price left
 * out is filled by `normalizeModelProfilePricingInput`: the stored one, or the list price of a new region.
 */
export function pricesSetByHand(
  profile: Pick<PublicModelProfile, 'endpoint' | 'model' | 'region' | keyof ModelPrice>,
): Partial<ModelPrice> {
  const { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok } = profile
  const listed = listedPrice(profile)
  return {
    ...(inputCostPerMtok === listed?.inputCostPerMtok ? {} : { inputCostPerMtok }),
    ...(cachedInputCostPerMtok === listed?.cachedInputCostPerMtok
      ? {}
      : { cachedInputCostPerMtok }),
    ...(outputCostPerMtok === listed?.outputCostPerMtok ? {} : { outputCostPerMtok }),
  }
}
