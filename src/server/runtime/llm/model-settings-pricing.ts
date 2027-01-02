import type { z } from 'zod'
import type { ModelPrice, providerSettings } from '../../../domain.ts'
import {
  CONSERVATIVE_FALLBACK_PRICING,
  isDefaultFlashModel,
  knownProviderPrice,
  resolveProfilePricing,
  type ProfilePricingInput,
} from '../../provider-runtime-policy.ts'
import { normalizeModelEndpoint } from './model-settings-credentials.ts'

function assertNoNullOrNegativePricing(raw: Record<string, unknown>): void {
  for (const field of [
    'inputCostPerMtok',
    'cachedInputCostPerMtok',
    'outputCostPerMtok',
  ] as const) {
    if (!Object.prototype.hasOwnProperty.call(raw, field)) continue
    const val = raw[field]
    if (val === undefined) continue
    if (val === null || typeof val !== 'number' || !Number.isFinite(val) || val < 0) {
      throw new Error(
        `Invalid ${field}: pricing must be a finite non-negative number (null pricing is forbidden because it would disable the hard USD cap).`,
      )
    }
  }
}

/** The prices `input` names itself. */
function explicitPrices({
  inputCostPerMtok,
  cachedInputCostPerMtok,
  outputCostPerMtok,
}: z.input<typeof providerSettings>): Partial<ModelPrice> {
  return {
    ...(inputCostPerMtok === undefined ? {} : { inputCostPerMtok }),
    ...(cachedInputCostPerMtok === undefined ? {} : { cachedInputCostPerMtok }),
    ...(outputCostPerMtok === undefined ? {} : { outputCostPerMtok }),
  }
}

export function normalizeModelProfilePricingInput(
  input: z.input<typeof providerSettings>,
  opts: {
    existing?: ProfilePricingInput & { readonly model: string; readonly endpoint: string }
    requireExplicitPricing?: boolean
  } = {},
): z.input<typeof providerSettings> {
  const raw = input as Record<string, unknown>
  assertNoNullOrNegativePricing(raw)

  const model = typeof input.model === 'string' ? input.model.trim() : ''
  if (isDefaultFlashModel(model)) {
    return input
  }

  const hasExplicitInput = typeof input.inputCostPerMtok === 'number'
  const hasExplicitOutput = typeof input.outputCostPerMtok === 'number'
  const hasExplicitCached = typeof input.cachedInputCostPerMtok === 'number'

  const { endpoint, region } = input
  const listed = knownProviderPrice({
    endpoint,
    model,
    ...(region !== undefined ? { region } : {}),
  })

  if (hasExplicitInput && hasExplicitOutput) {
    return {
      ...input,
      cachedInputCostPerMtok: hasExplicitCached
        ? input.cachedInputCostPerMtok
        : (listed?.cachedInputCostPerMtok ?? input.inputCostPerMtok),
    }
  }

  // The stored prices belong to the stored provider and region: another provider charges its own, and one that lists its
  // prices has another one for the US.
  const sameRegion = (opts.existing?.region ?? 'any') === (region ?? 'any')
  const sameModelUpdate = Boolean(
    opts.existing &&
    opts.existing.model.trim().toLowerCase() === model.toLowerCase() &&
    normalizeModelEndpoint(opts.existing.endpoint) === normalizeModelEndpoint(endpoint) &&
    (sameRegion || listed === null),
  )
  if (sameModelUpdate && opts.existing) {
    const preserved = resolveProfilePricing(opts.existing)
    return {
      ...input,
      inputCostPerMtok: hasExplicitInput ? input.inputCostPerMtok : preserved.inputCostPerMtok,
      cachedInputCostPerMtok: hasExplicitCached
        ? input.cachedInputCostPerMtok
        : preserved.cachedInputCostPerMtok,
      outputCostPerMtok: hasExplicitOutput ? input.outputCostPerMtok : preserved.outputCostPerMtok,
    }
  }

  if (listed) return { ...input, ...listed, ...explicitPrices(input) }

  if (opts.requireExplicitPricing) {
    throw new Error(
      `Explicit inputCostPerMtok and outputCostPerMtok are required for non-default model profile '${model || 'unknown'}'.`,
    )
  }

  // Non-default model without explicit pricing: apply conservatively high fallback pricing
  // instead of silently inheriting cheap Flash defaults (and never disable the USD cap).
  const fallbackInput = hasExplicitInput
    ? input.inputCostPerMtok!
    : CONSERVATIVE_FALLBACK_PRICING.inputCostPerMtok
  const fallbackOutput = hasExplicitOutput
    ? input.outputCostPerMtok!
    : CONSERVATIVE_FALLBACK_PRICING.outputCostPerMtok
  const fallbackCached = hasExplicitCached
    ? input.cachedInputCostPerMtok!
    : Math.min(fallbackInput, CONSERVATIVE_FALLBACK_PRICING.cachedInputCostPerMtok)

  return {
    ...input,
    inputCostPerMtok: fallbackInput,
    cachedInputCostPerMtok: fallbackCached,
    outputCostPerMtok: fallbackOutput,
  }
}
