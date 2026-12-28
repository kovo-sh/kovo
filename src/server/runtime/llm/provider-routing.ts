/**
 * Optional OpenRouter provider routing of a model profile (`ProviderSettings.providerRouting`): the `model_profiles`
 * column codec, and the one place that puts it on the wire as OpenRouter's standard `provider` request field.
 */
import { type ProviderRouting, providerRoutingSchema } from '../../../domain.ts'
import type { ProviderConfig } from './provider-core-options.ts'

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
