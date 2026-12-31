/** Settings → model profile sheet: pure form-value helpers (no React) behind `ModelProfileSheet`. */
import { hostRegions, isOpenRouterOrigin, promptRetentions } from '../../domain.ts'
import type {
  HostRegion,
  PromptRetention,
  ProviderProtocol,
  PublicModelProfile,
  RoleAffinity,
} from '../../domain.ts'

/** Operator-facing name of each provider wire protocol (profile sheet + pool table). */
export const PROTOCOL_LABEL: Record<ProviderProtocol, string> = {
  responses: 'OpenAI Responses',
  'chat-completions': 'OpenAI Chat Completions',
  messages: 'Anthropic Messages',
}

/** Operator-facing name of the work each role affinity does (profile sheet + pool table). */
export const ROLE_LABEL: Record<RoleAffinity, string> = {
  tactical: 'Scan and review',
  reasoning: 'Patch writing',
  fast: 'Chat and approval checks',
  any: 'Any (all roles)',
}

/** Operator-facing name of each prompt storage choice. */
export const RETENTION_LABEL: Record<PromptRetention, string> = {
  none: 'Only hosts that store no prompts',
  allowed: 'Any host, even if it stores prompts',
}

/** Operator-facing name of each host region. */
export const REGION_LABEL: Record<HostRegion, string> = {
  any: 'Any region',
  us: 'US only',
  eu: 'EU only',
}

/**
 * Fields the server derives when a save omits them: the context window via `discoverContextWindow`, prices via
 * `normalizeModelProfilePricingInput` (conservative fallback for non-default models). The form leaves them blank
 * unless the operator (or the profile being edited, for the same model) supplies a real value.
 */
export const AUTO_LIMIT_FIELDS = [
  'contextWindow',
  'inputCostPerMtok',
  'cachedInputCostPerMtok',
  'outputCostPerMtok',
] as const
export type AutoLimitField = (typeof AUTO_LIMIT_FIELDS)[number]

/** Prefilled sheet values; an `undefined` auto field renders blank so the server decides it. */
export type ProfileFormDefaults = Omit<
  PublicModelProfile,
  'id' | 'providerId' | 'healthState' | 'cooldownUntil' | 'lastError' | 'updatedAt' | AutoLimitField
> &
  Partial<Pick<PublicModelProfile, AutoLimitField>>

/** Reads the auto fields, omitting blanks: `Number('') === 0` would save a $0 price and zero the USD hard cap. */
export function readAutoLimitFields(
  form: Pick<FormData, 'get'>,
): Partial<Record<AutoLimitField, number>> {
  const values: Partial<Record<AutoLimitField, number>> = {}
  for (const field of AUTO_LIMIT_FIELDS) {
    const raw = form.get(field)
    const text = typeof raw === 'string' ? raw.trim() : ''
    if (text !== '') values[field] = Number(text)
  }
  return values
}

/** Whether prompt storage and region apply to this base URL. One still being typed may not parse yet. */
export function isOpenRouterBaseUrl(endpoint: string): boolean {
  return URL.canParse(endpoint) && isOpenRouterOrigin(new URL(endpoint).origin)
}

/** Reads prompt storage and region. The form shows them for OpenRouter only; left out, a save keeps the stored values. */
export function readHostLimitFields(
  form: Pick<FormData, 'get'>,
): Partial<Pick<PublicModelProfile, 'retention' | 'region'>> {
  const retention = promptRetentions.find(option => option === form.get('retention'))
  const region = hostRegions.find(option => option === form.get('region'))
  return { ...(retention ? { retention } : {}), ...(region ? { region } : {}) }
}

/**
 * Prefill for an untouched auto field after the model ID changes: the source profile's value only while the model
 * still matches it, so another model's window and prices are never resubmitted as explicit values.
 */
export function autoLimitPrefill(
  defaults: ProfileFormDefaults,
  field: AutoLimitField,
  model: string,
): string {
  const value = model.trim() === defaults.model ? defaults[field] : undefined
  return value === undefined ? '' : String(value)
}

/** Narrows a submitted `<select>` value to its option tuple, falling back when it is absent or unknown. */
export function pickOption<T extends string>(
  options: readonly T[],
  raw: FormDataEntryValue | null,
  fallback: T,
): T {
  return options.find(option => option === raw) ?? fallback
}
