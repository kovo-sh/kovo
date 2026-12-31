/** Settings → model profile sheet: pure form-value helpers (no React) behind `ModelProfileSheet`. */
import { hostRegions, isOpenRouterEndpoint } from '../../domain.ts'
import type {
  HostChoices,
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

/** Operator-facing name of where a model's OpenRouter hosts must be. */
export const REGION_LABEL: Record<HostRegion, string> = {
  any: 'Anywhere',
  us: 'United States',
  eu: 'European Union',
}

/** The two choices about OpenRouter hosts; `{}` when the form does not show them, so a save keeps what is stored. */
export function readHostChoiceFields(
  form: Pick<FormData, 'get' | 'has'>,
): Partial<Pick<PublicModelProfile, 'retention' | 'region'>> {
  if (!form.has('region')) return {}
  return {
    retention: form.has('storesPrompts') ? 'allowed' : 'none',
    region: pickOption(hostRegions, form.get('region'), 'any'),
  }
}

/** What the table of models says of the two choices: only what differs from the default, and only on OpenRouter. */
export function hostChoiceNotes({
  endpoint,
  retention,
  region,
}: Pick<PublicModelProfile, 'endpoint' | 'retention' | 'region'>): string[] {
  if (!isOpenRouterEndpoint(endpoint)) return []
  return [
    ...(retention === 'allowed' ? ['Hosts may store prompts'] : []),
    ...(region === 'any' ? [] : [`${REGION_LABEL[region]} only`]),
  ]
}

/** USD per 1M tokens with grouping ("$1,234.56"); sub-dime rates keep 2 significant digits. */
export function formatRate(value: number): string {
  if (value === 0) return '$0'
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: value >= 0.1 ? 2 : 0,
    maximumSignificantDigits: value < 0.1 ? 2 : undefined,
  }).format(value)
}

const formatRange = ([low, high]: readonly [number, number]): string =>
  low === high ? formatRate(low) : `${formatRate(low)} to ${formatRate(high)}`

/** What the two choices leave, in one sentence; `warn`: the model cannot run like this. */
export function hostsLeftSentence(
  choices: HostChoices,
  retention: PromptRetention,
  region: HostRegion,
): { readonly tone: 'plain' | 'warn'; readonly text: string } {
  switch (choices.kind) {
    case 'unreadable':
      return {
        tone: 'plain',
        text: `Kovo could not read OpenRouter's list of hosts (${choices.why}), so it cannot say how many are left.`,
      }
    case 'unknown_model':
      return { tone: 'warn', text: 'OpenRouter lists no model with this ID.' }
    case 'listed': {
      const left = choices.left[retention][region]
      if (left.kind === 'none')
        return {
          tone: 'warn',
          text: 'No host is left, so this model cannot run. Change one of the two choices.',
        }
      const hosts = left.hosts === 1 ? '1 host' : `${left.hosts} hosts`
      const prices = `${formatRange(left.input)} in, ${formatRange(left.output)} out per 1M tokens`
      return { tone: 'plain', text: `${hosts} left · ${prices}` }
    }
  }
}
