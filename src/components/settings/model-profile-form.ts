/** Settings → model profile sheet: pure form-value helpers (no React) behind `ModelProfileSheet`. */
import {
  bareEndpoint,
  DEFAULT_MODEL_LABEL,
  DEFAULT_PROVIDER,
  defaultModelAt,
  hostRegions,
  isOpenRouterEndpoint,
  listedPrice,
  regionsAt,
} from '../../domain.ts'
import type {
  HostChoices,
  HostRegion,
  KnownProvider,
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

/** Host + path of a provider endpoint ("openrouter.ai/api/v1"), falling back to the raw value. */
export function endpointLabel(endpoint: string): string {
  try {
    const { host, pathname } = new URL(endpoint)
    return `${host}${pathname}`.replace(/\/$/, '')
  } catch {
    return endpoint
  }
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

/** What the sheet fills in for Kovo's default model at `known`: its address, name, window and prices there. */
export function defaultModelSetup(
  known: KnownProvider,
): Pick<ProfileFormDefaults, 'name' | 'endpoint' | 'model' | 'protocol' | AutoLimitField> {
  const { name, endpoint, protocol, serving } = known
  const model = defaultModelAt(known)
  const { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok } =
    listedPrice({ endpoint, model }) ?? DEFAULT_PROVIDER
  return {
    name: `${name} ${DEFAULT_MODEL_LABEL}`,
    endpoint,
    model,
    protocol,
    contextWindow: (serving.kind === 'own' ? serving.anywhere : DEFAULT_PROVIDER).contextWindow,
    inputCostPerMtok,
    cachedInputCostPerMtok,
    outputCostPerMtok,
  }
}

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
 * Prefill for an untouched auto field after the model ID, the provider or the region changes: the source profile's value
 * only while the model and the address still match it, so the window and prices of another model or provider are never
 * resubmitted as explicit values. A price the provider lists for the chosen place replaces one of another place.
 */
export function autoLimitPrefill(
  defaults: ProfileFormDefaults,
  field: AutoLimitField,
  model: string,
  { endpoint, region }: Pick<ProfileFormDefaults, 'endpoint' | 'region'> = defaults,
): string {
  const moved = bareEndpoint(endpoint) !== bareEndpoint(defaults.endpoint)
  const own = !moved && model.trim() === defaults.model ? defaults[field] : undefined
  const listed =
    field === 'contextWindow' ? null : listedPrice({ endpoint, model, region })?.[field]
  const value = !moved && region === defaults.region ? own : (listed ?? own)
  return value === undefined ? '' : String(value)
}

/** The prefill of every auto field the operator has not typed into, for the place the model runs in now. */
export function untouchedAutoLimits(
  defaults: ProfileFormDefaults,
  touched: ReadonlySet<string>,
  { model, ...place }: Pick<ProfileFormDefaults, 'model' | 'endpoint' | 'region'>,
): Array<readonly [AutoLimitField, string]> {
  return AUTO_LIMIT_FIELDS.filter(field => !touched.has(field)).map(
    field => [field, autoLimitPrefill(defaults, field, model, place)] as const,
  )
}

/** Narrows a submitted `<select>` value to its option tuple, falling back when it is absent or unknown. */
export function pickOption<T extends string>(
  options: readonly T[],
  raw: FormDataEntryValue | null,
  fallback: T,
): T {
  return options.find(option => option === raw) ?? fallback
}

/** Operator-facing name of where a model's hosts must be. */
export const REGION_LABEL: Record<HostRegion, string> = {
  any: 'Anywhere',
  us: 'United States',
  eu: 'European Union',
}

/**
 * The choices about a model's hosts; `{}` when the form does not show them, so a save keeps what is stored. Only
 * OpenRouter has the one about prompt storage; elsewhere it stays at `none`.
 */
export function readHostChoiceFields(
  form: Pick<FormData, 'get' | 'has'>,
): Partial<Pick<PublicModelProfile, 'retention' | 'region'>> {
  if (!form.has('region')) return {}
  return {
    retention: form.has('storesPrompts') ? 'allowed' : 'none',
    region: pickOption(hostRegions, form.get('region'), 'any'),
  }
}

/** What the table of models says of the two choices: only what differs from the default, and only where it is offered. */
export function hostChoiceNotes({
  endpoint,
  retention,
  region,
}: Pick<PublicModelProfile, 'endpoint' | 'retention' | 'region'>): string[] {
  const inRegion = region !== 'any' && regionsAt(endpoint).includes(region)
  return [
    ...(retention === 'allowed' && isOpenRouterEndpoint(endpoint)
      ? ['Hosts may store prompts']
      : []),
    ...(inRegion ? [`${REGION_LABEL[region]} only`] : []),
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

/** A listed price as the provider writes it ("$0.30", "$0.00294"): never rounded, unlike `formatRate`. */
const listedRate = (value: number): string => {
  const [, decimals = ''] = String(value).split('.')
  return `$${decimals.length < 2 ? value.toFixed(2) : value}`
}

/** What `known` charges for Kovo's default model in `region`, in one sentence. */
export function knownPriceSentence(known: KnownProvider, region: HostRegion): string {
  const { endpoint, serving } = known
  const price = listedPrice({ endpoint, model: defaultModelAt(known), region })
  if (serving.kind === 'routed' || price === null)
    return 'The price depends on the host that runs the model.'
  const { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok } = price
  return (
    `${listedRate(inputCostPerMtok)} in, ${listedRate(cachedInputCostPerMtok)} cached, ` +
    `${listedRate(outputCostPerMtok)} out per 1M tokens (read on ${serving.pricesReadOn}).`
  )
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
