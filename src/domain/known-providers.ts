/**
 * The model providers Kovo knows by name: their addresses, their names and prices for Kovo's default model, and what
 * their refusals mean. The dashboard, its setup and the budget read this one table. Also what the dashboard and the server
 * agree on about OpenRouter: its addresses, its sign-in, and how many hosts a choice of prompt storage and region leaves.
 */
import { z } from 'zod'
import { id } from './primitives.ts'
import {
  DEFAULT_PROVIDER,
  hostRegions,
  isOpenRouterOrigin,
  providerProtocols,
  type HostRegion,
  type PromptRetention,
  type ProviderKeyCheck,
  type ProviderProtocol,
} from './provider.ts'

/** USD per million tokens. */
export interface ModelPrice {
  readonly inputCostPerMtok: number
  readonly cachedInputCostPerMtok: number
  readonly outputCostPerMtok: number
}

/** Kovo's default model at one address: the provider's own name for it, and what a call there costs at most. */
interface ServedModel {
  readonly model: string
  readonly price: ModelPrice
  readonly contextWindow: number
}

/** What an HTTP status of a provider means where its documentation says more than the status itself. */
export interface KnownRefusal {
  readonly means: 'refused_key' | 'no_money' | 'no_model' | 'not_in_region'
  /** For the user. */
  readonly says: string
}
type KnownRefusals = Readonly<Partial<Record<number, KnownRefusal>>>

export interface KnownProvider {
  readonly id: string
  readonly name: string
  readonly endpoint: string
  readonly protocol: ProviderProtocol
  /** Where a person makes a key by hand. */
  readonly keysUrl: string
  /** Whether it stores prompts, by its own documentation (`source`). */
  readonly promptStorage: { readonly says: string; readonly source: string }
  /** What it charges a card by itself, to know before adding one there; `null`: nothing Kovo has to say. */
  readonly cardCharges: { readonly says: string; readonly source: string } | null
  readonly serving:
    /** Passes each call to a host, and that host sets the price and the region. */
    | { readonly kind: 'routed'; readonly model: string }
    /** Runs the model itself, at its listed price: no request can name a highest one. */
    | {
        readonly kind: 'own'
        readonly anywhere: ServedModel
        /** `null`: it offers no choice of region. */
        readonly us:
          | (ServedModel & { readonly endpoint: string; readonly refusals: KnownRefusals })
          | null
        /** The day the prices were read. */
        readonly pricesReadOn: string
      }
  readonly refusals: KnownRefusals
  /** The day somebody last ran Kovo there with a real account; `null`: nobody has, and the dashboard says so. */
  readonly testedWithAccount: string | null
}

const served = (
  model: string,
  input: number,
  cachedInput: number,
  output: number,
  contextWindow: number = DEFAULT_PROVIDER.contextWindow,
): ServedModel => ({
  model,
  contextWindow,
  price: {
    inputCostPerMtok: input,
    cachedInputCostPerMtok: cachedInput,
    outputCostPerMtok: output,
  },
})

/** Kovo's default model under each provider's name for it. A new default changes these lines and nothing else here. */
const DEFAULT_MODEL_AT = {
  openRouter: DEFAULT_PROVIDER.model,
  deepInfra: served('deepseek-ai/DeepSeek-V4.1-Flash-1017', 0.098, 0.00294, 0.294),
  fireworks: served('accounts/fireworks/models/deepseek-v4p1-flash-1017', 0.3, 0.006, 1.2),
  fireworksUs: served('accounts/fireworks/routers/deepseek-v4p1-flash-1017-us', 0.45, 0.009, 1.8),
  together: served('deepseek-ai/DeepSeek-V4.1-Flash-1017', 0.3, 0.006, 1.2, 1_000_000),
  togetherUs: served('deepseek-ai/DeepSeek-V4.1-Flash-1017', 0.375, 0.0075, 1.5, 1_000_000),
  parasail: served('parasail-deepseek-v41-flash-1017', 0.3, 0.006, 1.2),
}
/**
 * https://api.deepinfra.com/v1/openai/models, https://docs.fireworks.ai/serverless/pricing,
 * https://docs.together.ai/docs/serverless/models and https://docs.parasail.io/parasail-docs/billing/pricing
 */
const PRICES_READ_ON = '2026-12-30'

const PARASAIL_CARD_CHARGES =
  'Adding a card to a new Parasail account charges 25 dollars at once. When 5 dollars are left, ' +
  'Parasail charges the card again by itself, up to 25.'

export const knownProviders: readonly KnownProvider[] = [
  {
    id: 'openrouter',
    name: 'OpenRouter',
    endpoint: DEFAULT_PROVIDER.endpoint,
    protocol: DEFAULT_PROVIDER.protocol,
    keysUrl: 'https://openrouter.ai/settings/keys',
    promptStorage: {
      says:
        'OpenRouter does not store prompts unless you turn that on in your account. It passes them to other hosts, ' +
        'and you choose per model whether those may store them.',
      source: 'https://openrouter.ai/docs/guides/privacy/data-collection',
    },
    cardCharges: null,
    serving: { kind: 'routed', model: DEFAULT_MODEL_AT.openRouter },
    refusals: {},
    // The live check of the default model that commit 65dec2b09a6 records.
    testedWithAccount: '2026-12-27',
  },
  {
    id: 'deepinfra',
    name: 'DeepInfra',
    endpoint: 'https://api.deepinfra.com/v1/openai',
    protocol: 'chat-completions',
    keysUrl: 'https://deepinfra.com/dash/api_keys',
    promptStorage: {
      says: 'DeepInfra does not store prompts or answers of this model, and does not train on them.',
      source: 'https://docs.deepinfra.com/account/data-privacy',
    },
    cardCharges: null,
    serving: {
      kind: 'own',
      anywhere: DEFAULT_MODEL_AT.deepInfra,
      us: null,
      pricesReadOn: PRICES_READ_ON,
    },
    refusals: {
      402: {
        means: 'no_money',
        says: 'The DeepInfra account has no money left, or it reached the spending limit set there.',
      },
      // https://docs.deepinfra.com/account/authentication: a key only does what its scopes allow.
      403: {
        means: 'refused_key',
        says: 'This DeepInfra key may not run models. Give it the "inference" scope, or make a new key.',
      },
      404: {
        means: 'no_model',
        says: 'DeepInfra has no model with this ID that your account may use.',
      },
    },
    testedWithAccount: null,
  },
  {
    id: 'fireworks',
    name: 'Fireworks',
    endpoint: 'https://api.fireworks.ai/inference/v1',
    // Its Responses API keeps an answer for up to 30 days unless told not to; Chat Completions keeps none.
    protocol: 'chat-completions',
    keysUrl: 'https://app.fireworks.ai/settings/users/api-keys',
    promptStorage: {
      says: 'Fireworks does not store prompts or answers of open models like this one.',
      source: 'https://docs.fireworks.ai/guides/security_compliance/data_handling',
    },
    cardCharges: null,
    serving: {
      kind: 'own',
      anywhere: DEFAULT_MODEL_AT.fireworks,
      us: {
        ...DEFAULT_MODEL_AT.fireworksUs,
        endpoint: 'https://us.api.fireworks.ai/inference/v1',
        // https://docs.fireworks.ai/serverless/us-only-serverless: 403 instead of a host outside the US.
        refusals: {
          403: {
            means: 'not_in_region',
            says:
              'Fireworks does not run this model in the United States for your account. ' +
              'You can change the region under Settings, Models.',
          },
        },
      },
      pricesReadOn: PRICES_READ_ON,
    },
    // https://docs.fireworks.ai/guides/inference-error-codes
    refusals: {
      402: {
        means: 'no_money',
        says: 'The Fireworks account has no credit left, or it reached its spending limit.',
      },
      412: {
        means: 'no_money',
        says: 'The Fireworks account is suspended: it has no credit left, reached its spending limit, or a payment failed.',
      },
      // Measured: it looks up the model before the key, so a wrong key gets this answer too.
      404: {
        means: 'no_model',
        says:
          "Fireworks has no model with this ID that your account may use. The model's name may be wrong; " +
          'this says nothing about the key.',
      },
    },
    testedWithAccount: null,
  },
  {
    id: 'together',
    name: 'Together',
    endpoint: 'https://api.together.ai/v1',
    protocol: 'chat-completions',
    keysUrl: 'https://api.together.ai/settings/api-keys',
    promptStorage: {
      says:
        'Together stores no prompts while "Prompt storage" is off in the settings of your organization there: ' +
        'it is off for new organizations, but look it up if yours is older.',
      source: 'https://docs.together.ai/docs/zero-data-retention',
    },
    cardCharges: null,
    serving: {
      kind: 'own',
      anywhere: DEFAULT_MODEL_AT.together,
      us: {
        ...DEFAULT_MODEL_AT.togetherUs,
        endpoint: 'https://us-api.together.ai/v1',
        // https://docs.together.ai/docs/serverless/geo-specific-inference: 404 `region_unavailable`.
        refusals: {
          404: {
            means: 'not_in_region',
            says:
              'Together does not run a model with this ID in the United States. ' +
              'You can change the model or the region under Settings, Models.',
          },
        },
      },
      pricesReadOn: PRICES_READ_ON,
    },
    // https://docs.together.ai/docs/error-codes
    refusals: {
      // https://docs.together.ai/docs/administration/billing: also every call before the first payment.
      402: {
        means: 'no_money',
        says:
          'The Together account has no credit left, reached its spending limit, ' +
          'or has not made its first payment yet (at least 15 dollars).',
      },
      403: {
        means: 'no_model',
        says:
          'Together does not let your account use this model. The reason can be a limit of your plan or a missing card; ' +
          'look in your account there.',
      },
      404: {
        means: 'no_model',
        says: "Together has no model with this ID. The model's name may be wrong.",
      },
    },
    testedWithAccount: null,
  },
  {
    id: 'parasail',
    name: 'Parasail',
    endpoint: 'https://api.parasail.io/v1',
    protocol: 'chat-completions',
    keysUrl: 'https://platform.parasail.io/api-keys',
    promptStorage: {
      says:
        'Parasail says it does not store or log personal data in the input, keeps the input only as long as ' +
        'the answer takes, and does not train on input or answers.',
      source:
        'https://docs.parasail.io/parasail-docs/security-and-account-management/overview#product-specific-retention-summary',
    },
    cardCharges: {
      says: PARASAIL_CARD_CHARGES,
      source: 'https://docs.parasail.io/parasail-docs/billing/pricing#new-accounts-prepaid-billing',
    },
    serving: {
      kind: 'own',
      anywhere: DEFAULT_MODEL_AT.parasail,
      us: null,
      pricesReadOn: PRICES_READ_ON,
    },
    refusals: {
      // Not documented there, but Kovo also reads a 429 about a used-up quota as 402.
      402: {
        means: 'no_money',
        says: `The Parasail account has no credit left, or a charge of its card failed. ${PARASAIL_CARD_CHARGES}`,
      },
      // https://docs.parasail.io/parasail-docs/security-and-account-management/roles-and-permissions: 403 without a payment
      // method, whatever the key; account-api-keys, same place: also for a call with a "Read-only" key.
      403: {
        means: 'no_money',
        says:
          'Parasail does not run models for this key. Either its organization has no payment method yet, ' +
          `or the key is "Read-only" and you need an "Inference-only" one. ${PARASAIL_CARD_CHARGES}`,
      },
      // https://docs.parasail.io/parasail-docs/operate-in-production/troubleshooting
      404: {
        means: 'no_model',
        says: 'Parasail has no model with this ID that the organization of your key may use.',
      },
    },
    testedWithAccount: null,
  },
]

/** `endpoint` as addresses are compared: without outer spaces or trailing slashes. */
export const bareEndpoint = (endpoint: string): string => endpoint.trim().replace(/\/+$/, '')

/** The address of a provider's hosts in the United States, where it has one of its own. */
const usAddressOf = ({ serving }: KnownProvider) => (serving.kind === 'own' ? serving.us : null)

export function knownProviderAt(endpoint: string): KnownProvider | undefined {
  const at = bareEndpoint(endpoint)
  return knownProviders.find(known => known.endpoint === at || usAddressOf(known)?.endpoint === at)
}

/** Kovo's default model under `known`'s own name for it. */
export const defaultModelAt = ({ serving }: KnownProvider): string =>
  serving.kind === 'own' ? serving.anywhere.model : serving.model

/** Where a model runs. An absent `region` is `any`. */
interface ModelPlace {
  readonly endpoint: string
  readonly model: string
  readonly region?: HostRegion | undefined
}

/** The regions a user can choose from at `endpoint`; one alone is no choice. */
export function regionsAt(endpoint: string): readonly HostRegion[] {
  if (isOpenRouterEndpoint(endpoint)) return hostRegions
  const known = knownProviderAt(endpoint)
  const choice = known?.endpoint === bareEndpoint(endpoint) && usAddressOf(known) !== null
  return choice ? ['any', 'us'] : ['any']
}

/**
 * `profile` with the address and model name its calls really use: a provider with its own US hosts has another address for
 * them, and another name for Kovo's default model. That address refuses any other model it does not run in the US.
 */
export function inItsRegion<T extends ModelPlace>(profile: T): T {
  const known = knownProviderAt(profile.endpoint)
  if (profile.region !== 'us' || known?.serving.kind !== 'own' || known.serving.us === null)
    return profile
  const { anywhere, us } = known.serving
  const model = profile.model.trim() === anywhere.model ? us.model : profile.model
  return { ...profile, endpoint: us.endpoint, model }
}

/** What a provider with its own prices charges for Kovo's default model there; `null` for every other model or address. */
export function listedPrice(place: ModelPlace): ModelPrice | null {
  const known = knownProviderAt(place.endpoint)
  if (known?.serving.kind !== 'own') return null
  const { anywhere, us } = known.serving
  const { endpoint, model } = inItsRegion(place)
  const name = model.trim()
  if (name !== anywhere.model && name !== us?.model) return null
  // The US name alone tells the place only where it is another name.
  const inUs = us !== null && (bareEndpoint(endpoint) === us.endpoint || name !== anywhere.model)
  return inUs ? us.price : anywhere.price
}

/** What `status` means at `endpoint`, where the provider's documentation says so. */
export function knownRefusal(endpoint: string, status: number): KnownRefusal | null {
  const known = knownProviderAt(endpoint)
  if (known === undefined) return null
  const us = usAddressOf(known)
  const there =
    us !== null && us.endpoint === bareEndpoint(endpoint) ? us.refusals[status] : undefined
  return there ?? known.refusals[status] ?? null
}

export const OPENROUTER_ORIGIN = 'https://openrouter.ai'

/** `isOpenRouterOrigin` for a base URL, which may not parse while it is being typed. */
export function isOpenRouterEndpoint(endpoint: string): boolean {
  return URL.canParse(endpoint) && isOpenRouterOrigin(new URL(endpoint).origin)
}

// --- Sign-in ----------------------------------------------------------------------------------------------------

/** Path OpenRouter sends the browser back to; the one-time id of the sign-in follows it. */
export const OPENROUTER_RETURN_PATH = '/openrouter/return/'

/**
 * The origin OpenRouter sends the browser back to for a dashboard opened at `dashboardOrigin`: an https address, or
 * localhost on any port (127.0.0.1 is the same server). `null`: OpenRouter does not return there.
 */
export function openRouterReturnOrigin(dashboardOrigin: string): string | null {
  const url = new URL(dashboardOrigin)
  if (url.protocol === 'https:') return url.origin
  if (url.hostname !== 'localhost' && url.hostname !== '127.0.0.1') return null
  url.hostname = 'localhost'
  return url.origin
}

/** What the new key is for: a new provider, or a saved OpenRouter provider whose key it replaces. */
export const openRouterSignInTarget = /* @__PURE__ */ z.discriminatedUnion('kind', [
  /* @__PURE__ */ z.strictObject({
    kind: /* @__PURE__ */ z.literal('add'),
    protocol: /* @__PURE__ */ z.enum(providerProtocols),
  }),
  /* @__PURE__ */ z.strictObject({
    kind: /* @__PURE__ */ z.literal('replace'),
    providerId: id,
  }),
])
export type OpenRouterSignInTarget = z.output<typeof openRouterSignInTarget>

/** The provider that holds the new key. The key itself never leaves the server. */
export interface SignedInKey {
  readonly providerId: string
  /** The models that use the key. */
  readonly models: number
  readonly keyCheck: ProviderKeyCheck
}

export type OpenRouterSignInProgress =
  | { readonly kind: 'waiting' }
  | { readonly kind: 'saving' }
  | { readonly kind: 'saved'; readonly saved: SignedInKey }
  /** The browser came back without a code: the user said no. */
  | { readonly kind: 'refused' }
  | { readonly kind: 'failed'; readonly reason: string }
  /** Kovo no longer knows this sign-in: a newer one took its place, or Kovo was restarted. */
  | { readonly kind: 'gone' }

// --- Hosts left -------------------------------------------------------------------------------------------------

export type HostsLeft =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'some'
      readonly hosts: number
      /** Lowest and highest price, USD per million tokens. */
      readonly input: readonly [number, number]
      readonly output: readonly [number, number]
    }

/** What each choice of prompt storage and region leaves of the hosts OpenRouter lists for a model. */
export type HostChoices =
  | {
      readonly kind: 'listed'
      readonly left: Readonly<Record<PromptRetention, Readonly<Record<HostRegion, HostsLeft>>>>
    }
  | { readonly kind: 'unknown_model' }
  | { readonly kind: 'unreadable'; readonly why: string }
