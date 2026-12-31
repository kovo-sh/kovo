/**
 * The model providers Kovo knows by name, and what the dashboard and the server agree on about OpenRouter: which
 * addresses are OpenRouter, its sign-in, and how many hosts a choice of prompt storage and region leaves.
 */
import { z } from 'zod'
import { id } from './primitives.ts'
import {
  DEFAULT_PROVIDER,
  providerProtocols,
  type HostRegion,
  type PromptRetention,
  type ProviderKeyCheck,
  type ProviderProtocol,
} from './provider.ts'

export interface KnownProvider {
  readonly id: string
  readonly name: string
  readonly endpoint: string
  readonly protocol: ProviderProtocol
  /** Where a person makes a key by hand. */
  readonly keysUrl: string
  /** Whether it stores prompts, by its own documentation (`source`). */
  readonly promptStorage: { readonly says: string; readonly source: string }
}

/** A provider is added here after a test with a real account; any other one is "another address". */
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
  },
]

const bareEndpoint = (endpoint: string): string => endpoint.trim().replace(/\/+$/, '')

export function knownProviderAt(endpoint: string): KnownProvider | undefined {
  return knownProviders.find(known => known.endpoint === bareEndpoint(endpoint))
}

export const OPENROUTER_ORIGIN = 'https://openrouter.ai'

/** OpenRouter itself, or one of its in-region hosts (`eu.openrouter.ai`); never another port or a look-alike name. */
export function isOpenRouterEndpoint(endpoint: string): boolean {
  if (!URL.canParse(endpoint)) return false
  const { origin } = new URL(endpoint)
  return (
    origin === OPENROUTER_ORIGIN ||
    (origin.startsWith('https://') && origin.endsWith('.openrouter.ai'))
  )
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
