/**
 * Universal context-window discovery for a model profile that omits `contextWindow`: the live `<endpoint>/models` entry
 * whose id is exactly the profile's model (`providerEgressGet`, same SSRF / loopback policy as provider streams), read
 * from the OpenAI-compatible catalog's window field (`context_window` / `context_length` / `max_model_len` /
 * `top_provider.context_length`), else the profile schema's own default (`defaultContextWindowForModel`).
 */
import type { ProviderProtocol } from '../../../domain.ts'
import { defaultContextWindowForModel } from '../../../domain.ts'
import { MODEL_CATALOG_PROBE_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import {
  MAX_EXPLICIT_CONTEXT_WINDOW,
  MIN_EXPLICIT_CONTEXT_WINDOW,
} from '../../provider-runtime-policy.ts'
import { redact } from '../../redact.ts'
import { providerEgressGet } from './provider.ts'

/** Smallest live / catalog window accepted as real (smaller values are treated as absent). */
const MIN_DISCOVERED_CONTEXT_WINDOW = 4_096

export type ContextWindowSource = 'live_models_endpoint' | 'profile_default'

export interface ContextWindowTarget {
  readonly endpoint: string
  readonly model: string
  readonly protocol: ProviderProtocol
  readonly key: string
  /** `false` skips the live probe (schema default only). */
  readonly allowNetwork: boolean
}

export interface DiscoveredContextWindow {
  readonly contextWindow: number
  readonly source: ContextWindowSource
  /** Why the live tier produced no window (`null` when it answered or was not attempted). */
  readonly liveProbeError: string | null
}

type LiveProbe =
  | { readonly kind: 'found'; readonly window: number }
  | { readonly kind: 'missed'; readonly error: string | null }

function acceptedWindow(value: unknown): number | null {
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < MIN_DISCOVERED_CONTEXT_WINDOW
  )
    return null
  return Math.max(MIN_EXPLICIT_CONTEXT_WINDOW, Math.min(MAX_EXPLICIT_CONTEXT_WINDOW, value))
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function windowFromCatalogEntry(entry: Record<string, unknown>): number | null {
  const topProvider = asRecord(entry.top_provider)
  return (
    acceptedWindow(entry.context_window) ??
    acceptedWindow(entry.context_length) ??
    acceptedWindow(entry.max_model_len) ??
    acceptedWindow(topProvider?.context_length)
  )
}

/** Auth headers for `GET <endpoint>/models` (also the provider key check, `provider-key-check.ts`). */
export function catalogAuthHeaders(
  target: Pick<ContextWindowTarget, 'endpoint' | 'protocol' | 'key'>,
): Record<string, string> {
  if (!target.key) return { accept: 'application/json' }
  if (
    target.protocol === 'messages' &&
    new URL(target.endpoint).origin !== 'https://openrouter.ai'
  ) {
    return {
      accept: 'application/json',
      'x-api-key': target.key,
      'anthropic-version': '2023-06-01',
    }
  }
  return { accept: 'application/json', authorization: 'Bearer ' + target.key }
}

async function probeLiveModelsEndpoint(target: ContextWindowTarget): Promise<LiveProbe> {
  const url = target.endpoint.replace(/\/+$/, '') + '/models'
  try {
    const response = await providerEgressGet(
      url,
      catalogAuthHeaders(target),
      MODEL_CATALOG_PROBE_BOUNDS,
    )
    if (!response.ok)
      return { kind: 'missed', error: `GET /models returned HTTP ${response.status}` }
    const body: unknown = await response.json()
    const list = Array.isArray(body) ? body : asRecord(body)?.data
    if (!Array.isArray(list)) return { kind: 'missed', error: 'GET /models returned no model list' }
    const entry = list.map(asRecord).find(item => item?.id === target.model)
    const window = entry ? windowFromCatalogEntry(entry) : null
    return window === null ? { kind: 'missed', error: null } : { kind: 'found', window }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return {
      kind: 'missed',
      error: redact(target.key ? message.replaceAll(target.key, '[redacted]') : message),
    }
  }
}

export async function discoverContextWindow(
  target: ContextWindowTarget,
): Promise<DiscoveredContextWindow> {
  let liveProbeError: string | null = null
  if (target.allowNetwork) {
    const live = await probeLiveModelsEndpoint(target)
    if (live.kind === 'found')
      return { contextWindow: live.window, source: 'live_models_endpoint', liveProbeError: null }
    liveProbeError = live.error
  }
  return {
    contextWindow: defaultContextWindowForModel(target.model),
    source: 'profile_default',
    liveProbeError,
  }
}
