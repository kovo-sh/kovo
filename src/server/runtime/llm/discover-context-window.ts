/**
 * Universal context-window discovery for a model profile that omits `contextWindow`. Three tiers, no model tables:
 *  1. Live `<endpoint>/models` probe through `EgressGateway` (same SSRF / loopback policy as provider streams), reading
 *     the OpenAI-compatible catalog's window field (`context_window` / `context_length` / `max_model_len` /
 *     `top_provider.context_length`).
 *  2. The `@earendil-works/pi-ai` built-in model catalog (endpoint-origin matches first).
 *  3. `defaultContextWindowForModel` (the Flash-family 1M default, else `CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW`).
 */
import type { ProviderProtocol } from '../../../domain.ts'
import {
  defaultContextWindowForModel,
  isFlashFamilyModelId,
  isLocalModelEnvEnabled,
} from '../../../domain.ts'
import { EgressGateway } from '../../boundary/egress/gateway.ts'
import { MODEL_CATALOG_PROBE_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import {
  MAX_EXPLICIT_CONTEXT_WINDOW,
  MIN_EXPLICIT_CONTEXT_WINDOW,
} from '../../provider-runtime-policy.ts'
import { redact } from '../../redact.ts'

/** Smallest live / catalog window accepted as real (smaller values are treated as absent). */
const MIN_DISCOVERED_CONTEXT_WINDOW = 4_096

export type ContextWindowSource =
  | 'live_models_endpoint'
  | 'pi_ai_catalog'
  | 'flash_family_default'
  | 'default_200k'

export interface ContextWindowTarget {
  readonly endpoint: string
  readonly model: string
  readonly protocol: ProviderProtocol
  readonly key: string
  /** `false` skips the live probe (offline catalog + default tiers only). */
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

/** Exact id first, then a vendor-prefix-insensitive match (`vendor/model` vs `model`). */
function idMatchRank(candidateId: string, model: string): 0 | 1 | null {
  const a = candidateId.trim().toLowerCase()
  const b = model.trim().toLowerCase()
  if (a === b) return 0
  if (a.endsWith('/' + b) || b.endsWith('/' + a)) return 1
  return null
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

/**
 * Window agreed by the best-ranked entries: the most common value among them (one outlier gateway listing a smaller
 * window does not override the vendor consensus), ties resolving to the smaller window.
 */
function bestWindow(candidates: readonly { rank: number; window: number }[]): number | null {
  if (candidates.length === 0) return null
  const topRank = Math.min(...candidates.map(c => c.rank))
  const counts = new Map<number, number>()
  for (const c of candidates)
    if (c.rank === topRank) counts.set(c.window, (counts.get(c.window) ?? 0) + 1)
  let best: { window: number; count: number } | null = null
  for (const [window, count] of counts) {
    if (!best || count > best.count || (count === best.count && window < best.window))
      best = { window, count }
  }
  return best?.window ?? null
}

function catalogAuthHeaders(target: ContextWindowTarget): Record<string, string> {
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
  const allowLocalModel = isLocalModelEnvEnabled()
  try {
    const response = await EgressGateway.egressFetch(
      url,
      { method: 'GET', headers: catalogAuthHeaders(target), redirect: 'error' },
      {
        allowLocalLab: false,
        allowedLoopbackOnlyHosts: allowLocalModel ? ['127.0.0.1', 'localhost'] : undefined,
        timeoutMs: MODEL_CATALOG_PROBE_BOUNDS.timeoutMs,
        maxResponseBytes: MODEL_CATALOG_PROBE_BOUNDS.maxResponseBytes,
      },
    )
    if (!response.ok)
      return { kind: 'missed', error: `GET /models returned HTTP ${response.status}` }
    const body: unknown = await response.json()
    const list = Array.isArray(body) ? body : asRecord(body)?.data
    if (!Array.isArray(list)) return { kind: 'missed', error: 'GET /models returned no model list' }
    const candidates: { rank: number; window: number }[] = []
    for (const item of list) {
      const entry = asRecord(item)
      if (!entry || typeof entry.id !== 'string') continue
      const rank = idMatchRank(entry.id, target.model)
      const window = rank === null ? null : windowFromCatalogEntry(entry)
      if (rank !== null && window !== null) candidates.push({ rank, window })
    }
    const window = bestWindow(candidates)
    return window === null ? { kind: 'missed', error: null } : { kind: 'found', window }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return {
      kind: 'missed',
      error: redact(target.key ? message.replaceAll(target.key, '[redacted]') : message),
    }
  }
}

async function lookupPiAiCatalog(target: ContextWindowTarget): Promise<number | null> {
  // Lazy: the generated catalog (~1.6K models) loads only on profile save, not at server start.
  const { getBuiltinModels, getBuiltinProviders } =
    await import('@earendil-works/pi-ai/providers/all')
  const endpointOrigin = new URL(target.endpoint).origin
  const candidates: { rank: number; window: number }[] = []
  for (const provider of getBuiltinProviders()) {
    for (const model of getBuiltinModels(provider)) {
      const idRank = idMatchRank(model.id, target.model)
      const window = idRank === null ? null : acceptedWindow(model.contextWindow)
      if (idRank === null || window === null) continue
      const sameOrigin =
        URL.canParse(model.baseUrl) && new URL(model.baseUrl).origin === endpointOrigin
      candidates.push({ rank: (sameOrigin ? 0 : 2) + idRank, window })
    }
  }
  return bestWindow(candidates)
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
  const catalog = await lookupPiAiCatalog(target)
  if (catalog !== null) return { contextWindow: catalog, source: 'pi_ai_catalog', liveProbeError }
  return {
    contextWindow: defaultContextWindowForModel(target.model),
    source: isFlashFamilyModelId(target.model) ? 'flash_family_default' : 'default_200k',
    liveProbeError,
  }
}
