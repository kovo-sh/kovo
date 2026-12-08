/**
 * Priority model-profile pool for `createKovoScanRuntime` (arena cells, experiment smoke, benchmarks).
 *
 * Resolves every enabled, credentialed profile from `$KOVO_DATA_DIR` through Kovo's canonical `Store` +
 * `privateModelProfiles` loader (HMAC credential pin verification, `ORDER BY priority DESC`), skips profiles
 * whose circuit breaker is `open`, and narrows by an optional explicit name/model/endpoint filter. The
 * failover port walks that ordered pool when a provider reports an account/capacity/policy failure (HTTP 402,
 * a per-request 403 policy rejection, 429 / 5xx after the per-profile retry ladder, or a transport failure),
 * so one unfunded or flaky provider never strands a run while healthy lower-priority credits sit unused.
 * Only account exhaustion (402) or a profile failing on back-to-back calls demotes it for the rest of the run;
 * a one-off failure hops for that call alone, keeping the top profile (and its prompt cache) for every other
 * caller. Secrets never appear in errors.
 */
import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { privateModelProfiles, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { Store } from '../store.ts'
import type {
  RuntimeLlmPort,
  RuntimeLlmProfileConfig,
  RuntimeLlmRequest,
  RuntimeLlmResponse,
  RuntimeReasoningEffort,
} from './kovo-scan-runtime-adapter.ts'

/** HTTP status (or `0` for a transport failure) surfaced by the runtime LLM client. */
export class LlmUpstreamHttpError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.name = 'LlmUpstreamHttpError'
    this.status = status
  }
}

/**
 * Provider-level failures where the next profile in the pool may still serve the same request: transport (`0`),
 * account exhaustion (402), a per-request provider policy rejection (403, e.g. a content filter), rate limiting
 * (429, after the per-profile `Retry-After` ladder), and 5xx. HTTP 400 stays a request-level rejection.
 */
export function isProfileFailoverStatus(status: number): boolean {
  return (
    status === 0 ||
    status === 402 ||
    status === 403 ||
    status === 429 ||
    (status >= 500 && status <= 599)
  )
}

/** Account-level exhaustion: the profile cannot serve ANY further call, so the pool demotes it at once. */
function isAccountExhaustedStatus(status: number): boolean {
  return status === 402
}

function toRuntimeProfileConfig(p: ResolvedModelProfile): RuntimeLlmProfileConfig {
  const reasoningEffort: RuntimeReasoningEffort =
    p.thinkingLevel === 'low' || p.thinkingLevel === 'medium' || p.thinkingLevel === 'high'
      ? p.thinkingLevel
      : 'medium'
  return {
    endpoint: p.endpoint.replace(/\/+$/, ''),
    model: p.model,
    protocol: p.protocol === 'responses' ? 'responses' : 'chat-completions',
    apiKey: p.key,
    inputCostPerMtok: p.inputCostPerMtok,
    cachedInputCostPerMtok: p.cachedInputCostPerMtok,
    outputCostPerMtok: p.outputCostPerMtok,
    reasoningEffort,
  }
}

/**
 * Order + narrow already-loaded profiles: enabled and not breaker-`open`, highest priority first, and (when
 * `profileFilter` is non-empty) only profiles whose name, model, or endpoint contains it. An explicit filter
 * that matches nothing yields `[]` (fail closed) rather than silently binding an unrequested provider.
 */
export function selectProfilePool(
  profiles: readonly ResolvedModelProfile[],
  profileFilter?: string | null,
): ResolvedModelProfile[] {
  const needle = (profileFilter ?? '').trim().toLowerCase()
  return profiles
    .filter(p => p.enabled && p.healthState !== 'open')
    .filter(
      p =>
        !needle ||
        p.name.toLowerCase().includes(needle) ||
        p.model.toLowerCase().includes(needle) ||
        p.endpoint.toLowerCase().includes(needle),
    )
    .sort((a, b) => b.priority - a.priority)
}

/** Ordered enabled, healthy, credentialed profile pool from `dataDir` (empty when none / no `kovo.sqlite`). */
export function resolveEnabledProfilesFromDataDir(
  dataDir: string,
  profileFilter?: string | null,
): RuntimeLlmProfileConfig[] {
  const resolvedDir = resolve(dataDir)
  if (!existsSync(join(resolvedDir, 'kovo.sqlite'))) return []
  const store = new Store(resolvedDir)
  try {
    return selectProfilePool(privateModelProfiles(store), profileFilter).map(toRuntimeProfileConfig)
  } finally {
    store.close()
  }
}

export interface FailoverLlmPortOptions {
  /** Called once per pool hop with the failing status and the index of the profile the call hops to. */
  readonly onFailover?: (status: number, nextIndex: number) => void
  /** Pool-wide pre-call guard (e.g. the run USD budget) given the summed spend of every profile client. */
  readonly beforeCall?: (spendUsd: number) => void
}

/**
 * Wrap an ordered profile pool as one `RuntimeLlmPort`. Each profile keeps its own client (retry ladder,
 * egress allowlist, spend meter). Every call starts at the run's primary profile and walks down the pool on a
 * failover status. The hop is per call unless the failure demotes the profile run-wide: account exhaustion
 * (402), or a failover status on a profile whose previous call also failed (no success in between). Demotion
 * only ever moves the primary forward. Non-failover errors (budget, HTTP 400 request rejections) and an
 * exhausted pool propagate the failing error unchanged.
 */
export function createFailoverLlmPort(
  configs: readonly RuntimeLlmProfileConfig[],
  createPort: (config: RuntimeLlmProfileConfig) => RuntimeLlmPort,
  opts: FailoverLlmPortOptions = {},
): RuntimeLlmPort {
  const first = configs[0]
  if (!first) throw new Error('createFailoverLlmPort requires at least one model profile')
  const ports: RuntimeLlmPort[] = [createPort(first)]
  // Per-profile "the most recent settled call failed" bit (one per configured profile, run-scoped).
  const lastCallFailed: boolean[] = configs.map(() => false)
  let primary = 0
  const portAt = (i: number): RuntimeLlmPort => {
    while (ports.length <= i) ports.push(createPort(configs[ports.length]!))
    return ports[i]!
  }
  const spendUsd = (): number => ports.reduce((n, p) => n + p.spendUsd(), 0)
  return {
    get model(): string {
      return portAt(primary).model
    },
    calls: () => ports.reduce((n, p) => n + p.calls(), 0),
    spendUsd,
    async complete(req: RuntimeLlmRequest): Promise<RuntimeLlmResponse> {
      opts.beforeCall?.(spendUsd())
      for (let i = primary; ; i += 1) {
        try {
          const out = await portAt(i).complete(req)
          lastCallFailed[i] = false
          return out
        } catch (err) {
          if (!(err instanceof LlmUpstreamHttpError) || !isProfileFailoverStatus(err.status))
            throw err
          const demote = isAccountExhaustedStatus(err.status) || lastCallFailed[i] === true
          lastCallFailed[i] = true
          if (demote && primary <= i && i + 1 < configs.length) primary = i + 1
          if (i + 1 >= configs.length) throw err
          opts.onFailover?.(err.status, i + 1)
        }
      }
    },
  }
}
