/**
 * Priority model-profile pool for `createKovoScanRuntime` (arena cells, experiment smoke, benchmarks).
 *
 * Resolves every enabled, credentialed profile from `$KOVO_DATA_DIR` through Kovo's canonical `Store` +
 * `privateModelProfiles` loader (HMAC credential pin verification, `ORDER BY priority DESC`), skips profiles
 * whose circuit breaker is `open`, and narrows by an optional explicit name/model/endpoint filter. The
 * failover port walks that ordered pool when a provider reports an account/capacity failure (HTTP 402,
 * 429 / 5xx after the per-profile retry ladder, or a transport failure), so one unfunded provider never
 * strands a run while healthy higher- or lower-priority credits sit unused. Secrets never appear in errors.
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

/** Provider-level failures where the next profile in the pool may still serve the same request. */
export function isProfileFailoverStatus(status: number): boolean {
  return status === 0 || status === 402 || status === 429 || (status >= 500 && status <= 599)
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
  /** Called once per pool hop with the failing status and the index of the newly active profile. */
  readonly onFailover?: (status: number, nextIndex: number) => void
  /** Pool-wide pre-call guard (e.g. the run USD budget) given the summed spend of every profile client. */
  readonly beforeCall?: (spendUsd: number) => void
}

/**
 * Wrap an ordered profile pool as one `RuntimeLlmPort`. Each profile keeps its own client (retry ladder,
 * egress allowlist, spend meter); a failover status advances to the next profile and the switch is sticky
 * for the rest of the run. Non-failover errors (budget, 4xx request rejections) propagate unchanged.
 */
export function createFailoverLlmPort(
  configs: readonly RuntimeLlmProfileConfig[],
  createPort: (config: RuntimeLlmProfileConfig) => RuntimeLlmPort,
  opts: FailoverLlmPortOptions = {},
): RuntimeLlmPort {
  const first = configs[0]
  if (!first) throw new Error('createFailoverLlmPort requires at least one model profile')
  const ports: RuntimeLlmPort[] = [createPort(first)]
  let active = 0
  const portAt = (i: number): RuntimeLlmPort => {
    while (ports.length <= i) ports.push(createPort(configs[ports.length]!))
    return ports[i]!
  }
  const spendUsd = (): number => ports.reduce((n, p) => n + p.spendUsd(), 0)
  return {
    get model(): string {
      return portAt(active).model
    },
    calls: () => ports.reduce((n, p) => n + p.calls(), 0),
    spendUsd,
    async complete(req: RuntimeLlmRequest): Promise<RuntimeLlmResponse> {
      opts.beforeCall?.(spendUsd())
      for (;;) {
        try {
          return await portAt(active).complete(req)
        } catch (err) {
          const canHop =
            err instanceof LlmUpstreamHttpError &&
            isProfileFailoverStatus(err.status) &&
            active + 1 < configs.length
          if (!canHop) throw err
          active += 1
          opts.onFailover?.(err.status, active)
        }
      }
    },
  }
}
