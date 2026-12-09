/**
 * Priority model-profile pool for `createKovoScanRuntime` (arena cells, experiment smoke, benchmarks).
 *
 * Resolves every enabled, credentialed profile from `$KOVO_DATA_DIR` through Kovo's canonical `Store` +
 * `privateModelProfiles` loader (HMAC credential pin verification, `ORDER BY priority DESC`), skips profiles
 * whose circuit breaker is `open`, and narrows by an optional explicit name/model/endpoint filter. The
 * failover port walks that ordered pool when a provider reports an account/capacity/policy failure (HTTP 402,
 * a per-request 403 policy rejection, 429 / 5xx after the per-profile retry ladder, or a transport failure),
 * so one unfunded or flaky provider never strands a run while healthy lower-priority credits sit unused.
 * A one-off failure hops for that call alone, keeping the top profile (and its prompt cache) for every other caller;
 * account exhaustion (402) or back-to-back policy failures demote a profile for the rest of the run, and back-to-back
 * rate-limit / 5xx / transport failures only for a bounded cooldown. Secrets never appear in errors.
 */
import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { privateModelProfiles, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { Store } from '../store.ts'
import { isProfileFailoverStatus, LlmUpstreamHttpError } from '../core/ports/kovo-scan-runtime.ts'
import type {
  RuntimeLlmPort,
  RuntimeLlmProfileConfig,
  RuntimeLlmRequest,
  RuntimeLlmResponse,
  RuntimeReasoningEffort,
} from './kovo-scan-runtime-adapter.ts'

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
    name: p.name,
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
  /** Clock for transient-cooldown windows (default `Date.now`). */
  readonly nowMs?: () => number
}

/** Runtime counter names for provider back-pressure (raw host facts read by arena cell telemetry). */
export const RUNTIME_LLM_RETRY_COUNTERS = {
  retries: 'llm.retries',
  failovers: 'llm.profile_failovers',
  http429: 'llm.http_429',
  retryWaitMs: 'llm.retry_wait_ms',
} as const

/**
 * Retry-ladder + failover hooks that meter provider back-pressure as runtime counters: every retried attempt, every
 * HTTP 429 that triggered a retry or a profile hop, and the backoff (`Retry-After` / exponential) ms slept.
 */
export function runtimeLlmRetryCounters(bump: (name: string, delta?: number) => void): {
  readonly onRetry: (status: number, attempt: number, waitMs: number) => void
  readonly onFailover: (status: number) => void
} {
  const c = RUNTIME_LLM_RETRY_COUNTERS
  return {
    onRetry: (status, _attempt, waitMs) => {
      bump(c.retries)
      if (status === 429) bump(c.http429)
      if (waitMs > 0) bump(c.retryWaitMs, Math.round(waitMs))
    },
    onFailover: status => {
      bump(c.failovers)
      if (status === 429) bump(c.http429)
    },
  }
}

/** Cooldown a transiently failing profile sits out when the provider sent no longer `Retry-After`. */
const PROFILE_TRANSIENT_COOLDOWN_MS = 30_000
/** Ceiling on a provider-sent `Retry-After` cooldown so one profile recovers within the run. */
const PROFILE_TRANSIENT_COOLDOWN_MAX_MS = 300_000

/** Rate limiting (429), 5xx and transport failures clear on their own; the profile only sits out a cooldown. */
function isTransientStatus(status: number): boolean {
  return status === 0 || status === 429 || (status >= 500 && status <= 599)
}

/**
 * An upstream HTTP failure from one profile client, carrying the provider's parsed `Retry-After` (ms, `null` when
 * absent) so the pool can size that profile's cooldown. Still an `LlmUpstreamHttpError` for every isolating caller.
 */
export class LlmProfileHttpError extends LlmUpstreamHttpError {
  readonly retryAfterMs: number | null
  constructor(status: number, message: string, retryAfterMs: number | null) {
    super(status, message)
    this.name = 'LlmProfileHttpError'
    this.retryAfterMs = retryAfterMs
  }
}

/** `Retry-After` as delta-seconds or an HTTP-date, in ms from `nowMs`; `null` when absent or unparseable. */
function parseRetryAfterHeaderMs(value: string | null, nowMs: number): number | null {
  const raw = (value ?? '').trim()
  if (!raw) return null
  if (/^\d+(?:\.\d+)?$/.test(raw)) return Math.round(Number(raw) * 1000)
  const at = Date.parse(raw)
  return Number.isFinite(at) ? Math.max(0, at - nowMs) : null
}

function transientCooldownMs(err: LlmUpstreamHttpError): number {
  const retryAfterMs = err instanceof LlmProfileHttpError ? (err.retryAfterMs ?? 0) : 0
  return Math.min(
    PROFILE_TRANSIENT_COOLDOWN_MAX_MS,
    Math.max(PROFILE_TRANSIENT_COOLDOWN_MS, retryAfterMs),
  )
}

/** Structured `error.type` / `error.code` tokens only: never free text, so no prompt, key, or header can leak. */
const ERROR_TOKEN_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$|^\d{1,6}$/

function errorToken(value: unknown, apiKey: string): string | null {
  const token = typeof value === 'number' && Number.isInteger(value) ? String(value) : value
  if (typeof token !== 'string' || !ERROR_TOKEN_RE.test(token)) return null
  const overlapsKey = token.includes(apiKey) || (token.length >= 8 && apiKey.includes(token))
  return apiKey && overlapsKey ? null : token
}

/**
 * `type/code` diagnostic from a (bounded) upstream error body, e.g. `permission_error/plan_ended`: only the
 * structured `error.type` and `error.code` tokens survive, anything token-unlike or overlapping the profile key is
 * dropped, and a non-JSON body yields `null`.
 */
function upstreamErrorDiagnostic(bodyText: string, apiKey: string): string | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(bodyText)
  } catch {
    return null // a non-JSON (or bounded-truncated) body carries no structured code: the status alone is reported
  }
  const root = (parsed ?? {}) as Record<string, unknown>
  const error = (
    typeof root.error === 'object' && root.error !== null ? root.error : root
  ) as Record<string, unknown>
  const tokens = [errorToken(error.type, apiKey), errorToken(error.code, apiKey)].filter(
    (t): t is string => t !== null,
  )
  return tokens.length > 0 ? [...new Set(tokens)].join('/') : null
}

/** Bounded read of a failed upstream response body (diagnostic `type/code` + the HTTP 400 capability probe). */
const LLM_ERROR_BODY_MAX_BYTES = 16_384

/** At most `LLM_ERROR_BODY_MAX_BYTES` of a failed response body (stream cancelled past it), decoded as UTF-8. */
export async function readUpstreamErrorBody(res: Response): Promise<string> {
  const reader = res.body?.getReader()
  if (!reader) return ''
  const chunks: Uint8Array[] = []
  let size = 0
  while (size < LLM_ERROR_BODY_MAX_BYTES) {
    const { done, value } = await reader.read()
    if (done) break
    chunks.push(value)
    size += value.byteLength
  }
  if (size >= LLM_ERROR_BODY_MAX_BYTES) await reader.cancel()
  return new TextDecoder().decode(Buffer.concat(chunks).subarray(0, LLM_ERROR_BODY_MAX_BYTES))
}

/**
 * Profile-labelled upstream HTTP error for a failed response, e.g. `LLM upstream My Profile rejected request with
 * HTTP 403 (permission_error/plan_ended)`: profile name (else model), status, and the sanitized `error.type/code`
 * only (never body text, headers, or the key), plus the provider's `Retry-After` for the pool cooldown.
 */
export async function upstreamProfileHttpError(
  config: RuntimeLlmProfileConfig,
  res: Response,
  verb: 'returned' | 'rejected request with',
  bodyText?: string,
): Promise<LlmProfileHttpError> {
  const text = bodyText ?? (await readUpstreamErrorBody(res))
  const code = upstreamErrorDiagnostic(text, config.apiKey)
  const label = config.name ?? config.model
  const message = `LLM upstream ${label} ${verb} HTTP ${res.status}${code ? ` (${code})` : ''}`
  const retryAfterMs = parseRetryAfterHeaderMs(res.headers.get('retry-after'), Date.now())
  return new LlmProfileHttpError(res.status, message, retryAfterMs)
}

/**
 * Wrap an ordered profile pool as one `RuntimeLlmPort`. Each profile keeps its own client (retry ladder, egress
 * allowlist, spend meter). Every call starts at the highest-priority profile that is not demoted and walks down the
 * remaining non-demoted profiles on a failover status. A one-off failure hops for that call alone. A profile is
 * demoted on account exhaustion (402) or on a failover status while its previous settled call also failed (no
 * success in between, concurrent callers included): permanently for 402 and non-transient statuses, and for a
 * bounded cooldown (`Retry-After` honored) on 429 / 5xx / transport failures, after which new calls recover to it.
 * Demotion is per-profile state, so N concurrent callers failing on one profile demote exactly that profile and
 * never skip a healthy lower-priority one. Non-failover errors (budget, HTTP 400 request rejections) and an exhausted
 * pool propagate the failing error unchanged.
 */
export function createFailoverLlmPort(
  configs: readonly RuntimeLlmProfileConfig[],
  createPort: (config: RuntimeLlmProfileConfig) => RuntimeLlmPort,
  opts: FailoverLlmPortOptions = {},
): RuntimeLlmPort {
  const first = configs[0]
  if (!first) throw new Error('createFailoverLlmPort requires at least one model profile')
  const now = opts.nowMs ?? Date.now
  const ports: RuntimeLlmPort[] = [createPort(first)]
  // Run-scoped, one slot per configured profile: "the most recent settled call failed" and the demotion deadline
  // (`0` = serving, a timestamp = transient cooldown, `Infinity` = demoted for the rest of the run).
  const lastCallFailed: boolean[] = configs.map(() => false)
  const demotedUntil: number[] = configs.map(() => 0)
  const portAt = (i: number): RuntimeLlmPort => {
    while (ports.length <= i) ports.push(createPort(configs[ports.length]!))
    return ports[i]!
  }
  const nextServing = (from: number, at: number): number => {
    for (let j = from; j < configs.length; j += 1) if (demotedUntil[j]! <= at) return j
    return -1
  }
  /** First serving profile; with none, the soonest-recovering cooldown, else the last profile (its error propagates). */
  const primaryIndex = (at: number): number => {
    const serving = nextServing(0, at)
    if (serving >= 0) return serving
    let soonest = configs.length - 1
    for (let j = 0; j < configs.length; j += 1)
      if (demotedUntil[j]! < demotedUntil[soonest]!) soonest = j
    return soonest
  }
  const spendUsd = (): number => ports.reduce((n, p) => n + p.spendUsd(), 0)
  return {
    get model(): string {
      return portAt(primaryIndex(now())).model
    },
    calls: () => ports.reduce((n, p) => n + p.calls(), 0),
    spendUsd,
    async complete(req: RuntimeLlmRequest): Promise<RuntimeLlmResponse> {
      opts.beforeCall?.(spendUsd())
      for (let i = primaryIndex(now()); ;) {
        try {
          const out = await portAt(i).complete(req)
          lastCallFailed[i] = false
          return out
        } catch (err) {
          if (!(err instanceof LlmUpstreamHttpError) || !isProfileFailoverStatus(err.status))
            throw err
          const at = now()
          if (isAccountExhaustedStatus(err.status)) demotedUntil[i] = Infinity
          else if (lastCallFailed[i] === true) {
            const until = isTransientStatus(err.status) ? at + transientCooldownMs(err) : Infinity
            demotedUntil[i] = Math.max(demotedUntil[i]!, until)
          }
          lastCallFailed[i] = true
          const next = nextServing(i + 1, at)
          if (next < 0) throw err
          opts.onFailover?.(err.status, next)
          i = next
        }
      }
    },
  }
}
