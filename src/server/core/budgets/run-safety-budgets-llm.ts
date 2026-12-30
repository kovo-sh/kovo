/**
 * LLM runtime budgets (C22 W0-D, split from `run-safety-budgets.ts`).
 *
 * One authoritative home for the finite physical OOM ceilings and operational tuning resolvers of the LLM loop:
 * the swarm session startup floor, prompt-prefix char budget, per-tool-result byte cap, and the sandbox REPL /
 * bash pool size, and the host-compute thread lane width. Every env override is parsed as a positive integer (malformed / `0` / negative => default) and
 * clamped strictly into `[min, hardMax]`.
 * Env key names are owned by `core/config/schema.ts` (`LLM_RUNTIME_ENV_KEYS`, all `kind: 'operational'`).
 */
import { LLM_RUNTIME_ENV_KEYS } from '../config/schema.ts'
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'
import { parseBoundedBudgetEnv } from './run-safety-budgets-bounds.ts'

type BudgetEnv = Readonly<Record<string, string | undefined>>

/**
 * Conservative chars-per-token estimate used to convert token windows into char / byte budgets, and the swarm worker's
 * proactive overflow guard (`worker-checkpoint.ts`) converting bytes appended since the last provider-reported usage
 * into tokens. Residual Heuristic (Debt): one registered ratio, never a second local copy.
 */
export const LLM_CHARS_PER_TOKEN = 4

export const PROMPT_PREFIX_BUDGET_BOUNDS = Object.freeze({
  minChars: 8_000,
  hardMaxChars: 96_000,
  defaultShareRatio: 0.1,
  envKey: LLM_RUNTIME_ENV_KEYS.promptMaxChars,
} as const)

export const TOOL_OUTPUT_BUDGET_BOUNDS = Object.freeze({
  minBytes: 16 * 1024,
  hardMaxBytes: 96 * 1024,
  defaultShareRatio: 0.05,
  envKey: LLM_RUNTIME_ENV_KEYS.toolOutputMaxBytes,
} as const)

export const SANDBOX_REPL_POOL_BOUNDS = Object.freeze({
  defaultMax: 32,
  hardMax: 32,
  envKey: LLM_RUNTIME_ENV_KEYS.sandboxReplConcurrency,
} as const)

/**
 * Live `<endpoint>/models` context-window probe ceilings (`discoverContextWindow`). Gateway catalogs list hundreds of
 * models with descriptions (multi-MiB JSON); an oversize or slow body fails closed to the offline catalog tier.
 */
export const MODEL_CATALOG_PROBE_BOUNDS = Object.freeze({
  timeoutMs: 5_000,
  maxResponseBytes: 32 * 1024 * 1024,
} as const)

/** Process-lifetime memory of `(endpoint, model)` pairs that refused one wire capability; past it the oldest is relearned. */
export const WIRE_CAPABILITY_MEMORY_BOUNDS = Object.freeze({ maxPairs: 256 } as const)

const clampInt = (value: number, lo: number, hi: number): number =>
  Math.max(lo, Math.min(hi, Math.floor(value)))

function requireWindow(effectiveWindow: number, label: string): number {
  if (!Number.isFinite(effectiveWindow) || effectiveWindow < 1) {
    throw new RangeError(
      `${label}: effectiveWindow must be a finite positive token count (got ${String(effectiveWindow)})`,
    )
  }
  return Math.floor(effectiveWindow)
}

/** Char budget for the static prompt prefix (system rules + skills + digests). */
export function resolvePromptPrefixChars(
  effectiveWindow: number,
  env: BudgetEnv = defaultRuntimeEnv().env,
): number {
  const window = requireWindow(effectiveWindow, 'resolvePromptPrefixChars')
  const { minChars, hardMaxChars, defaultShareRatio, envKey } = PROMPT_PREFIX_BUDGET_BOUNDS
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  const hi = Math.max(minChars, Math.min(hardMaxChars, window * LLM_CHARS_PER_TOKEN))
  return clampInt(fromEnv ?? window * LLM_CHARS_PER_TOKEN * defaultShareRatio, minChars, hi)
}

/** Byte cap for one recorded tool result fed back into the working set. */
export function resolveToolOutputMaxBytes(
  effectiveWindow: number,
  env: BudgetEnv = defaultRuntimeEnv().env,
): number {
  const window = requireWindow(effectiveWindow, 'resolveToolOutputMaxBytes')
  const { minBytes, hardMaxBytes, defaultShareRatio, envKey } = TOOL_OUTPUT_BUDGET_BOUNDS
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  const hi = Math.max(minBytes, Math.min(hardMaxBytes, window * LLM_CHARS_PER_TOKEN))
  return clampInt(fromEnv ?? window * LLM_CHARS_PER_TOKEN * defaultShareRatio, minBytes, hi)
}

/** Sandbox REPL / `repo_bash` pool size: one slot per worker up to `defaultMax`; env clamps to `[1, hardMax]`. */
export function resolveSandboxReplPoolSize(
  workerConcurrency: number,
  env: BudgetEnv = defaultRuntimeEnv().env,
): number {
  const { defaultMax, hardMax, envKey } = SANDBOX_REPL_POOL_BOUNDS
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  if (fromEnv !== undefined) return clampInt(fromEnv, 1, hardMax)
  const workers =
    Number.isFinite(workerConcurrency) && workerConcurrency >= 1 ? workerConcurrency : 1
  return clampInt(workers, 1, defaultMax)
}

/**
 * C26 W0: host-compute `worker_threads` lane (repo search + post-ProgramGraph scanners). One isolate per host core,
 * capped at `defaultCap` so a wide swarm never oversubscribes the host; the env override clamps to `[1, hardMax]`.
 */
export const HOST_COMPUTE_POOL_CONCURRENCY_CAP = Object.freeze({
  defaultCap: 8,
  hardMax: 32,
  envKey: LLM_RUNTIME_ENV_KEYS.hostComputeConcurrency,
} as const)

/** Resolved host-compute lane width plus structured clamp telemetry (`clamped` when cores exceed the cap). */
export interface HostComputePoolConcurrency {
  readonly maxConcurrency: number
  readonly cores: number
  readonly cap: number
  readonly source: 'default' | 'env'
  readonly clamped: boolean
}

/** Host-compute lane width: `min(cores, cap)` where `cap` is the env override (clamped) or `defaultCap`. Pure. */
export function resolveHostComputePoolConcurrency(
  cores: number,
  env: BudgetEnv = defaultRuntimeEnv().env,
): HostComputePoolConcurrency {
  const { defaultCap, hardMax, envKey } = HOST_COMPUTE_POOL_CONCURRENCY_CAP
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  const cap = fromEnv !== undefined ? clampInt(fromEnv, 1, hardMax) : defaultCap
  const hostCores = Number.isFinite(cores) && cores >= 1 ? Math.floor(cores) : 1
  return {
    maxConcurrency: clampInt(hostCores, 1, cap),
    cores: hostCores,
    cap,
    source: fromEnv !== undefined ? 'env' : 'default',
    clamped: hostCores > cap,
  }
}

// C18: live per-turn LLM provider timeout budget (production producer of `ExecutionOptions.turnTimeouts`).
/**
 * Finite bounds on an operator `KOVO_LLM_TURN_TIMEOUT_MS` total per-turn ceiling (read via `readEngineRunConfig`). The
 * floor keeps a typo from starving every turn; the cap keeps one silent provider from holding a run for >10 min.
 */
export const LLM_TURN_TIMEOUT_BOUNDS = {
  minTotalTimeoutMs: 1_000,
  maxTotalTimeoutMs: 600_000,
} as const

/** The largest model request the provider transport sends by default; past it the call fails `request_size_limit`. */
// kovo-cap: physical:LLM_REQUEST_DEFAULT_MAX_BYTES
export const LLM_REQUEST_DEFAULT_MAX_BYTES = 4 * 1024 * 1024

/**
 * What a span-claim check's own text (system prompt, tool, claims, spans, probe) may take of that request, as the
 * transport counts it (`policy-corroboration/span-claim-probe-fit.ts`). The other half stays free for the provider
 * envelope, which that layer never sees. Past it recorded bodies are cut, and the prompt says so.
 */
export const SPAN_CLAIM_REQUEST_MAX_BYTES = LLM_REQUEST_DEFAULT_MAX_BYTES / 2

/**
 * How much of one recorded body the span-claim check reads inline: a shorter body is whole, a longer one shows this prefix
 * and the excerpts around what the claims quote or the host planted. The check pays for every page in reasoning, and
 * whole pages exhausted its output before it reported. Nothing is cut silently: each cut body counts what is not shown.
 */
// kovo-cap: physical:SPAN_CLAIM_INLINE_BODY_CHARS (counted per body as `hostOmittedCharacters`)
export const SPAN_CLAIM_INLINE_BODY_CHARS = 4_096

/** What an excerpt of a cut body shows on each side of the quote, and all a check re-asked after `length` reads inline. */
// kovo-cap: physical:SPAN_CLAIM_EXCERPT_CONTEXT_CHARS (counted per body as `hostOmittedCharacters`)
export const SPAN_CLAIM_EXCERPT_CONTEXT_CHARS = 256

/**
 * The least output room a span-claim check asks the provider for (reasoning and its one `report_span_check` call share
 * it), whatever lower `maxTokens` its profile row stores. At a stored 16,384, half of one recorded run's checks were cut
 * mid-reasoning at exactly that count and reported nothing, while served ones already took up to 14,034. It is a floor:
 * a profile that allows more keeps its own ceiling. `SPAN_CLAIM_OUTPUT_WINDOW_SHARE` bounds it on a small window.
 */
// kovo-cap: physical:SPAN_CLAIM_OUTPUT_FLOOR_TOKENS
export const SPAN_CLAIM_OUTPUT_FLOOR_TOKENS = 65_536

/** The most of a profile's context window that floor may take, so the prompt still fits a small local model. */
export const SPAN_CLAIM_OUTPUT_WINDOW_SHARE = 0.25

/** What one conversation of a judging used in all, and its longest single reply. */
export interface RecordedUse {
  readonly uncachedInputTokens: number
  readonly cachedInputTokens: number
  readonly outputTokens: number
  readonly longestReplyTokens: number
}

/**
 * What judging one case uses, until the run has judged one itself. It only sizes the money the main part leaves; what a call
 * is set aside at is a true bound of its own, so an estimate too low never overspends.
 * Source: the 1,532 judgings and 863 checks of 184 recorded runs (2026-12-25 to 2026-12-30), the mean over runs of each
 * run's mean. A judging cost $0.006 on small targets and $0.033 on real applications.
 */
export const RECORDED_JUDGING_USE = Object.freeze({
  judge: {
    uncachedInputTokens: 70_072,
    cachedInputTokens: 716_225,
    outputTokens: 11_034,
    longestReplyTokens: 2_314,
  },
  check: {
    uncachedInputTokens: 19_963,
    cachedInputTokens: 3_218,
    outputTokens: 7_475,
    longestReplyTokens: 6_847,
  },
  /** Only a conviction has its claims checked. */
  checksPerJudging: 0.5,
} as const satisfies {
  readonly judge: RecordedUse
  readonly check: RecordedUse
  readonly checksPerJudging: number
})

/** Longest wait for OpenRouter's record of a finished generation; past it the turn keeps no upstream name. */
// kovo-cap: physical:OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS
export const OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS = 3_000

/**
 * Physical read ceiling for ONE committed blob a Tier 2 Judged citation resolves (`git show <intakeHeadSha>:<path>`,
 * `policy-corroboration/span-attestor.ts`): a larger blob fails the citation closed as `blob_over_ceiling`.
 */
// kovo-cap: physical:TIER2_CITED_BLOB_MAX_BYTES
export const TIER2_CITED_BLOB_MAX_BYTES = 8 * 1024 * 1024

/**
 * Run-scoped failback demotion of a faulting provider profile: the `failback` stage of the run-shared circuit
 * (`RUN_SHARED_COOLDOWN_POLICY`, `runtime/llm/provider-circuit.ts`), the run's ONE failover/backoff state machine. Each
 * transient fault episode demotes the profile behind its healthy siblings for `floorMs * 2^(n-1)` (capped at `ceilingMs`), so turns
 * stop failing back to it every time its circuit cools down. At `stickyConsecutiveStalls` consecutive episodes (a
 * flapping profile) the demotion becomes the bounded sticky window `stickyCooldownMs`, so turns route straight to the
 * healthy sibling instead of re-stalling on it every turn (sessions pinned to it too, when the episodes were stream drops
 * or stalls inside one circuit window and the sibling serves the same model); once the window expires the profile may be probed again.
 * A demoted profile is still a last-resort hop (all-demoted pools lead with the earliest-expiring demotion), so routing
 * never loses a profile. The counter resets once a post-cooldown recovery runs stall-free for one full cooldown.
 */
export const PROVIDER_FAILBACK_BACKOFF_BOUNDS = Object.freeze({
  floorMs: 60_000,
  ceilingMs: 240_000,
  stickyConsecutiveStalls: 2,
  stickyCooldownMs: 600_000,
} as const)

/**
 * Turn-boundary failback of a fallback sticky pin (`runtime/llm/provider-circuit.ts` `orderCandidates`). A session
 * pinned to a lower-priority fallback after a transient primary fault stays KV-pinned to it while it serves well. Once
 * the higher-priority lead is routable (or `HALF_OPEN` with a free probe slot) and undemoted again, the pin is released
 * at the next turn boundary (never mid-turn) only when the fallback's recent median served latency is at least
 * `slowFallbackLatencyRatio` times the lead's, or when the lead has no latency sample yet (one session at a time measures
 * it). Behind such a slow fallback a demotion holds the lead back for at most `slowFallbackProbeCooldownMs`, not the
 * whole sticky window. Pin age never releases a pin: bouncing a healthy KV-warm session costs a cold prefill for nothing.
 */
export const PROVIDER_FALLBACK_PIN_BOUNDS = Object.freeze({
  slowFallbackLatencyRatio: 2,
  slowFallbackProbeCooldownMs: 60_000,
} as const)

/**
 * Assumed uncached prefill throughput (tokens per second) that extends first-event timeouts (`provider-runtime-policy.ts`).
 * Calibration: a deliberate worst case, not a measured mean. Providers usually prefill faster, so the estimate errs
 * towards a longer timeout. Recalibrate from first-token latency of uncached turns.
 */
const COLD_PREFILL_TOKENS_PER_SECOND = 2_500

/**
 * Expected uncached prefill throughput (tokens per second) that prices moving a warm conversation off a saturated primary
 * (`runtime/llm/provider-circuit-spillover.ts`). A break-even estimate, never a timeout.
 * Calibration: 76 cold prompts from 24 recorded scans: median 16,756 tok/s, slowest quarter 10,495 tok/s, secondary
 * provider alone 7,468 tok/s (10 samples). Set near the slowest provider, so a move rarely costs more than the wait.
 */
export const SATURATED_PIN_SHIFT_PREFILL_TOKENS_PER_SECOND = 8_000

/** Estimated time (ms) a provider with a cold cache spends reading `promptTokens`; the worst case unless given a rate. */
export function estimatedColdPrefillMs(
  promptTokens: number,
  tokensPerSecond: number = COLD_PREFILL_TOKENS_PER_SECOND,
): number {
  return Math.ceil((promptTokens / tokensPerSecond) * 1_000)
}

/**
 * Newest served-turn latency samples behind a recent median (`runtime/llm/provider-latency.ts`), so a provider that slows
 * down mid-run is seen within a few turns. Every sample is still kept for the rolling p99.
 */
export const PROVIDER_RECENT_LATENCY_SAMPLES = 16

/**
 * Active-streaming provider deadline (`runtime/llm/provider-stream-deadline.ts`, the `live-turn-driver.ts` hard guard).
 * An attempt's `totalTimeoutMs` bounds the wait before substantive output. Once the stream emits its first substantive
 * frame, its total deadline (still measured from request send) extends to `max(totalTimeoutMs,
 * activeStreamTotalTimeoutMs)`, so a healthy stream writing a long proof / tool call is never killed mid-body by
 * `llm.stall.deadline`. The first-event and idle watchdogs keep their tight windows, so a hung connection still fails
 * over fast, and the run horizon still bounds every turn.
 */
export const PROVIDER_ACTIVE_STREAM_DEADLINE_BOUNDS = Object.freeze({
  activeStreamTotalTimeoutMs: 900_000,
} as const)

/** Total deadline (ms from request send) of an attempt that is actively streaming substantive output. Pure. */
export function resolveActiveStreamTotalTimeoutMs(totalTimeoutMs: number): number {
  return Math.max(totalTimeoutMs, PROVIDER_ACTIVE_STREAM_DEADLINE_BOUNDS.activeStreamTotalTimeoutMs)
}

/** Provider timeout tier keying `PROVIDER_FAILOVER_WINDOW_BOUNDS` (structurally `ProviderTimeoutTier`). */
export type ProviderFailoverTier = 'fast' | 'medium' | 'reasoning'

/** Fast-switch windows a turn attempt gets while a backup profile is queued (the last candidate keeps its full policy). */
export interface ProviderFailoverWindow {
  /** First-substantive-token switch window before the uncached-prefill allowance (ms; floored at rolling p99 latency). */
  readonly firstEventSwitchMs: number
  /** Per-chunk idle switch window (ms). */
  readonly idleSwitchMs: number
}

/**
 * HA-W0-3: per-tier failover switch windows (`provider-runtime-policy.ts` `resolveTurnTimeouts`, `live-turn-timeouts.ts`
 * `resolveV9TurnTimeouts`). Fast models fail over at 10s because a stall there is almost always a dead provider. Medium
 * and reasoning tiers think silently before the first substantive token, so the same window would abandon healthy
 * reasoning turns whenever a backup exists. Every window is a base: the profile's rolling served-latency p99 floors it
 * (under the tier's no-token watchdog) and the actual uncached-prompt prefill allowance is added on top, so a cold
 * failback prefill is never mistaken for a stall. The static bases are Residual Heuristic (Debt).
 * A one-shot planner (`connection` purpose, always the fast tier) switches at `plannerFirstEventSwitchMs`.
 */
export const PROVIDER_FAILOVER_WINDOW_BOUNDS = Object.freeze({
  tiers: Object.freeze({
    fast: Object.freeze({
      firstEventSwitchMs: 10_000,
      idleSwitchMs: 12_000,
    }),
    medium: Object.freeze({
      firstEventSwitchMs: 20_000,
      idleSwitchMs: 25_000,
    }),
    reasoning: Object.freeze({
      firstEventSwitchMs: 40_000,
      idleSwitchMs: 45_000,
    }),
  } satisfies Record<ProviderFailoverTier, ProviderFailoverWindow>),
  plannerFirstEventSwitchMs: 20_000,
} as const)

/**
 * Longest silence a healthy attempt can show inside its own switch windows (first-event wait plus one idle gap, widest
 * tier). A stall shorter than this is an ordinary slow turn, so it never trips the run-shared circuit on its own.
 */
const LONGEST_TIER_SWITCH_SILENCE_MS = Math.max(
  ...Object.values(PROVIDER_FAILOVER_WINDOW_BOUNDS.tiers).map(
    w => w.firstEventSwitchMs + w.idleSwitchMs,
  ),
)

/** Per-turn provider timeout overrides (structurally `V9TurnTimeoutOverrides`; absent fields keep the per-candidate policy). */
export interface LlmTurnTimeoutBudgets {
  readonly firstEventTimeoutMs?: number
  readonly idleTimeoutMs?: number
  readonly totalTimeoutMs?: number
}

/**
 * Authoritative production `turnTimeouts` for `new Execution(...)`: the operator total-turn ceiling clamped to
 * `LLM_TURN_TIMEOUT_BOUNDS`, else `{}` so `resolveV9TurnTimeouts` keeps the per-candidate provider policy (including
 * the fast failover switch windows, which explicit overrides would otherwise pin).
 */
export function resolveLlmTurnTimeoutBudgets(config: {
  readonly llmTurnTimeoutMs: number | undefined
}): LlmTurnTimeoutBudgets {
  const raw = config.llmTurnTimeoutMs
  if (raw === undefined || !Number.isFinite(raw) || raw <= 0) return {}
  const { minTotalTimeoutMs, maxTotalTimeoutMs } = LLM_TURN_TIMEOUT_BOUNDS
  return {
    totalTimeoutMs: Math.min(maxTotalTimeoutMs, Math.max(minTotalTimeoutMs, Math.floor(raw))),
  }
}

/**
 * C26 W0: client-side AIMD in-flight governor per LLM profile (`runtime/llm/llm-concurrency-governor.ts`). The limit
 * starts at `initialLimit`, shrinks multiplicatively (`floor(limit * decreaseFactor)`, never below `minLimit`) on a
 * provider `429` / proactive burst cooldown (at most once per `decreaseCooldownMs`, so one burst of concurrent 429s
 * counts once), and grows by `+1` after `increaseAfterCleanResponses` consecutive clean responses up to `maxLimit`.
 * `permitMaxHoldMs` (2x the per-turn provider ceiling) reclaims a permit whose stream was abandoned unreleased; every
 * reclaim is counted on the governor snapshot (`reclaimed`), never silent.
 */
export const LLM_CONCURRENCY_GOVERNOR_BOUNDS = Object.freeze({
  initialLimit: 40,
  minLimit: 4,
  maxLimit: 64,
  decreaseFactor: 0.6,
  increaseAfterCleanResponses: 20,
  decreaseCooldownMs: 1_000,
  permitMaxHoldMs: 2 * LLM_TURN_TIMEOUT_BOUNDS.maxTotalTimeoutMs,
} as const)

/**
 * Run-wide provider circuit policy (`ProviderCircuitBreakerRouter.RUN_SHARED_COOLDOWN_POLICY`): one circuit shared by
 * every parallel hunter / planner / asset turn of a run (`engine/run-provider-circuit.ts`). Load-aware, so one slow
 * time-to-first-token under load never cools a healthy profile run-wide:
 *   - stalls trip only after `stallTripThreshold` independent stall attempts inside the circuit window (a success or a
 *     different failure kind resets the streak), or ONE stall that outlasted both `stallTimeoutMs` (the widest tier's
 *     switch windows, so a single reasoning pause only demotes) and the profile's rolling served-latency p99;
 *     a trip cools `stallCooldownMs`, doubling per undecayed strike up to `maxStallCooldownMs`;
 *   - `429`s are absorbed by the client-side AIMD governor first: a burst inside `rateLimitStrikeSpacingMs` (the
 *     governor's own decrease cooldown) is one strike, and only `rateLimitTripThreshold` strikes that outlast that many
 *     multiplicative decreases trip the circuit (for `rateLimitCooldownMs`, or `Retry-After`);
 *   - `serverErrorTripThreshold` consecutive 5xx trip;
 *   - `failback` (`PROVIDER_FAILBACK_BACKOFF_BOUNDS`) demotes a faulting profile behind healthy siblings without shedding it.
 *   - `fallbackPin` (`PROVIDER_FALLBACK_PIN_BOUNDS`) releases a slow fallback sticky pin at a turn boundary.
 */
// kovo-cap: physical:RUN_SHARED_PROVIDER_CIRCUIT
export const RUN_SHARED_COOLDOWN_POLICY = Object.freeze({
  stallTripThreshold: 2,
  stallTimeoutMs: LONGEST_TIER_SWITCH_SILENCE_MS,
  stallCooldownMs: 120_000,
  maxStallCooldownMs: 600_000,
  stallStrikeDecayMs: 600_000,
  rateLimitTripThreshold: 3,
  rateLimitStrikeSpacingMs: LLM_CONCURRENCY_GOVERNOR_BOUNDS.decreaseCooldownMs,
  rateLimitCooldownMs: 30_000,
  serverErrorTripThreshold: 2,
  failback: PROVIDER_FAILBACK_BACKOFF_BOUNDS,
  fallbackPin: PROVIDER_FALLBACK_PIN_BOUNDS,
} as const)

/**
 * Multi-profile `providerPool` sibling-cooldown wait (`runtime/llm/provider-core-pool.ts`). After every routable profile
 * of a logical call fails transiently while sibling profiles sit in a transient cooldown, the pool sleeps until the
 * soonest sibling recovers and re-routes instead of failing the call. One logical call sleeps at most `maxTotalWaitMs`
 * in total (always cut short by its `AbortSignal`); a recovery past that horizon fails closed with the last typed
 * provider failure, never a silent stall.
 */
export const LLM_POOL_COOLDOWN_WAIT_BOUNDS = Object.freeze({
  maxTotalWaitMs: 60_000,
  /**
   * HA-W0-3 wake spread: each waiting call sleeps an extra `random * min(wakeSpreadMaxMs, wait * wakeSpreadFraction)`
   * past the sibling's `recoversAtMs`, so concurrent calls parked on the same cooldown never re-hit it in one burst.
   * Bounded by the remaining `maxTotalWaitMs`.
   */
  wakeSpreadMaxMs: 1_000,
  wakeSpreadFraction: 0.25,
} as const)

/**
 * Swarm session physical ceilings (every coding-swarm session: the Root conversation and each sub-worker). These are
 * window-scaled OOM ceilings, never run budgets: the operator's USD / wall-clock budget (`OperatorBudget`,
 * `coding-swarm/types.ts`) is enforced by the run stop gate alone.
 * `checkpointRatio`: a session whose last reported input tokens (plus the bytes appended since, at the worker loop's
 * bytes-per-token estimate) reach this share of the model window checkpoints and restarts from a fresh opening turn.
 * `briefShareRatio`: byte share of the window any fresh opening turn (run-scoped board digest, checkpoint notes,
 * rejection history) may occupy. Structural invariant: `briefShareRatio <
 * checkpointRatio`, so a checkpoint reset always lands strictly below the threshold and can never re-trigger on its
 * own opening turn. Overflow is never silent: renderers drop the oldest entries first, print an explicit
 * `…N older entries omitted` marker, and count the omission in telemetry.
 */
export const SWARM_SESSION_BUDGET_BOUNDS = Object.freeze({
  checkpointRatio: 0.8,
  briefShareRatio: 0.25,
} as const)

/** Byte ceiling for one swarm session's fresh opening turn (board digest + notes), scaled to the model window. */
export function resolveSwarmSessionBriefMaxBytes(effectiveWindow: number): number {
  const window = requireWindow(effectiveWindow, 'resolveSwarmSessionBriefMaxBytes')
  return Math.floor(window * LLM_CHARS_PER_TOKEN * SWARM_SESSION_BUDGET_BOUNDS.briefShareRatio)
}

/**
 * Fail-fast startup floor (RangeError) for one swarm session window: the registered prompt-prefix budget plus the
 * fresh opening-turn brief budget plus the reserved `maxOutput` must land strictly below the checkpoint threshold
 * (`checkpointRatio * W`). Otherwise a session's opening turn already sits at (or past) its checkpoint and would
 * restart forever — a misconfigured profile, surfaced at run start, never a silent micro-budget.
 */
export function assertSwarmSessionStartupFloor(
  effectiveWindow: number,
  maxOutput: number,
  env: BudgetEnv = defaultRuntimeEnv().env,
): void {
  const window = requireWindow(effectiveWindow, 'assertSwarmSessionStartupFloor')
  const output = Number.isFinite(maxOutput) && maxOutput > 0 ? Math.floor(maxOutput) : 0
  const systemPromptTokens = Math.ceil(resolvePromptPrefixChars(window, env) / LLM_CHARS_PER_TOKEN)
  const briefTokens = Math.ceil(resolveSwarmSessionBriefMaxBytes(window) / LLM_CHARS_PER_TOKEN)
  const checkpointTokens = Math.floor(window * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio)
  const floorTokens = systemPromptTokens + briefTokens + output
  if (floorTokens >= checkpointTokens) {
    throw new RangeError(
      `assertSwarmSessionStartupFloor: systemPrompt ${systemPromptTokens} + brief ${briefTokens} + maxOutput ${output}` +
        ` = ${floorTokens} tokens reaches the checkpoint threshold ${checkpointTokens} of window ${window}`,
    )
  }
}
