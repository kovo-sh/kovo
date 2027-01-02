/**
 * One provider attempt: the `pi-ai` model of a profile and `openProfileStream`, its protocol stream over `makeFetch`
 * under the profile's AIMD permit.
 */
import type { Model, ProviderStreams } from '@earendil-works/pi-ai'
import {
  stream as messages,
  streamSimple as simpleMessages,
} from '@earendil-works/pi-ai/api/anthropic-messages'
import {
  stream as chatCompletions,
  streamSimple as simpleChatCompletions,
} from '@earendil-works/pi-ai/api/openai-completions'
import {
  stream as responses,
  streamSimple as simpleResponses,
} from '@earendil-works/pi-ai/api/openai-responses'
import {
  DEFAULT_PROVIDER,
  inItsRegion,
  knownProviderAt,
  type ProviderSettings,
  type ThinkingLevel,
} from '../../../domain.ts'
import {
  isOpenRouterEndpoint,
  resolveCacheStrategy,
  resolveCacheWriteCostPerMtok,
  resolveProviderRuntimePolicy,
  type ProviderRuntimePolicy,
} from '../../provider-runtime-policy.ts'
import { isPrivacySwitchOn } from '../../../domain/env-switch.ts'
import { OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS } from '../../core/budgets/run-safety-budgets-llm.ts'
import { isErr, mapResult, ok, type Result } from '../../core/fx/result.ts'
import type { LlmCallOverBudget, LlmCallRates, LlmHostLookup } from '../../core/ports/llm-spend.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { defaultRuntimeEnv } from '../../core/fx/runtime-env.ts'
import { assertNever } from '../../run-status.ts'
import { CallInput, transcriptPartsOf } from './counted-input.ts'
import {
  callAskOf,
  callCeilingRates,
  compactWireSessionKey,
  providerId,
  resolveProviderTimeouts,
  type LlmPermitGrant,
  type Protocol,
  type ProviderAttemptState,
  type ProviderConfig,
  type ProviderOptions,
  type ProviderTestSeams,
} from './provider-core-options.ts'
import {
  SseToolCallArgTracker,
  wrapStreamWithToolCallIntegrity,
} from './provider-core-tool-args.ts'
import {
  llmConcurrencyGovernorFor,
  type LlmConcurrencyGovernor,
} from './llm-concurrency-governor.ts'
import { startEventLoopDelayMonitor } from './provider-core-telemetry.ts'
import { makeFetch } from './provider-fetch-transport.ts'
import {
  type CallRoute,
  listedHosts,
  listedRatesAfterRefusal,
  routeOf,
} from './provider-routing.ts'
import { redactProviderText } from './provider-stream.ts'
import { runProviderBeforeRequestHooks } from './provider-transport-hooks.ts'
import { providerWireFetch } from './provider-wire-fetch.ts'

export interface ModelCompat {
  promptCacheKeyMode: 'enabled' | 'disabled'
  sendSessionAffinityHeaders: boolean
  sessionAffinityFormat: 'openrouter' | 'openai'
  cacheControlFormat?: 'anthropic'
  supportsCacheControlOnTools?: boolean
  maxTokensField?: 'max_tokens'
  supportsStore?: false
  supportsDeveloperRole?: false
  supportsReasoningEffort?: true
}

/**
 * The Chat Completions body DeepInfra, Fireworks and Together document: the instructions are a `system` message (DeepInfra
 * lists no `developer` role), the output ceiling is `max_tokens`, there is no `store`, and
 * `reasoning_effort` sets the thinking level (`pi-ai` would leave it out at Together). Parasail gets the same: it documents
 * `system`, `max_tokens` and whatever vLLM takes.
 */
const DOCUMENTED_CHAT_BODY = {
  maxTokensField: 'max_tokens',
  supportsStore: false,
  supportsDeveloperRole: false,
  supportsReasoningEffort: true,
} as const satisfies Partial<ModelCompat>

/**
 * Cross-provider wire compat derived from the single `resolveCacheStrategy` (endpoint + protocol + vendor namespace):
 *  - `anthropic_ephemeral` / `openrouter_anthropic`: explicit `cache_control` breakpoints (system, last tool, conversation);
 *  - `disabled` (loopback vLLM / Ollama / llama.cpp): no `prompt_cache_key`, no affinity headers, legacy `max_tokens`
 *    so strict servers never answer HTTP 400;
 *  - `implicit_prefix`: automatic prefix caching keyed by `prompt_cache_key` + session-affinity headers.
 */
export function buildModelCompat(
  settings: Pick<ProviderConfig, 'endpoint'> & Partial<Pick<ProviderConfig, 'protocol' | 'model'>>,
): ModelCompat {
  const strategy = resolveCacheStrategy(settings)
  const sessionAffinityFormat = isOpenRouterEndpoint(settings.endpoint)
    ? ('openrouter' as const)
    : ('openai' as const)
  if (strategy === 'disabled') {
    return {
      promptCacheKeyMode: 'disabled',
      sendSessionAffinityHeaders: false,
      sessionAffinityFormat,
      maxTokensField: 'max_tokens',
    }
  }
  const explicitBreakpoints =
    strategy === 'anthropic_ephemeral' || strategy === 'openrouter_anthropic'
  const runsItsOwnModels = knownProviderAt(settings.endpoint)?.serving.kind === 'own'
  return {
    promptCacheKeyMode: 'enabled',
    sendSessionAffinityHeaders: true,
    sessionAffinityFormat,
    ...(runsItsOwnModels && settings.protocol === 'chat-completions' ? DOCUMENTED_CHAT_BODY : {}),
    ...(explicitBreakpoints
      ? { cacheControlFormat: 'anthropic' as const, supportsCacheControlOnTools: true }
      : {}),
  }
}

function protocolToApi(protocol: ProviderSettings['protocol']): Protocol {
  if (protocol === 'responses') return 'openai-responses'
  if (protocol === 'chat-completions') return 'openai-completions'
  return 'anthropic-messages'
}

/** The thinking level and runtime policy one attempt on `settings` runs under. */
function resolveAttemptPolicy(
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
): { thinking: ThinkingLevel; policy: ProviderRuntimePolicy } {
  const connection = scenario === 'connection'
  const thinking = connection
    ? 'off'
    : (options.thinkingLevel ?? settings.thinkingLevel ?? DEFAULT_PROVIDER.thinkingLevel)
  const purpose = connection ? 'connection' : options.purpose
  const { id, ...unnamed } = settings
  const profile = { ...unnamed, ...(id !== undefined ? { id } : {}) }
  const policy = resolveProviderRuntimePolicy(profile, {
    ...(options.roleAffinity !== undefined ? { role: options.roleAffinity } : {}),
    ...(purpose !== undefined ? { purpose } : {}),
    thinkingLevel: thinking,
  })
  return { thinking, policy }
}

/** The `pi-ai` model of a profile, where its region puts it, under the caller's role, purpose, and thinking level. */
export function buildProviderModel(
  profile: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
): Model<Protocol> {
  const settings = inItsRegion(profile)
  const { policy: candidatePolicy } = resolveAttemptPolicy(settings, scenario, options)
  const api = protocolToApi(settings.protocol)
  return {
    id: settings.model,
    name: settings.model,
    provider: providerId,
    api,
    baseUrl:
      settings.protocol === 'messages' ? settings.endpoint.replace(/\/v1$/, '') : settings.endpoint,
    input: ['text'],
    reasoning: candidatePolicy.thinkingLevel !== 'off',
    contextWindow: candidatePolicy.contextWindow,
    maxTokens: candidatePolicy.maxTokens,
    cost: {
      input: candidatePolicy.pricing.inputCostPerMtok,
      output: candidatePolicy.pricing.outputCostPerMtok,
      cacheRead: candidatePolicy.pricing.cachedInputCostPerMtok,
      cacheWrite: resolveCacheWriteCostPerMtok(settings, candidatePolicy.pricing),
    },
    compat: buildModelCompat(settings) as NonNullable<Model<Protocol>['compat']>,
  }
}

export interface ProfileStreamCall {
  readonly method: 'stream' | 'streamSimple'
  readonly transcript: Parameters<ProviderStreams['stream']>[1]
  readonly streamOptions: Parameters<ProviderStreams['stream']>[2]
}

/** An attempt holding its profile's AIMD permit: the caller drains `stream`, settles the outcome, then releases. */
export interface OpenProfileStream {
  readonly stream: ReturnType<ProviderStreams['stream']>
  readonly attempt: ProviderAttemptState
  readonly governor: LlmConcurrencyGovernor
  /** Idempotent; must run before any retry backoff and on every exit path. */
  readonly release: () => void
}

/**
 * What the wire format adds to a transcript, set aside with it: the body does not exist yet when a call queues, and a hold
 * that must grow afterwards competes with every other call. Not a limit: the exact body decides the final hold.
 */
const WIRE_FRAMING_BYTES = 4_096

/** What a request that carries `content` weighs before its body exists. */
export const estimatedRequestBytes = (content: unknown): number =>
  WIRE_FRAMING_BYTES + Buffer.byteLength(JSON.stringify(content), 'utf8')

/** What OpenRouter lists for the attempt. Offline nothing is looked up: `makeFetch` then refuses the turn itself. */
async function hostsOf(
  settings: ProviderConfig,
  options: ProviderOptions,
  testSeams: ProviderTestSeams,
): Promise<LlmHostLookup> {
  if (isPrivacySwitchOn(defaultRuntimeEnv().env.KOVO_OFFLINE)) return { kind: 'not_asked' }
  const wireFetch = providerWireFetch(options, testSeams, OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS)
  return listedHosts(settings, options.spend?.prices ?? null, wireFetch)
}

/**
 * Set aside the most this attempt can cost, before it queues for a permit: waiting for money holds up no sibling and is
 * never provider time. `makeFetch` sizes the hold to the exact body.
 */
async function reserveAttempt(
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  listed: LlmCallRates | null,
  transcript: ProfileStreamCall['transcript'],
): Promise<Result<ProviderAttemptState['budget'], LlmCallOverBudget>> {
  if (!options.spend) return ok(null)
  const { policy } = resolveAttemptPolicy(settings, scenario, options)
  const { counted } = options.spend
  const input = new CallInput(counted, transcriptPartsOf(settings, transcript, WIRE_FRAMING_BYTES))
  const purpose = options.purpose ?? 'worker'
  const ask = callAskOf(settings, purpose, input.mostAsked(), policy.maxTokens, listed)
  const reserved = await options.spend.reserve(ask, options.signal)
  return mapResult(reserved, hold => ({ hold, listed, input }))
}

/**
 * Whether OpenRouter refused `attempt` because its prices rose past the cap of the call. They are looked up once more for
 * it, so the same call opened again is set aside, and capped, at the prices of now. Callers send it again once.
 */
export async function pricesRoseSince(
  settings: ProviderConfig,
  { budget, failure, streamAccepted }: ProviderAttemptState,
  options: ProviderOptions,
  testSeams: ProviderTestSeams,
): Promise<boolean> {
  const status = failure?.status ?? null
  if (!options.spend || budget === null || status === null || streamAccepted) return false
  const wireFetch = providerWireFetch(options, testSeams, OPENROUTER_GENERATION_LOOKUP_TIMEOUT_MS)
  const { prices } = options.spend
  const now = await listedRatesAfterRefusal(settings, status, budget.listed, prices, wireFetch)
  if (now === null) return false
  const [was, is] = [callCeilingRates(settings, budget.listed), callCeilingRates(settings, now)]
  return is.inputPerMtok > was.inputPerMtok || is.outputPerMtok > was.outputPerMtok
}

/**
 * Open exactly one attempt on `profile`, where its region puts it: its money, the run-limit check, one AIMD permit, one
 * upstream request. It never retries or fails over; `attempt` carries what the transport typed once the stream settles.
 * Refused when the run's budget cannot pay for it; a stopped run throws.
 */
export async function openProfileStream(
  profile: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  testSeams: ProviderTestSeams,
  call: ProfileStreamCall,
): Promise<Result<OpenProfileStream, LlmCallOverBudget>> {
  const settings = inItsRegion(profile)
  const lookup = await hostsOf(settings, options, testSeams)
  const listed = lookup.kind === 'listed' ? lookup.hosts : null
  const reserved = await reserveAttempt(settings, scenario, options, listed, call.transcript)
  if (isErr(reserved)) return reserved
  const budget = reserved.value
  const governor = options.governor ?? llmConcurrencyGovernorFor(settings.id ?? '', options.runtime)
  const now = (options.runtime ?? liveHostRuntime).monotonicNow
  let releasePermit: () => void
  let permit: LlmPermitGrant
  try {
    options.beforeCall?.()
    const { limit: governorLimit, queued: governorQueued } = governor.snapshot()
    const askedAtMs = now()
    releasePermit = await governor.acquire(options.signal)
    const permitWaitMs = Math.max(0, Math.round(now() - askedAtMs))
    permit = { permitWaitMs, governorLimit, governorQueued }
  } catch (error) {
    budget?.hold.release()
    throw error
  }
  const loopDelay = startEventLoopDelayMonitor()
  const release = (): void => {
    loopDelay.stop()
    releasePermit()
    budget?.hold.release()
  }
  try {
    options.onPermitGranted?.(permit)
    const attempt: ProviderAttemptState = {
      failure: null,
      egressDenied: null,
      streamAccepted: false,
      outputStarted: false,
      telemetryRecorded: false,
      permit,
      loopDelay,
      budget,
    }
    const ceiling = budget === null ? null : callCeilingRates(settings, listed)
    const route = routeOf(settings, lookup, ceiling)
    const stream = startProtocolStream(settings, scenario, options, testSeams, call, attempt, route)
    return ok({ stream, attempt, governor, release })
  } catch (error) {
    release()
    throw error
  }
}

function startProtocolStream(
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  testSeams: ProviderTestSeams,
  { method, transcript, streamOptions }: ProfileStreamCall,
  attempt: ProviderAttemptState,
  route: CallRoute,
): ReturnType<ProviderStreams['stream']> {
  const { thinking, policy } = resolveAttemptPolicy(settings, scenario, options)
  const connection = scenario === 'connection'
  const simple = method === 'streamSimple'
  // Transport hooks run exactly once per attempt; `makeFetch` stamps the same resolved affinity on the wire.
  const callerSessionId = streamOptions?.sessionId ?? options.sessionId
  const hooked = runProviderBeforeRequestHooks({
    endpoint: settings.endpoint,
    model: settings.model,
    ...(callerSessionId !== undefined ? { sessionId: callerSessionId } : {}),
    ...(options.runId !== undefined ? { runId: options.runId } : {}),
    scenario,
  })
  const sessionId = compactWireSessionKey(hooked.sessionId)
  options.onCandidatePolicy?.(policy, settings)
  const argTracker = new SseToolCallArgTracker()
  const wireOptions = {
    ...streamOptions,
    fetch: makeFetch(settings, scenario, options, {
      attempt,
      argTracker,
      candidatePolicy: policy,
      route,
      affinity: { headers: hooked.headers, ...(sessionId ? { sessionId } : {}) },
      testSeams,
    }),
    maxTokens: attempt.budget?.hold.outputTokens ?? policy.maxTokens,
    maxRetries: 0,
    timeoutMs: resolveProviderTimeouts(options.timeouts, policy).totalMs,
    ...(sessionId ? { sessionId } : {}),
    // R2-H-2: applied LAST so a caller's `apiKey` can never replace this profile's.
    apiKey: settings.key,
  }
  const model = buildProviderModel(settings, scenario, options)
  const effort = thinking === 'off' ? null : thinking
  const reasoning = effort === null ? {} : { reasoning: effort }
  const reasoningEffort = effort === null ? {} : { reasoningEffort: effort }

  const open = (): ReturnType<ProviderStreams['stream']> => {
    switch (settings.protocol) {
      case 'responses': {
        const selected = model as Model<'openai-responses'>
        if (simple)
          return simpleResponses(selected, transcript, { ...wireOptions, ...reasoning })
        return responses(selected, transcript, {
          ...wireOptions,
          ...reasoningEffort,
          ...(connection ? { toolChoice: 'required' as const } : {}),
        })
      }
      case 'chat-completions': {
        const selected = model as Model<'openai-completions'>
        if (simple)
          return simpleChatCompletions(selected, transcript, { ...wireOptions, ...reasoning })
        return chatCompletions(selected, transcript, {
          ...wireOptions,
          ...reasoningEffort,
          ...(connection ? { toolChoice: 'required' as const } : {}),
        })
      }
      case 'messages': {
        const selected = model as Model<'anthropic-messages'>
        if (simple)
          return simpleMessages(selected, transcript, { ...wireOptions, ...reasoning })
        return messages(selected, transcript, {
          ...wireOptions,
          thinkingEnabled: effort !== null,
          ...(effort ? { effort } : {}),
          ...(connection ? { toolChoice: { type: 'tool' as const, name: 'kovo_connection' } } : {}),
        })
      }
      default:
        return assertNever(settings.protocol, 'Unknown provider protocol')
    }
  }
  return wrapStreamWithToolCallIntegrity(open(), argTracker, text =>
    redactProviderText(text, settings.key, options.secrets),
  )
}
