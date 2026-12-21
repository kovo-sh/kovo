/**
 * Single-profile stream implementation: pi-ai model + protocol stream wiring over the facade-owned
 * `makeFetch` (via `ProviderCoreHost`), and the `provider()` model registry.
 */
import type {
  Api,
  AssistantMessageEvent,
  Model,
  OpenRouterRouting,
  ProviderStreams,
} from '@earendil-works/pi-ai'
import { lazyStream } from '@earendil-works/pi-ai'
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
import { createModels, createProvider } from '@earendil-works/pi-ai/models'
import { DEFAULT_PROVIDER, type ProviderSettings, type ThinkingLevel } from '../../../domain.ts'
import {
  isOpenRouterEndpoint,
  resolveCacheStrategy,
  resolveCacheWriteCostPerMtok,
  resolveProviderRuntimePolicy,
  type ProviderRuntimePolicy,
} from '../../provider-runtime-policy.ts'
import {
  compactWireSessionKey,
  defaultMaxCalls,
  providerId,
  resolveProviderTimeouts,
  type MakeFetchInternalOptions,
  type Protocol,
  type ProviderConfig,
  type ProviderCoreHost,
  type ProviderOptions,
  type ProviderTestSeams,
} from './provider-core-options.ts'
import {
  SseToolCallArgTracker,
  wrapStreamWithToolCallIntegrity,
} from './provider-core-tool-args.ts'
import { llmConcurrencyGovernorFor, type ReleaseLlmPermit } from './llm-concurrency-governor.ts'
import { redactProviderText } from './provider-stream.ts'
import { runProviderBeforeRequestHooks } from './provider-transport-hooks.ts'

export interface ModelCompat {
  promptCacheKeyMode: 'enabled' | 'disabled'
  sendSessionAffinityHeaders: boolean
  sessionAffinityFormat: 'openrouter' | 'openai'
  cacheControlFormat?: 'anthropic'
  supportsCacheControlOnTools?: boolean
  maxTokensField?: 'max_tokens'
  /** OpenRouter `provider` routing object; present only on OpenRouter endpoints. */
  openRouterRouting?: OpenRouterRouting
}

/** OpenRouter default: cheapest healthy upstream first, with OpenRouter-side fallback to the next provider. */
const DEFAULT_OPENROUTER_ROUTING: Readonly<OpenRouterRouting> = Object.freeze({
  sort: 'price',
  allow_fallbacks: true,
})

/**
 * Cross-provider wire compat derived from the single `resolveCacheStrategy` (endpoint + protocol + vendor namespace):
 *  - `anthropic_ephemeral` / `openrouter_anthropic`: explicit `cache_control` breakpoints (system, last tool, conversation);
 *  - `disabled` (loopback vLLM / Ollama / llama.cpp): no `prompt_cache_key`, no affinity headers, legacy `max_tokens`
 *    so strict servers never answer HTTP 400;
 *  - `implicit_prefix`: automatic prefix caching keyed by `prompt_cache_key` + session-affinity headers.
 */
export function buildModelCompat(
  settings: Pick<ProviderConfig, 'endpoint'> &
    Partial<Pick<ProviderConfig, 'protocol' | 'model'>> & {
      /** Explicit OpenRouter routing; used verbatim instead of `DEFAULT_OPENROUTER_ROUTING`. */
      readonly openRouterRouting?: OpenRouterRouting
    },
): ModelCompat {
  const strategy = resolveCacheStrategy(settings)
  const openRouter = isOpenRouterEndpoint(settings.endpoint)
  const sessionAffinityFormat = openRouter ? ('openrouter' as const) : ('openai' as const)
  const routing = openRouter
    ? { openRouterRouting: settings.openRouterRouting ?? { ...DEFAULT_OPENROUTER_ROUTING } }
    : {}
  if (strategy === 'disabled') {
    return {
      promptCacheKeyMode: 'disabled',
      sendSessionAffinityHeaders: false,
      sessionAffinityFormat,
      maxTokensField: 'max_tokens',
      ...routing,
    }
  }
  const explicitBreakpoints =
    strategy === 'anthropic_ephemeral' || strategy === 'openrouter_anthropic'
  return {
    promptCacheKeyMode: 'enabled',
    sendSessionAffinityHeaders: true,
    sessionAffinityFormat,
    ...(explicitBreakpoints
      ? { cacheControlFormat: 'anthropic' as const, supportsCacheControlOnTools: true }
      : {}),
    ...routing,
  }
}

type PayloadHook = (payload: unknown, model: Model<'openai-responses'>) => unknown

/**
 * pi-ai maps `compat.openRouterRouting` onto `provider` only for chat-completions; the Responses API ignores it, so
 * stamp the same object on the Responses body here (after any caller `onPayload`) to keep one routing contract.
 */
function withOpenRouterRoutingPayload(
  routing: OpenRouterRouting | undefined,
  inner: PayloadHook | undefined,
): PayloadHook | undefined {
  if (!routing) return inner
  return async (payload, model) => {
    const next = inner ? await inner(payload, model) : undefined
    const body = next === undefined ? payload : next
    if (typeof body !== 'object' || body === null) return body
    return { ...body, provider: routing }
  }
}

function protocolToApi(protocol: ProviderSettings['protocol']): Protocol {
  if (protocol === 'responses') return 'openai-responses'
  if (protocol === 'chat-completions') return 'openai-completions'
  return 'anthropic-messages'
}

function buildProviderModel(
  settings: ProviderConfig,
  api: Protocol,
  candidatePolicy: ProviderRuntimePolicy,
): Model<Protocol> {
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
    compat: buildModelCompat(settings) as Model<Protocol>['compat'],
  }
}

export function buildSingleStreamImpl(
  host: ProviderCoreHost,
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  callCounter: { count: number; maxCalls: number },
  profileId: string | undefined,
  fetchInternal: Omit<MakeFetchInternalOptions, 'affinity'>,
) {
  const api = protocolToApi(settings.protocol)
  const effectiveThinking: ThinkingLevel =
    scenario === 'connection'
      ? 'off'
      : (options.thinkingLevel ?? settings.thinkingLevel ?? DEFAULT_PROVIDER.thinkingLevel)
  const candidatePolicy = resolveProviderRuntimePolicy(settings, {
    role: options.roleAffinity,
    purpose: scenario === 'connection' ? 'connection' : options.purpose,
    thinkingLevel: effectiveThinking,
  })
  const activeThinking = candidatePolicy.thinkingLevel
  const thinkingEnabled = activeThinking !== 'off'
  const model = buildProviderModel(settings, api, candidatePolicy)
  const openRouterRouting = (model.compat as ModelCompat | undefined)?.openRouterRouting
  const connection = scenario === 'connection'
  const redactError = (text: string) => redactProviderText(text, settings.key, options.secrets)
  const effectiveTotalTimeoutMs = resolveProviderTimeouts(options.timeouts, candidatePolicy).totalMs
  const makeCallContext = (effectiveSessionId?: string) => {
    // Transport hooks run exactly once per call; `makeFetch` stamps the same resolved affinity on the wire.
    const hooked = runProviderBeforeRequestHooks({
      endpoint: settings.endpoint,
      model: settings.model,
      sessionId: effectiveSessionId,
      runId: options.runId,
      scenario,
    })
    const resolvedSessionId = compactWireSessionKey(hooked.sessionId)
    options.onCandidatePolicy?.(candidatePolicy, settings)
    const tracker = new SseToolCallArgTracker()
    const send = host.makeFetch(settings, scenario, options, callCounter, profileId, {
      ...fetchInternal,
      argTracker: tracker,
      candidatePolicy,
      affinity: {
        headers: hooked.headers,
        ...(resolvedSessionId ? { sessionId: resolvedSessionId } : {}),
      },
    })
    const streamOpts = {
      fetch: send,
      maxTokens: candidatePolicy.maxTokens,
      maxRetries: 0,
      timeoutMs: effectiveTotalTimeoutMs,
      ...(resolvedSessionId ? { sessionId: resolvedSessionId } : {}),
      // R2-H-2: Applied LAST so primary/caller `sOpts.apiKey` can never overwrite it.
      apiKey: settings.key,
    }
    return { tracker, streamOpts }
  }

  let implementation: ProviderStreams
  if (api === 'openai-responses') {
    implementation = {
      stream: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
        return wrapStreamWithToolCallIntegrity(
          responses(selected as Model<'openai-responses'>, transcript, {
            ...sOpts,
            ...streamOpts,
            onPayload: withOpenRouterRoutingPayload(openRouterRouting, sOpts?.onPayload),
            ...(effectiveThinking !== 'off'
              ? { reasoningEffort: effectiveThinking }
              : { reasoningEffort: undefined }),
            ...(connection ? { toolChoice: 'required' as const } : {}),
          }),
          tracker,
          redactError,
        )
      },
      streamSimple: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
        return wrapStreamWithToolCallIntegrity(
          simpleResponses(selected as Model<'openai-responses'>, transcript, {
            ...sOpts,
            ...streamOpts,
            onPayload: withOpenRouterRoutingPayload(openRouterRouting, sOpts?.onPayload),
            ...(effectiveThinking !== 'off'
              ? { reasoning: effectiveThinking }
              : { reasoning: undefined }),
          }),
          tracker,
          redactError,
        )
      },
    }
  } else if (api === 'openai-completions') {
    implementation = {
      stream: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
        return wrapStreamWithToolCallIntegrity(
          chatCompletions(selected as Model<'openai-completions'>, transcript, {
            ...sOpts,
            ...streamOpts,
            ...(effectiveThinking !== 'off'
              ? { reasoningEffort: effectiveThinking }
              : { reasoningEffort: undefined }),
            ...(connection ? { toolChoice: 'required' as const } : {}),
          }),
          tracker,
          redactError,
        )
      },
      streamSimple: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
        return wrapStreamWithToolCallIntegrity(
          simpleChatCompletions(selected as Model<'openai-completions'>, transcript, {
            ...sOpts,
            ...streamOpts,
            ...(effectiveThinking !== 'off'
              ? { reasoning: effectiveThinking }
              : { reasoning: undefined }),
          }),
          tracker,
          redactError,
        )
      },
    }
  } else {
    implementation = {
      stream: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
        return wrapStreamWithToolCallIntegrity(
          messages(selected as Model<'anthropic-messages'>, transcript, {
            ...sOpts,
            ...streamOpts,
            thinkingEnabled,
            ...(activeThinking !== 'off' ? { effort: activeThinking } : {}),
            ...(connection
              ? { toolChoice: { type: 'tool' as const, name: 'kovo_connection' } }
              : {}),
          }),
          tracker,
          redactError,
        )
      },
      streamSimple: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
        return wrapStreamWithToolCallIntegrity(
          simpleMessages(selected as Model<'anthropic-messages'>, transcript, {
            ...sOpts,
            ...streamOpts,
            ...(activeThinking !== 'off' ? { reasoning: activeThinking } : {}),
          }),
          tracker,
          redactError,
        )
      },
    }
  }

  return { model, implementation }
}

/**
 * C26 W0 parity with `providerPool`: the single-profile path holds one permit of the profile's process-wide AIMD
 * governor per logical call (released when the stream settles, any outcome). Every HTTP 429 — including the
 * transient retries `makeFetch` absorbs in-fetch — and every proactive burst cooldown shrink the limit; a call that
 * settles without an error and without a throttle in its window grows it.
 */
function governSingleProfileStreams(
  settings: ProviderConfig,
  options: ProviderOptions,
): { options: ProviderOptions; govern: (implementation: ProviderStreams) => ProviderStreams } {
  const governor = llmConcurrencyGovernorFor(settings.id ?? '')
  let throttles = 0
  const governedOptions: ProviderOptions = {
    ...options,
    onTelemetry: event => {
      if (event.http429) {
        throttles++
        governor.noteThrottle('http_429')
      }
      options.onTelemetry?.(event)
    },
    onProfileFailure: (profileId, err, hard, meta) => {
      if (meta?.burstExhausted) {
        throttles++
        governor.noteThrottle('burst_cooldown')
      }
      options.onProfileFailure?.(profileId, err, hard, meta)
    },
  }
  const permitted = (
    selected: Model<Api>,
    start: () => AsyncIterable<AssistantMessageEvent>,
  ): ReturnType<ProviderStreams['stream']> => {
    let release: ReleaseLlmPermit | undefined
    let throttlesAtGrant = 0
    const setup = async () => {
      release = await governor.acquire(options.signal)
      options.onPermitGranted?.()
      throttlesAtGrant = throttles
      return start()
    }
    const onResult = (result: { stopReason?: string } | undefined) => {
      release?.()
      const clean =
        result !== undefined && result.stopReason !== 'error' && result.stopReason !== 'aborted'
      if (release && clean && throttles === throttlesAtGrant) governor.noteSuccess()
    }
    return lazyStream(selected, setup, { onResult }, options.signal)
  }
  const govern = (implementation: ProviderStreams): ProviderStreams => ({
    stream: (selected, transcript, sOpts) =>
      permitted(selected, () => implementation.stream(selected, transcript, sOpts)),
    streamSimple: (selected, transcript, sOpts) =>
      permitted(selected, () => implementation.streamSimple(selected, transcript, sOpts)),
  })
  return { options: governedOptions, govern }
}

export function providerWithHost(
  host: ProviderCoreHost,
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  testSeams: ProviderTestSeams,
) {
  const callCounter = { count: 0, maxCalls: options.maxCalls ?? defaultMaxCalls }
  const governed = governSingleProfileStreams(settings, options)
  const { model, implementation } = buildSingleStreamImpl(
    host,
    settings,
    scenario,
    governed.options,
    callCounter,
    settings.id,
    {
      chargeLogicalTurn: true,
      retryTransientInFetch: true,
      testSeams,
    },
  )
  const models = createModels({ identity: { attribution: null } })
  models.setProvider(
    createProvider<Api>({
      id: providerId,
      auth: {
        apiKey: {
          name: 'Workspace provider key',
          resolve: async () => ({ auth: { apiKey: settings.key } }),
        },
      },
      api: governed.govern(implementation),
      models: [model],
    }),
  )
  return { models, model }
}
