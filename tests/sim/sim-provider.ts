/**
 * In-process model provider of a simulated scan: `ProviderTestSeams.fetch` over S1's `createSynthFetch`, on the scan's
 * own `SimRuntime`. The product's whole provider path (failover, circuit, SSE parsing, governor) runs unchanged; only
 * the model behind the socket is scripted.
 *
 * Each reply takes seeded model latency, drawn from a `ChoiceTape` keyed by `(conversation, request)`: concurrent
 * workers interleave differently per seed, and never through the order their requests happened to arrive in.
 */
import { ChoiceTape } from '../../scripts/lib/synth-llm/choice-tape.ts'
import { createSynthFetch } from '../../scripts/lib/synth-llm/in-process-fetch.ts'
import type { SynthPolicy } from '../../scripts/lib/synth-llm/policies.ts'
import { createSynthRouter } from '../../scripts/lib/synth-llm/server.ts'
import type {
  FaultPlan,
  PlannedSynthReply,
  SynthRequestView,
} from '../../scripts/lib/synth-llm/types.ts'
import type { ResolvedModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import type { ProviderTestSeams } from '../../src/server/runtime/llm/provider-core-options.ts'
import type { HostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { SimRuntime } from './sim-runtime.ts'

export interface SimProfile {
  readonly id: string
  /** The wire fault its `n`-th (1-based) model request draws; `undefined` = served clean. */
  readonly fault: (n: number) => FaultPlan | undefined
}

export interface SimProviderOptions {
  readonly seed: number
  readonly runtime: HostRuntime & Pick<SimRuntime, 'attributeRealTimer'>
  /** Priority order: the first profile leads, the rest are failover targets. */
  readonly profiles: readonly SimProfile[]
  /** The scripted model: one reply per request, read from the request's own wire structure. */
  readonly brain: (view: SynthRequestView) => PlannedSynthReply
}

/** One model request as it reached a profile. */
export interface SimProviderRequest {
  readonly profileId: string
  readonly atMs: number
}

export interface SimProvider {
  readonly profiles: readonly ResolvedModelProfile[]
  readonly seams: ProviderTestSeams
  readonly requests: readonly SimProviderRequest[]
}

const ORIGIN = 'https://models.kovo-sim.example'
/** Model latency is one of these many steps of `LATENCY_STEP_MS`, at least one. */
const LATENCY_STEPS = 40
const LATENCY_STEP_MS = 50

const profileOf = (id: string, priority: number): ResolvedModelProfile => ({
  id,
  name: id,
  endpoint: `${ORIGIN}/s/${id}/v1`,
  model: 'kovo-synth',
  protocol: 'responses',
  key: `sk-sim-${id}`,
  enabled: true,
  priority,
  contextWindow: 128_000,
  maxTokens: 2048,
  thinkingLevel: 'off',
  roleAffinity: 'any',
  // One reply (`DEFAULT_USAGE`: 120 in, 40 out) costs $0.02, so a run budget is a turn budget.
  inputCostPerMtok: 100,
  cachedInputCostPerMtok: 100,
  outputCostPerMtok: 200,
  healthState: 'closed',
  cooldownUntil: null,
  lastError: null,
})

export function createSimProvider(options: SimProviderOptions): SimProvider {
  const { runtime, seed } = options
  const router = createSynthRouter()
  for (const { id, fault } of options.profiles) {
    let served = 0
    const policy: SynthPolicy = {
      id: 'scripted',
      plan: view => {
        const faults = fault((served += 1))
        return { ...options.brain(view), ...(faults ? { faults } : {}) }
      },
    }
    router.registerSession(id, { policy, seed })
  }
  const never = new AbortController().signal
  const model = createSynthFetch(router, {
    now: runtime.wallNow,
    sleep: ms => runtime.sleep(ms, never),
  })
  const latency = new ChoiceTape(`latency:${seed}`)
  const perConversation = new Map<string, number>()
  const requests: SimProviderRequest[] = []
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init)
    const profileId = new URL(request.url).pathname.split('/')[2] ?? ''
    // The run id in the key is random; the conversation is its last segment.
    const conversation = request.headers.get('x-session-id')?.split(':').at(-1) ?? ''
    const key = `${profileId}/${conversation}`
    const nth = (perConversation.get(key) ?? 0) + 1
    perConversation.set(key, nth)
    requests.push({ profileId, atMs: runtime.monotonicNow() })
    const at = { sessionKey: key, turn: nth, attempt: 0, site: 'latency' }
    const sdkTimeoutCleared = runtime.attributeRealTimer()
    try {
      await runtime.sleep((1 + latency.draw(at, LATENCY_STEPS)) * LATENCY_STEP_MS, request.signal)
      return await model(request)
    } finally {
      sdkTimeoutCleared()
    }
  }
  return {
    profiles: options.profiles.map((p, i) => profileOf(p.id, 100 - i)),
    seams: { fetch },
    requests,
  }
}
