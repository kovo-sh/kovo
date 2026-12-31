/**
 * In-process model provider of a simulated scan: `ProviderTestSeams.fetch` over S1's `createSynthFetch`, on the scan's
 * own `SimRuntime`. The product's whole provider path (failover, circuit, SSE parsing, governor) runs unchanged; only
 * the model behind the socket is scripted.
 *
 * Each reply takes seeded model latency, drawn from a `ChoiceTape` keyed by `(conversation, request)`: concurrent
 * workers interleave differently per seed, and never through the order their requests happened to arrive in. A profile
 * may draw its faults from the same tape, so a failing schedule replays and shrinks as one set of choices.
 */
import OpenAI from 'openai'
import { ChoiceTape, choiceKey } from '../../scripts/lib/synth-llm/choice-tape.ts'
import { createSynthFetch } from '../../scripts/lib/synth-llm/in-process-fetch.ts'
import type { SynthPolicy } from '../../scripts/lib/synth-llm/policies.ts'
import {
  createSynthRouter,
  type SynthClock,
  type SynthRouter,
} from '../../scripts/lib/synth-llm/server.ts'
import type {
  FaultPlan,
  PlannedSynthReply,
  SynthRequestView,
} from '../../scripts/lib/synth-llm/types.ts'
import type { ResolvedModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import type { ProviderTestSeams } from '../../src/server/runtime/llm/provider-core-options.ts'
import type { HostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { SimRuntime } from './sim-runtime.ts'
import type { ChoiceOverride } from './stateful-sim.ts'

/** The seeded choices of one scan: target latency + faults, and model latency + faults. */
export interface SimTapes {
  readonly target: ChoiceTape
  readonly latency: ChoiceTape
}

/** Draw a recorded choice in `[0, n)`; `0` must be the canonical option (no fault). */
export type ChoicePick = (n: number) => number

export interface SimTapeOptions {
  /** Choices to force, by {@link ChoiceOverride} key. */
  readonly forced?: ReadonlyMap<string, number>
  /** Every choice not forced is `0` instead of the seed's (replay and shrinking). */
  readonly canonicalDefault?: boolean
  /** Every reply takes the canonical latency: only faults are chosen, so a shrink never grows with the scan's traffic. */
  readonly steadyLatency?: boolean
}

/** A tape whose `latency` sites have one option, the canonical one. */
class SteadyLatencyTape extends ChoiceTape {
  override draw(...[at, n, weights]: Parameters<ChoiceTape['draw']>): number {
    return super.draw(at, at.site === 'latency' ? 1 : n, weights)
  }
}

export function createSimTapes(seed: number, options: SimTapeOptions = {}): SimTapes {
  const {
    forced = new Map<string, number>(),
    canonicalDefault = false,
    steadyLatency = false,
  } = options
  const Tape = steadyLatency ? SteadyLatencyTape : ChoiceTape
  const tape = (name: keyof SimTapes): ChoiceTape => {
    const prefix = `${name}\0`
    const own = [...forced].filter(([key]) => key.startsWith(prefix))
    return new Tape(`${name}:${seed}`, {
      forced: new Map(own.map(([key, value]) => [key.slice(prefix.length), value])),
      canonicalDefault,
    })
  }
  return { target: tape('target'), latency: tape('latency') }
}

/** Every non-canonical choice drawn so far: with `canonicalDefault`, forcing these replays the scan. */
export const overridesOf = (tapes: SimTapes): ChoiceOverride[] =>
  (['latency', 'target'] as const).flatMap(name =>
    tapes[name].nonCanonical().map(e => ({ key: `${name}\0${choiceKey(e)}`, value: e.choice })),
  )

export interface SimProfile {
  readonly id: string
  /** The wire fault of its `n`-th (1-based) model request; `undefined` = served clean. `pick` draws it from the tape. */
  readonly fault: (n: number, pick: ChoicePick) => FaultPlan | undefined
}

/** Where the scripted model listens: its session table and the `fetch` that reaches it. */
export interface SimModel {
  readonly sessions: Pick<SynthRouter, 'registerSession'>
  readonly send: typeof fetch
}

/** The virtual-clock lane: the handler runs in-process, with no socket. */
export function inProcessModel(clock: SynthClock): SimModel {
  const router = createSynthRouter()
  return { sessions: router, send: createSynthFetch(router, clock) }
}

/** The scan's clock as the model sees it: its stalls are virtual timers no caller aborts. */
export const modelClockOf = (runtime: HostRuntime): SynthClock => {
  const never = new AbortController().signal
  return { now: runtime.wallNow, sleep: ms => runtime.sleep(ms, never) }
}

/** The longest delay `setTimeout` takes. */
const NEVER_FIRES_MS = 2 ** 31 - 1

/**
 * The SDK arms the request window it is handed on the real clock, but a simulated call waits in virtual time: on a loaded
 * host the backstop fires while the scan's clock stands still, and the turn fails as a timeout nobody scheduled. It is
 * still armed and cleared, never due; the same window stays enforced on the scan's clock (`provider-stream-deadline.ts`).
 */
const armedFetch = OpenAI.prototype.fetchWithTimeout
OpenAI.prototype.fetchWithTimeout = function (url, init, _realMs, controller) {
  return armedFetch.call(this, url, init, NEVER_FIRES_MS, controller)
}

export interface SimProviderOptions {
  /** Default: {@link inProcessModel} on the scan's clock. */
  readonly model?: SimModel
  readonly seed: number
  /** Model latency and drawn faults ({@link createSimTapes}). */
  readonly latency: ChoiceTape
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
  maxTokens: 512,
  thinkingLevel: 'off',
  roleAffinity: 'any',
  // One reply (`DEFAULT_USAGE`: 40 out) costs $0.02, so a run budget is a turn budget. Only output has a price: the stub
  // usage says nothing of the real prompt size, by which money is set aside. The most one call can cost is $0.256.
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 500,
  retention: 'none',
  region: 'any',
  healthState: 'closed',
  cooldownUntil: null,
  lastError: null,
})

export function createSimProvider(options: SimProviderOptions): SimProvider {
  const { latency, runtime, seed, model = inProcessModel(modelClockOf(runtime)) } = options
  for (const { id, fault } of options.profiles) {
    let served = 0
    const policy: SynthPolicy = {
      id: 'scripted',
      plan: view => {
        const turn = (served += 1)
        const at = { sessionKey: id, turn, attempt: 0, site: 'fault.model' }
        const faults = fault(turn, n => latency.draw(at, n))
        return { ...options.brain(view), ...(faults ? { faults } : {}) }
      },
    }
    model.sessions.registerSession(id, { policy, seed })
  }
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
      return await model.send(request)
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
