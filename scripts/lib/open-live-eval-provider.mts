/**
 * The one gateway of live eval provider calls, over the production `src/server/runtime/llm/provider.ts`:
 *   - only the locked model (`DEFAULT_PROVIDER.model`), through the operator's own OpenRouter profile, unless the caller
 *     names a model preset: then only the first profile of that preset, so that one run measures one model;
 *   - refused in a merge gate (`KOVO_MERGE_GATE`) before any file or socket is opened;
 *   - `onlyIfChanged`: nothing is opened when no model-facing file changed since a git base;
 *   - every attempt, retries included, is held against the run's `SpendCeiling` before it is sent;
 *   - a reply is returned only when the OpenRouter host that served it fits the provider routing, which only a profile at
 *     OpenRouter can have;
 *   - disposing the gateway prints the run's provider retries and exact dollars.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import type { Api, AssistantMessage, Context, Model } from '@earendil-works/pi-ai'
import { isOpenRouterOrigin, type ProviderRouting } from '../../src/domain/provider.ts'
import { err, ok, type Err, type Result } from '../../src/server/core/fx/result.ts'
import type {
  LlmCallHold,
  LlmCallOverBudget,
  LlmCharge,
  LlmSpendMeter,
} from '../../src/server/core/ports/llm-spend.ts'
import { providerOptionsFor } from '../../src/server/provider-runtime-policy.ts'
import { noProviderTestSeams } from '../../src/server/runtime/llm/provider-core-options.ts'
import { resolveOpenRouterGenerationMeta } from '../../src/server/runtime/llm/provider-routing.ts'
import { providerWireFetch } from '../../src/server/runtime/llm/provider-wire-fetch.ts'
import type { ResolvedModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import {
  provider,
  type ProviderFailureKind,
  type ProviderTestSeams,
  type UsageEvent,
} from '../../src/server/runtime/llm/provider.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import { registerBenchmarkProviderHooks } from './benchmark-provider-hooks.ts'
import { lockedFlashProfile, presetProfiles } from './eval-model-custody.mts'
import {
  changedPathsSince,
  modelFacingChanges,
  modelFacingFiles,
} from './flash-dx-eval-discovery.mts'
import { SpendCeiling } from './flash-dx-eval-dump.mts'
import {
  providerFailureOf,
  type ServingProviderCount,
  servingProviderCounts,
} from './flash-dx-eval-transport.mts'

/** One single-turn call, in the production provider's own `Context` (native tools included). */
export interface EvalRequest {
  readonly scenario: string
  readonly contextOf: (model: Model<Api>) => Context
  readonly signal: AbortSignal
}

/** What one call cost and how often the provider had to be asked again, over all its attempts. */
export interface EvalCallSpend {
  readonly retries: number
  readonly http429: number
  readonly retryWaitMs: number
  /** Sum of the costs OpenRouter itself reported. */
  readonly exactUsd: number
  /** Attempts that may have been charged without a reported cost, and the most they can have cost together. */
  readonly unpricedAttempts: number
  readonly unpricedMaxUsd: number
}

export type EvalCompletion = { readonly spend: EvalCallSpend } & (
  | {
      readonly kind: 'reply'
      readonly message: AssistantMessage
      /** The OpenRouter host that served it; `null` when OpenRouter named none and the routing asks for none. */
      readonly servingProvider: string | null
    }
  /** A reply from a host the routing does not allow, or from one OpenRouter did not name: never to be graded. */
  | {
      readonly kind: 'provider_not_attested'
      readonly servingProvider: string | null
      readonly detail: string
    }
  | { readonly kind: 'over_budget'; readonly detail: string }
  | {
      readonly kind: 'failed'
      readonly failure: ProviderFailureKind | null
      readonly detail: string
    }
)

export type EvalProviderMode =
  | {
      readonly kind: 'production_locked_flash'
      readonly dataDir: string
      readonly budgetUsd: number
      /** Which OpenRouter hosts may serve (`null`: as the operator's profile says). */
      readonly routing: ProviderRouting | null
    }
  | {
      readonly kind: 'preset'
      readonly dataDir: string
      /** A preset of `<dataDir>/model-presets.json`. */
      readonly presetName: string
      readonly budgetUsd: number
      /** As above; refused when the preset's first profile is not at OpenRouter. */
      readonly routing: ProviderRouting | null
    }
  /** Scripted replies: no profile, no key, no network. */
  | {
      readonly kind: 'injected'
      readonly complete: (request: EvalRequest) => Promise<EvalCompletion>
    }

/** When a run is worth its money. */
export type EvalTrigger =
  | { readonly kind: 'always' }
  /** Only if a file in the import closure of `entries` (absolute paths), or below `dirs`, changed since git `base`. */
  | {
      readonly kind: 'if_changed'
      readonly base: string
      readonly root: string
      readonly entries: readonly string[]
      readonly dirs: readonly string[]
    }

export interface LiveEvalOptions {
  readonly mode: EvalProviderMode
  readonly trigger: EvalTrigger
  readonly env: NodeJS.ProcessEnv
  /** Receives the one-line summary of the run. */
  readonly print: (line: string) => void
}

/** What answers a run's calls. */
interface EvalModel {
  /** `null`: injected replies. */
  readonly model: string | null
  /** `null`: the locked model, or injected replies. */
  readonly modelPreset: string | null
}

export interface LiveEvalReport extends EvalCallSpend, EvalModel {
  readonly calls: number
  /** `null`: injected replies, nothing to spend. */
  readonly budgetUsd: number | null
  readonly servingProviders: readonly ServingProviderCount[]
  readonly notAttested: number
  readonly overBudget: number
  readonly failed: number
}

export interface LiveEvalProvider extends Disposable {
  readonly kind: 'open'
  readonly complete: (request: EvalRequest) => Promise<EvalCompletion>
  readonly report: () => LiveEvalReport
}

/** A live provider was asked for inside a merge gate. */
export class LiveProviderRefusedError extends Error {
  readonly code = 'live_provider_refused'
  constructor() {
    super('live_provider_refused: a merge gate (KOVO_MERGE_GATE) never calls a live model provider')
    this.name = 'LiveProviderRefusedError'
  }
}

/** Throws in a merge gate: every script that may spend on a live model asks before it opens anything. */
export function refuseLiveInMergeGate(env: NodeJS.ProcessEnv): void {
  if (env.KOVO_MERGE_GATE) throw new LiveProviderRefusedError()
}

/** Open the gateway, or say that nothing changed. `testSeams` replaces the wire below the production provider. */
export async function openLiveEvalProvider(
  { mode, trigger, env, print }: LiveEvalOptions,
  testSeams: ProviderTestSeams = noProviderTestSeams,
): Promise<LiveEvalProvider | { readonly kind: 'unchanged' }> {
  if (mode.kind !== 'injected') refuseLiveInMergeGate(env)
  if (!isTriggered(trigger, env)) {
    print('LIVE_EVAL_SKIPPED_UNCHANGED calls=0 retries=0 spent=$0')
    return { kind: 'unchanged' }
  }
  switch (mode.kind) {
    case 'injected':
      return gateway(
        mode.complete,
        { model: null, modelPreset: null },
        null,
        print,
        () => undefined,
      )
    case 'production_locked_flash':
    case 'preset': {
      const { budgetUsd, routing } = mode
      if (!Number.isFinite(budgetUsd) || budgetUsd <= 0)
        throw new Error(`a live eval needs a positive USD budget, got ${budgetUsd}`)
      const saved = await readProfile(mode)
      if (routing !== null && !isAtOpenRouter(saved))
        throw new Error(
          `provider routing needs an OpenRouter profile, and "${saved.name}" is at ${new URL(saved.endpoint).host}`,
        )
      const profile = routing === null ? saved : { ...saved, providerRouting: routing }
      const ceiling = new SpendCeiling(budgetUsd)
      const prices = priceList()
      const complete = (request: EvalRequest): Promise<EvalCompletion> =>
        liveCall(profile, request, new CallMeter(ceiling, prices), testSeams)
      const modelPreset = mode.kind === 'preset' ? mode.presetName : null
      // A preset may name providers that refuse a request without the headers these hooks add.
      const close = mode.kind === 'preset' ? registerBenchmarkProviderHooks() : () => undefined
      return gateway(complete, { model: profile.model, modelPreset }, budgetUsd, print, close)
    }
    default:
      return assertNever(mode)
  }
}

function isTriggered(trigger: EvalTrigger, env: NodeJS.ProcessEnv): boolean {
  switch (trigger.kind) {
    case 'always':
      return true
    case 'if_changed': {
      const { base, root, entries, dirs } = trigger
      const changed = changedPathsSince(base, { cwd: root, env })
      return modelFacingChanges(changed, modelFacingFiles(root, entries, dirs)).length > 0
    }
    default:
      return assertNever(trigger)
  }
}

const isAtOpenRouter = ({ endpoint }: ResolvedModelProfile): boolean =>
  isOpenRouterOrigin(new URL(endpoint).origin)

async function readProfile(
  mode: Exclude<EvalProviderMode, { kind: 'injected' }>,
): Promise<ResolvedModelProfile> {
  const scratch = mkdtempSync(join(tmpdir(), 'live-eval-custody-'))
  try {
    if (mode.kind === 'production_locked_flash')
      return await lockedFlashProfile(mode.dataDir, scratch)
    const [first] = await presetProfiles(mode.dataDir, scratch, mode.presetName)
    if (first === undefined) throw new Error(`model preset "${mode.presetName}" has no profile`)
    return first
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

function gateway(
  complete: LiveEvalProvider['complete'],
  model: EvalModel,
  budgetUsd: number | null,
  print: (line: string) => void,
  close: () => void,
): LiveEvalProvider {
  const done: EvalCompletion[] = []
  const report = (): LiveEvalReport => ({ ...model, ...reportOf(done, budgetUsd) })
  return {
    kind: 'open',
    complete: async request => {
      const completion = await complete(request)
      done.push(completion)
      return completion
    },
    report,
    [Symbol.dispose]: () => {
      close()
      print(renderLiveEvalReport(report()))
    },
  }
}

function reportOf(
  done: readonly EvalCompletion[],
  budgetUsd: number | null,
): Omit<LiveEvalReport, keyof EvalModel> {
  const sum = (key: keyof EvalCallSpend): number => done.reduce((n, { spend }) => n + spend[key], 0)
  const count = (kind: EvalCompletion['kind']): number => done.filter(c => c.kind === kind).length
  const served = done.flatMap(c =>
    c.kind === 'reply' || c.kind === 'provider_not_attested' ? [c] : [],
  )
  return {
    calls: done.length,
    budgetUsd,
    retries: sum('retries'),
    http429: sum('http429'),
    retryWaitMs: sum('retryWaitMs'),
    exactUsd: sum('exactUsd'),
    unpricedAttempts: sum('unpricedAttempts'),
    unpricedMaxUsd: sum('unpricedMaxUsd'),
    servingProviders: servingProviderCounts(served),
    notAttested: count('provider_not_attested'),
    overBudget: count('over_budget'),
    failed: count('failed'),
  }
}

/** All the digits a provider charges in, without the dust of a floating-point sum. */
const EXACT_USD = new Intl.NumberFormat('en-US', {
  style: 'currency',
  currency: 'USD',
  minimumFractionDigits: 4,
  maximumFractionDigits: 12,
})

/** The run's one line: provider retries, exact dollars, and whatever keeps the dollars from being the whole bill. */
function renderLiveEvalReport(r: LiveEvalReport): string {
  const providers = r.servingProviders.map(p => `${p.provider ?? '(not named)'} ${p.calls}`)
  return [
    `LIVE_EVAL_PROVIDER calls=${r.calls}`,
    `retries=${r.retries} http_429=${r.http429} retry_wait_ms=${r.retryWaitMs}`,
    `spent=${EXACT_USD.format(r.exactUsd)}`,
    ...(r.unpricedAttempts === 0
      ? []
      : [
          `unpriced_attempts=${r.unpricedAttempts} (<= ${EXACT_USD.format(r.unpricedMaxUsd)} more)`,
        ]),
    ...(r.budgetUsd === null ? [] : [`budget=${EXACT_USD.format(r.budgetUsd)}`]),
    `over_budget=${r.overBudget} not_attested=${r.notAttested} failed=${r.failed}`,
    ...(r.modelPreset === null ? [] : [`model_preset=${r.modelPreset} model=${r.model}`]),
    `served_by=[${providers.join(', ')}]`,
  ].join(' ')
}

/** OpenRouter's prices, shared by the run's calls. Until they can be read, calls are capped at the profile's price. */
const priceList = (): LlmSpendMeter['prices'] => ({
  known: new Map(),
  asking: new Map(),
  lookupFailed: (model, why) =>
    console.warn(`live eval: OpenRouter's prices for ${model} could not be read (${why})`),
})

/** The `LlmSpendMeter` of one call: each attempt is a hold on the run's ceiling, ended by what it is known to cost. */
class CallMeter implements LlmSpendMeter {
  readonly prices: LlmSpendMeter['prices']
  readonly counted: LlmSpendMeter['counted'] = new Map()
  /** Why the budget refused an attempt (`null`: it did not). */
  overBudget: string | null = null
  readonly #ceiling: SpendCeiling
  /** Attempts that may have been charged; `exactUsd` is `null` until the provider reports the cost. */
  readonly #charged: { readonly maxUsd: number; exactUsd: number | null }[] = []
  readonly #ended: Promise<void>[] = []

  constructor(ceiling: SpendCeiling, prices: LlmSpendMeter['prices']) {
    this.#ceiling = ceiling
    this.prices = prices
  }

  async reserve(
    ask: Parameters<LlmSpendMeter['reserve']>[0],
    signal: AbortSignal | undefined,
  ): Promise<Result<LlmCallHold, LlmCallOverBudget>> {
    let maxUsd = ask.inputUsd + ask.outputTokens * ask.usdPerOutputToken
    const hold = await this.#ceiling.hold(maxUsd)
    if (hold === null) return this.#refusal(maxUsd)
    if (signal?.aborted) {
      hold.settle(0)
      throw signal.reason
    }
    const ended = Promise.withResolvers<void>()
    this.#ended.push(ended.promise)
    let state: 'held' | 'sent' | 'settled' = 'held'
    const settle = (charge: LlmCharge): void => {
      if (state === 'settled') return
      state = 'settled'
      hold.settle(this.#costOf(charge, maxUsd))
      ended.resolve()
    }
    return ok({
      outputTokens: ask.outputTokens,
      resize: exactMaxUsd => {
        if (state === 'settled') return ok(undefined)
        if (!hold.resize(exactMaxUsd)) return this.#refusal(exactMaxUsd)
        maxUsd = exactMaxUsd
        return ok(undefined)
      },
      sent: () => {
        if (state === 'held') state = 'sent'
      },
      settle,
      servedBy: () => undefined, // an eval call keeps no record of its hosts
      release: () => {
        if (state === 'held') settle({ kind: 'not_charged' })
      },
    })
  }

  /** The provider reports an attempt's usage right after its hold was settled. */
  noteUsage({ costSource, costUsd }: UsageEvent): void {
    const last = this.#charged.at(-1)
    if (last !== undefined && costSource === 'provider_reported') last.exactUsd = costUsd
  }

  /** What the call cost, once every attempt has settled. */
  async total(): Promise<Pick<EvalCallSpend, 'exactUsd' | 'unpricedAttempts' | 'unpricedMaxUsd'>> {
    await Promise.all(this.#ended)
    const unpriced = this.#charged.filter(a => a.exactUsd === null)
    return {
      exactUsd: this.#charged.reduce((sum, a) => sum + (a.exactUsd ?? 0), 0),
      unpricedAttempts: unpriced.length,
      unpricedMaxUsd: unpriced.reduce((sum, a) => sum + a.maxUsd, 0),
    }
  }

  /** What the ceiling is charged: `null` is the attempt's worst case. */
  #costOf(charge: LlmCharge, maxUsd: number): number | null {
    switch (charge.kind) {
      case 'not_charged':
        return 0
      case 'known':
        // A finished attempt that billed nothing is exact already; any other waits for the provider's own figure.
        this.#charged.push({ maxUsd, exactUsd: charge.usd > 0 ? null : 0 })
        return charge.usd
      case 'unknown':
        this.#charged.push({ maxUsd, exactUsd: null })
        return null
      default:
        return assertNever(charge)
    }
  }

  #refusal(maxUsd: number): Err<LlmCallOverBudget> {
    const { budgetUsd } = this.#ceiling
    this.overBudget = `the call may cost up to ${EXACT_USD.format(maxUsd)}, more than is left of ${EXACT_USD.format(budgetUsd)}`
    return err({ kind: 'over_budget', message: this.overBudget })
  }
}

async function liveCall(
  profile: ResolvedModelProfile,
  { scenario, contextOf, signal }: EvalRequest,
  meter: CallMeter,
  testSeams: ProviderTestSeams,
): Promise<EvalCompletion> {
  const asked = { retries: 0, http429: 0, retryWaitMs: 0 }
  let named: string | null = null
  const options = providerOptionsFor(undefined, 'any', 'worker', {
    signal,
    spend: meter,
    onUsage: usage => meter.noteUsage(usage),
    onTelemetry: event => {
      if (event.retried) asked.retries += event.retryCount ?? 1
      asked.http429 += Number(event.http429 ?? 0)
      asked.retryWaitMs += event.retryWaitMs ?? 0
      named = event.upstreamProvider ?? named
    },
  })
  const { models, model, lastFailure } = provider(profile, scenario, options, testSeams)
  const message = await models.stream(model, contextOf(model)).result()
  const spend: EvalCallSpend = { ...(await meter.total()), ...asked }
  if (meter.overBudget !== null) return { kind: 'over_budget', detail: meter.overBudget, spend }
  if (message.stopReason === 'error' || message.stopReason === 'aborted') {
    const detail = message.errorMessage ?? message.stopReason
    return { kind: 'failed', failure: lastFailure()?.kind ?? null, detail, spend }
  }
  // Only OpenRouter keeps a record of who served a reply.
  const servingProvider = isAtOpenRouter(profile)
    ? await servingProviderOf(profile, message, () => named, testSeams)
    : named
  const refusal = providerFailureOf(profile.providerRouting ?? null, servingProvider)
  return refusal === null
    ? { kind: 'reply', message, servingProvider, spend }
    : { kind: 'provider_not_attested', servingProvider, detail: refusal.detail, spend }
}

/**
 * Longest wait for OpenRouter's record of who served a reply. A production turn gives up after 3 s and only loses a label;
 * an eval under a provider pin loses the whole paid reply, so it waits longer.
 */
const EVAL_GENERATION_LOOKUP_TIMEOUT_MS = 25_000

/**
 * The host that served `message`. The Responses stream does not name it, so the production provider looks the generation
 * up once in the background; OpenRouter may write that record only after the reply, so it is asked again until the
 * eval's own time limit, which also replaces the shorter production limit on each request.
 */
async function servingProviderOf(
  profile: ResolvedModelProfile,
  { responseId }: AssistantMessage,
  named: () => string | null,
  testSeams: ProviderTestSeams,
): Promise<string | null> {
  const wireFetch = providerWireFetch({}, testSeams, EVAL_GENERATION_LOOKUP_TIMEOUT_MS)
  const signal = AbortSignal.timeout(EVAL_GENERATION_LOOKUP_TIMEOUT_MS)
  const { origin } = new URL(profile.endpoint)
  const deadline = performance.now() + EVAL_GENERATION_LOOKUP_TIMEOUT_MS
  for (let waitMs = 100; named() === null; waitMs *= 2) {
    if (performance.now() + waitMs > deadline) return null
    await sleep(waitMs)
    if (named() !== null) break
    const meta = await resolveOpenRouterGenerationMeta(
      origin,
      profile.key,
      responseId ?? null,
      (url, init) => wireFetch(url, { ...init, signal }),
    )
    if (meta !== null) return meta.upstreamProvider
  }
  return named()
}
