#!/usr/bin/env node
/**
 * Prompt & tool-surface evaluator (SPEED-PROCESS-V2 a): measure a prompt / SDK / tool-surface change in
 * seconds before spending a container scan on it. Renders the 16 frozen decision-point fixtures
 * (`lib/eval-prompt-turn-fixtures.mts`) through the live coding-swarm prompt builders, then:
 *
 *   --mode dry-run  ($0, offline) checks every snapshot assembles, every session tool schema is well formed, every
 *                   replayed / canned call fits the offered schemas, every grader passes its positive mock and rejects
 *                   its negative mock, and no fixture-authored text carries a corpus-manifest repo token (exit 1 on
 *                   any failure).
 *   --mode live     sends all 16 turns concurrently through the production LLM provider (`runtime/llm/provider.ts`
 *                   `provider()` over the profile resolver `preflight-provider-canary.mjs` uses: enabled,
 *                   non-open-circuit profiles in `$KOVO_DATA_DIR/kovo.sqlite`), grades each reply and prints
 *                   per-category adoption, total score, orientation reads (turns spent on `--help` or re-reading
 *                   /kovo-shared / /kovo-sdk docs, graded apart from wrong actions), wall time and USD cost. The
 *                   score is a measurement, never a gate: exit 0 when every turn was answered, 1 when any provider call failed (sanitized error code
 *                   per fixture; keys, headers and free-text provider messages are never printed).
 *   --mode prover-loop  replays five frozen-wire AuthZ proofs (`lib/eval-prover-loop-scenarios.mts`) and lets the
 *                   session go on for a few turns: does it stop proving an operation once its effect is sealed, and move
 *                   to an unproved one? Verdict text comes from the production renderers, so an edit to the rejection
 *                   text or `universal-set.ts` changes what the model reads. Prints JSON (`--json <path>` also saves it).
 *     --offline     ($0) plays an expected and a looping scripted session through every scenario; exit 1 if either is
 *                   judged wrongly. Its metrics are those of the expected sessions.
 *     --live        `--trials` sessions per scenario on the live model, off Azure on OpenRouter. The rates are a
 *                   measurement, never a gate; a session the provider failed is left out of them (exit 1).
 *
 * Usage: node scripts/eval-prompt-turns.mts --mode dry-run|live [--model <slug>] [--concurrency <n>]
 *          [--data-dir <dir>] [--corpus-manifest <path>] [--json]
 *        node scripts/eval-prompt-turns.mts --mode prover-loop --offline|--live [--trials <n>] [--json <path>]
 *          [--profile <name>] [--model <slug>] [--concurrency <n>] [--data-dir <dir>] [--corpus-manifest <path>]
 * Exit codes: 0 = completed, 1 = fixture / provider failure, 2 = usage error.
 */
import type { Api, AssistantMessage, Context, Message, Model, Tool } from '@earendil-works/pi-ai'
import { writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import type { SwarmLlmToolDef } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  callIssues,
  DECISION_FIXTURES,
  type DecisionFixture,
  type DecisionGrade,
  EVAL_CATEGORIES,
  type EvalCategory,
  type EvalToolCall,
  fixtureAuthoredText,
  ORIENTATION_READ_RULE,
  type PriorBashStep,
  renderDecisionTurn,
  type RenderedDecisionTurn,
  toolSchemaIssues,
} from './lib/eval-prompt-turn-fixtures.mts'
import {
  checkProverLoops,
  type LoopMetrics,
  loopMetricsOf,
  type LoopModel,
  type LoopTrial,
  openProverLoop,
  runProverLoop,
  scenarioMetricsOf,
} from './lib/eval-prover-loop-replay.mts'
import {
  PROVER_LOOP_FIXTURES,
  type ProverLoopScenario,
  type ProverLoopScenarioId,
  scenarioAuthoredText,
} from './lib/eval-prover-loop-scenarios.mts'

export const USAGE =
  'Usage: node scripts/eval-prompt-turns.mts --mode dry-run|live [--model <slug>] [--concurrency <n>] ' +
  '[--data-dir <dir>] [--corpus-manifest <path>] [--json]\n' +
  '       node scripts/eval-prompt-turns.mts --mode prover-loop --offline|--live [--trials <n>] [--json <path>] ' +
  '[--profile <name>] [--model <slug>] [--concurrency <n>] [--data-dir <dir>] [--corpus-manifest <path>]'
const LIVE_MODEL_SLUG = 'deepseek/deepseek-v4.1-flash-1017'
/** Wall-clock deadline of one live call (the provider aborts the stream past it). */
const LIVE_CALL_DEADLINE_MS = 90_000

type EvalMode = 'dry-run' | 'live'
interface EvalOptions {
  readonly mode: EvalMode
  readonly model: string
  readonly concurrency: number
  readonly dataDir: string
  readonly corpusManifest: string | null
  readonly json: boolean
}

class EvalUsageError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'EvalUsageError'
  }
}

const positiveInteger = (flag: string, given: string): number => {
  const n = Number(given)
  if (!Number.isInteger(n) || n < 1) throw new EvalUsageError(`${flag} must be a positive integer`)
  return n
}

const dataDirOf = (given: string | undefined, env: NodeJS.ProcessEnv): string =>
  resolve(given ?? env.KOVO_DATA_DIR ?? join(homedir(), 'guardian-data'))

export function parseEvalArgs(argv: readonly string[], env = process.env): EvalOptions {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      mode: { type: 'string' },
      model: { type: 'string' },
      concurrency: { type: 'string' },
      'data-dir': { type: 'string' },
      'corpus-manifest': { type: 'string' },
      json: { type: 'boolean' },
    },
    strict: true,
  })
  const mode = values.mode
  if (mode !== 'dry-run' && mode !== 'live')
    throw new EvalUsageError('--mode must be dry-run, live or prover-loop')
  return {
    mode,
    model: values.model ?? LIVE_MODEL_SLUG,
    concurrency: positiveInteger('--concurrency', values.concurrency ?? '10'),
    dataDir: dataDirOf(values['data-dir'], env),
    corpusManifest: values['corpus-manifest'] ?? null,
    json: values.json === true,
  }
}

interface LoopOptions {
  readonly run: 'offline' | 'live'
  readonly trials: number
  /** `null`: the enabled OpenRouter profile serving `model`. */
  readonly profile: string | null
  readonly model: string
  readonly concurrency: number
  readonly dataDir: string
  readonly corpusManifest: string | null
  readonly jsonPath: string | null
}

/** Whether `argv` asks for the prover loop, whose `--json` takes a path where the other modes take none. */
const asksProverLoop = (argv: readonly string[]): boolean =>
  argv.some(
    (a, i) => a === '--mode=prover-loop' || (a === '--mode' && argv[i + 1] === 'prover-loop'),
  )

function parseLoopArgs(argv: readonly string[], env = process.env): LoopOptions {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      mode: { type: 'string' },
      offline: { type: 'boolean' },
      live: { type: 'boolean' },
      trials: { type: 'string' },
      profile: { type: 'string' },
      model: { type: 'string' },
      concurrency: { type: 'string' },
      'data-dir': { type: 'string' },
      'corpus-manifest': { type: 'string' },
      json: { type: 'string' },
    },
    strict: true,
  })
  const live = values.live === true
  if (live === (values.offline === true))
    throw new EvalUsageError('--mode prover-loop takes exactly one of --offline or --live')
  if (!live && (values.trials ?? values.profile) !== undefined)
    throw new EvalUsageError('--trials and --profile apply to --live only')
  return {
    run: live ? 'live' : 'offline',
    trials: positiveInteger('--trials', values.trials ?? '1'),
    profile: values.profile ?? null,
    model: values.model ?? LIVE_MODEL_SLUG,
    concurrency: positiveInteger('--concurrency', values.concurrency ?? '10'),
    dataDir: dataDirOf(values['data-dir'], env),
    corpusManifest: values['corpus-manifest'] ?? null,
    jsonPath: values.json === undefined ? null : resolve(values.json),
  }
}

// ---- Shared report shapes ---------------------------------------------------------------------------------------

interface CategoryTally {
  readonly passed: number
  readonly total: number
}

function tallyByCategory(
  rows: readonly { readonly category: EvalCategory; readonly grade: DecisionGrade | null }[],
): Record<EvalCategory, CategoryTally> {
  const out = {} as Record<EvalCategory, CategoryTally>
  for (const c of EVAL_CATEGORIES) {
    const mine = rows.filter(r => r.category === c)
    out[c] = { passed: mine.filter(r => r.grade?.pass === true).length, total: mine.length }
  }
  return out
}

// ---- Dry-run ----------------------------------------------------------------------------------------------------

interface CorpusManifestLib {
  readonly DEFAULT_MANIFEST: string
  loadManifest(
    path: string,
    opts: { required: boolean },
  ): { readonly repos: Record<string, unknown> }
  extractForbiddenTokens(manifest: { readonly repos: Record<string, unknown> }): string[]
}

/** Corpus repo tokens (owner / name parts) from the manifest; an absent manifest yields none. */
async function corpusTokens(path: string | null): Promise<{ path: string; tokens: string[] }> {
  const lib = (await import(
    new URL('./lib/oss-corpus-manifest.mjs', import.meta.url).href
  )) as CorpusManifestLib
  const at = path ?? lib.DEFAULT_MANIFEST
  return { path: at, tokens: lib.extractForbiddenTokens(lib.loadManifest(at, { required: false })) }
}

/** Corpus tokens appearing as a whole word (dotted or dot-split) in `text`. */
export function sealedTokenHits(text: string, tokens: readonly string[]): string[] {
  const lower = text.toLowerCase()
  const words = new Set([
    ...lower.split(/[^a-z0-9_.-]+/),
    ...lower.split(/[^a-z0-9_-]+/),
    ...lower.split(/[^a-z0-9]+/),
  ])
  return tokens.filter(t => words.has(t))
}

interface DryRunRow {
  readonly id: string
  readonly category: EvalCategory
  readonly systemPromptBytes: number
  readonly openingUserBytes: number
  readonly tools: readonly string[]
  readonly positive: DecisionGrade
  readonly negative: DecisionGrade
  readonly problems: readonly string[]
}

function dryRunFixture(f: DecisionFixture, tokens: readonly string[]): DryRunRow {
  const turn = renderDecisionTurn(f)
  const problems: string[] = []
  if (turn.systemPrompt.trim() === '') problems.push('empty system prompt')
  if (turn.openingUser.trim() === '') problems.push('empty opening user turn')
  problems.push(...toolSchemaIssues(turn.tools))
  for (const step of turn.history) problems.push(...callIssues(historyCall(step), turn.tools))
  for (const call of [...f.positive.toolCalls, ...f.negative.toolCalls])
    problems.push(...callIssues(call, turn.tools))
  const positive = f.evaluateDecision(f.positive.toolCalls, f.positive.assistantText)
  const negative = f.evaluateDecision(f.negative.toolCalls, f.negative.assistantText)
  if (!positive.pass) problems.push(`grader rejects its positive mock (${positive.matchedRule})`)
  if (negative.pass) problems.push(`grader accepts its negative mock (${negative.matchedRule})`)
  for (const g of [positive, negative])
    if (g.category !== f.category) problems.push(`grader reports category ${g.category}`)
  for (const hit of sealedTokenHits(fixtureAuthoredText(f), tokens))
    problems.push(`sealed corpus token in fixture text: ${hit}`)
  return {
    id: f.id,
    category: f.category,
    systemPromptBytes: Buffer.byteLength(turn.systemPrompt, 'utf8'),
    openingUserBytes: Buffer.byteLength(turn.openingUser, 'utf8'),
    tools: turn.tools.map(t => t.function.name),
    positive,
    negative,
    problems,
  }
}

interface DryRunReport {
  readonly mode: 'dry-run'
  readonly fixtures: number
  readonly corpusManifest: { readonly path: string; readonly tokens: number }
  readonly categories: Record<EvalCategory, CategoryTally>
  readonly rows: readonly DryRunRow[]
  readonly problems: readonly string[]
  readonly wallMs: number
}

async function runDryRun(opts: EvalOptions): Promise<DryRunReport> {
  const started = performance.now()
  const corpus = await corpusTokens(opts.corpusManifest)
  const rows = DECISION_FIXTURES.map(f => dryRunFixture(f, corpus.tokens))
  const ids = new Set(rows.map(r => r.id))
  const problems = rows.flatMap(r => r.problems.map(p => `${r.id}: ${p}`))
  if (ids.size !== rows.length) problems.push('duplicate fixture ids')
  const categories = tallyByCategory(rows.map(r => ({ category: r.category, grade: r.positive })))
  return {
    mode: 'dry-run',
    fixtures: rows.length,
    corpusManifest: { path: corpus.path, tokens: corpus.tokens.length },
    categories,
    rows,
    problems,
    wallMs: Math.round(performance.now() - started),
  }
}

// ---- Live -------------------------------------------------------------------------------------------------------

interface CanaryLib {
  resolveEnabledProfiles(dataDir: string, profileFilter: string | null): ResolvedModelProfile[]
  sanitizeCanaryError(
    err: unknown,
    profile: ResolvedModelProfile,
  ): { status: number | null; errorCode: string }
  providerOf(profile: ResolvedModelProfile): string
}

const historyCall = (step: PriorBashStep): EvalToolCall => ({
  name: 'bash',
  arguments:
    step.stdin === null ? { command: step.command } : { command: step.command, stdin: step.stdin },
})

const piTool = (t: SwarmLlmToolDef): Tool => ({
  name: t.function.name,
  description: t.function.description,
  parameters: t.function.parameters as Tool['parameters'],
})

const ZERO_USAGE = {
  input: 0,
  output: 0,
  cacheRead: 0,
  cacheWrite: 0,
  totalTokens: 0,
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
}

/** The fixture turn as a pi-ai `Context`: opening user turn, then each replayed bash call and its tool result. */
export function buildTurnContext(
  model: Model<Api>,
  turn: RenderedDecisionTurn,
  now = Date.now(),
): Context {
  const messages: Message[] = [{ role: 'user', content: turn.openingUser, timestamp: now }]
  turn.history.forEach((step, i) => {
    const id = `call_eval_${i + 1}`
    const call = historyCall(step)
    const assistant: AssistantMessage = {
      role: 'assistant',
      content: [
        { type: 'toolCall', id, name: call.name, arguments: { ...call.arguments } as never },
      ],
      api: model.api,
      provider: model.provider,
      model: model.id,
      usage: ZERO_USAGE,
      stopReason: 'toolUse',
      timestamp: now,
    }
    messages.push(assistant, {
      role: 'toolResult',
      toolCallId: id,
      toolName: call.name,
      content: [{ type: 'text', text: step.output }],
      isError: false,
      timestamp: now,
    })
  })
  return { systemPrompt: turn.systemPrompt, messages, tools: turn.tools.map(piTool) }
}

/** A failed provider stream: HTTP status of the recorded call (0 = no response) and its typed failure kind. */
class EvalCallError extends Error {
  readonly status: number
  readonly kind: string | null
  constructor(status: number, kind: string | null, message: string) {
    super(message)
    this.name = 'EvalCallError'
    this.status = status
    this.kind = kind
  }
}

interface LiveRow {
  readonly id: string
  readonly category: EvalCategory
  readonly grade: DecisionGrade | null
  readonly toolCalls: readonly string[]
  readonly latencyMs: number
  readonly costUsd: number
  readonly error: { readonly status: number | null; readonly errorCode: string } | null
}

interface StreamedTurn {
  readonly message: AssistantMessage
  readonly calls: readonly EvalToolCall[]
  readonly text: string
}

/** One call through the production provider. `onCost` is told of every billed call, one that fails included. */
async function streamTurn(
  profile: ResolvedModelProfile,
  contextOf: (model: Model<Api>) => Context,
  onCost: (usd: number) => void,
): Promise<StreamedTurn> {
  const { provider } = await import('../src/server/runtime/llm/provider.ts')
  const { providerOptionsFor } = await import('../src/server/provider-runtime-policy.ts')
  let httpStatus = 0
  const options = providerOptionsFor(undefined, 'any', 'worker', {
    maxCalls: 1,
    signal: AbortSignal.timeout(LIVE_CALL_DEADLINE_MS),
    onUsage: u => onCost(u.costUsd),
    record: call => {
      httpStatus = call.status ?? 0
    },
  })
  const { models, model, lastFailure } = provider(profile, 'eval-prompt-turns', options)
  const stream = models.stream(model, contextOf(model))
  for await (const _event of stream);
  const message = await stream.result()
  if (message.stopReason === 'error' || message.stopReason === 'aborted')
    throw new EvalCallError(
      httpStatus,
      lastFailure()?.kind ?? null,
      String(message.errorMessage ?? ''),
    )
  const calls: EvalToolCall[] = []
  const text: string[] = []
  for (const part of message.content) {
    if (part.type === 'toolCall') calls.push({ name: part.name, arguments: part.arguments })
    else if (part.type === 'text') text.push(part.text)
  }
  return { message, calls, text: text.join('') }
}

async function liveTurn(
  f: DecisionFixture,
  profile: ResolvedModelProfile,
  canary: CanaryLib,
): Promise<LiveRow> {
  const started = performance.now()
  let costUsd = 0
  const row = (grade: DecisionGrade | null, calls: readonly string[], error: LiveRow['error']) => ({
    id: f.id,
    category: f.category,
    grade,
    toolCalls: calls,
    latencyMs: Math.round(performance.now() - started),
    costUsd,
    error,
  })
  try {
    const { calls, text } = await streamTurn(
      profile,
      model => buildTurnContext(model, renderDecisionTurn(f)),
      usd => {
        costUsd += usd
      },
    )
    return row(
      f.evaluateDecision(calls, text),
      calls.map(c => c.name),
      null,
    )
  } catch (err) {
    return row(null, [], canary.sanitizeCanaryError(err, profile))
  }
}

/** Run `fn` over `items` with at most `width` in flight, preserving input order. */
async function fanOut<T, R>(
  items: readonly T[],
  width: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const out: R[] = new Array(items.length)
  let next = 0
  const lane = async (): Promise<void> => {
    while (next < items.length) {
      const at = next++
      out[at] = await fn(items[at]!)
    }
  }
  await Promise.all(Array.from({ length: Math.min(width, items.length) }, lane))
  return out
}

interface LiveReport {
  readonly mode: 'live'
  readonly model: string
  readonly profile: string
  readonly provider: string
  readonly categories: Record<EvalCategory, CategoryTally>
  readonly score: CategoryTally
  /** Graded turns spent re-reading docs the prompt already carries (`orientation_read`), apart from wrong actions. */
  readonly orientationReads: number
  readonly providerErrors: number
  readonly wallMs: number
  readonly costUsd: number
  readonly rows: readonly LiveRow[]
}

const loadCanary = async (): Promise<CanaryLib> =>
  (await import(new URL('./preflight-provider-canary.mjs', import.meta.url).href)) as CanaryLib

async function runLive(opts: EvalOptions): Promise<LiveReport> {
  const canary = await loadCanary()
  const profile = canary
    .resolveEnabledProfiles(opts.dataDir, opts.model)
    .find(p => p.model === opts.model)
  if (!profile)
    throw new EvalUsageError(
      `no enabled, non-open-circuit model profile serves ${opts.model} in ${opts.dataDir}`,
    )
  const started = performance.now()
  const rows = await fanOut(DECISION_FIXTURES, opts.concurrency, f => liveTurn(f, profile, canary))
  const categories = tallyByCategory(rows)
  return {
    mode: 'live',
    model: opts.model,
    profile: profile.name,
    provider: canary.providerOf(profile),
    categories,
    score: {
      passed: rows.filter(r => r.grade?.pass === true).length,
      total: rows.length,
    },
    orientationReads: rows.filter(r => r.grade?.matchedRule === ORIENTATION_READ_RULE).length,
    providerErrors: rows.filter(r => r.error !== null).length,
    wallMs: Math.round(performance.now() - started),
    costUsd: rows.reduce((s, r) => s + r.costUsd, 0),
    rows,
  }
}

// ---- Prover loop ------------------------------------------------------------------------------------------------

interface LoopReport {
  readonly mode: 'prover-loop'
  readonly run: LoopOptions['run']
  readonly model: string | null
  readonly profile: string | null
  readonly provider: string | null
  readonly pooled: LoopMetrics
  readonly scenarios: Record<ProverLoopScenarioId, LoopMetrics>
  /** Sessions the provider failed: in no rate, their cost in the pooled `spendUsd`. */
  readonly providerErrors: readonly {
    readonly id: ProverLoopScenarioId
    readonly status: number | null
    readonly errorCode: string
  }[]
  readonly problems: readonly string[]
  readonly trials: readonly LoopTrial[]
}

async function runLoopOffline(opts: LoopOptions): Promise<LoopReport> {
  const started = performance.now()
  const { tokens } = await corpusTokens(opts.corpusManifest)
  const { expected, problems } = await checkProverLoops()
  const sealedTokens = PROVER_LOOP_FIXTURES.flatMap(s =>
    sealedTokenHits(scenarioAuthoredText(s), tokens).map(
      hit => `${s.id}: sealed corpus token in scenario text: ${hit}`,
    ),
  )
  return {
    mode: 'prover-loop',
    run: 'offline',
    model: null,
    profile: null,
    provider: null,
    pooled: loopMetricsOf(expected, Math.round(performance.now() - started)),
    scenarios: scenarioMetricsOf(expected),
    providerErrors: [],
    problems: [...problems, ...sealedTokens],
    trials: expected,
  }
}

const OPENROUTER_HOST = 'openrouter.ai'

/** The profile the loop runs on: the named one, else the OpenRouter one serving the model. Azure is routed around. */
function loopProfileOf(opts: LoopOptions, canary: CanaryLib): ResolvedModelProfile {
  const found = canary
    .resolveEnabledProfiles(opts.dataDir, opts.profile ?? opts.model)
    .find(
      p =>
        p.model === opts.model &&
        (opts.profile !== null || canary.providerOf(p) === OPENROUTER_HOST),
    )
  if (!found)
    throw new EvalUsageError(
      `no enabled, non-open-circuit ${opts.profile ?? OPENROUTER_HOST} profile serves ${opts.model} in ${opts.dataDir}`,
    )
  const ignore = [...new Set([...(found.providerRouting?.ignore ?? []), 'azure'])]
  return { ...found, providerRouting: { ...found.providerRouting, ignore } }
}

/** The live model over one session: each reply goes back verbatim, followed by the results of its calls. */
function liveLoopModel(
  profile: ResolvedModelProfile,
  turn: RenderedDecisionTurn,
  onCost: (usd: number) => void,
): LoopModel {
  const said: Message[] = []
  return async results => {
    const last = said.at(-1)
    const asked =
      last?.role === 'assistant' ? last.content.filter(part => part.type === 'toolCall') : []
    asked.forEach((call, i) =>
      said.push({
        role: 'toolResult',
        toolCallId: call.id,
        toolName: call.name,
        content: [{ type: 'text', text: results[i] ?? '' }],
        isError: false,
        timestamp: Date.now(),
      }),
    )
    let costUsd = 0
    const { message, calls } = await streamTurn(
      profile,
      model => {
        const opening = buildTurnContext(model, turn)
        return { ...opening, messages: [...opening.messages, ...said] }
      },
      usd => {
        costUsd += usd
        onCost(usd)
      },
    )
    said.push(message)
    return { toolCalls: calls, costUsd }
  }
}

async function runLoopLive(opts: LoopOptions): Promise<LoopReport> {
  const canary = await loadCanary()
  const profile = loopProfileOf(opts, canary)
  const started = performance.now()
  let spendUsd = 0
  const onCost = (usd: number): void => {
    spendUsd += usd
  }
  const trials: LoopTrial[] = []
  const providerErrors: LoopReport['providerErrors'][number][] = []
  const planned = Array.from({ length: opts.trials }, () => PROVER_LOOP_FIXTURES).flat()
  await fanOut(planned, opts.concurrency, async (s: ProverLoopScenario) => {
    const { session, turn } = await openProverLoop(s)
    using _checkout = session
    const ask = liveLoopModel(profile, turn, onCost)
    let failed: LoopReport['providerErrors'][number] | null = null
    // Only the model call may fail a session quietly; a fault of the replay itself ends the run.
    const model: LoopModel = async results => {
      try {
        return await ask(results)
      } catch (err) {
        failed = { id: s.id, ...canary.sanitizeCanaryError(err, profile) }
        return { toolCalls: [], costUsd: 0 }
      }
    }
    const trial = await runProverLoop(s, session, model)
    if (failed === null) trials.push(trial)
    else providerErrors.push(failed)
  })
  return {
    mode: 'prover-loop',
    run: 'live',
    model: opts.model,
    profile: profile.name,
    provider: canary.providerOf(profile),
    pooled: { ...loopMetricsOf(trials, Math.round(performance.now() - started)), spendUsd },
    scenarios: scenarioMetricsOf(trials),
    providerErrors,
    problems: [],
    trials,
  }
}

async function runProverLoopMode(opts: LoopOptions): Promise<number> {
  const report = opts.run === 'live' ? await runLoopLive(opts) : await runLoopOffline(opts)
  const json = JSON.stringify(report, null, 2)
  if (opts.jsonPath !== null) writeFileSync(opts.jsonPath, `${json}\n`)
  console.log(json)
  return report.problems.length + report.providerErrors.length > 0 ? 1 : 0
}

// ---- Text rendering & entry point -------------------------------------------------------------------------------

function categoryLines(categories: Record<EvalCategory, CategoryTally>): string[] {
  return EVAL_CATEGORIES.map(c => `${c}: ${categories[c].passed}/${categories[c].total}`)
}

function renderText(report: DryRunReport | LiveReport): string {
  if (report.mode === 'dry-run') {
    return [
      `dry-run: ${report.fixtures} fixtures assembled in ${report.wallMs}ms ` +
        `(corpus tokens scanned: ${report.corpusManifest.tokens})`,
      ...categoryLines(report.categories).map(l => `  positive mocks ${l}`),
      ...report.problems.map(p => `PROBLEM ${p}`),
    ].join('\n')
  }
  return [
    `live: ${report.model} via ${report.profile} (${report.provider})`,
    ...categoryLines(report.categories),
    `total: ${report.score.passed}/${report.score.total}`,
    `orientation reads: ${report.orientationReads}/${report.score.total}`,
    `wall: ${(report.wallMs / 1000).toFixed(1)}s  cost: $${report.costUsd.toFixed(4)}`,
    ...report.rows.map(
      r =>
        `  ${r.id} ${r.grade ? r.grade.matchedRule : `provider error ${r.error?.errorCode ?? '-'}`} ` +
        `[${r.toolCalls.join(',')}] ${r.latencyMs}ms`,
    ),
  ].join('\n')
}

async function runEvalMode(opts: EvalOptions): Promise<number> {
  const report = opts.mode === 'dry-run' ? await runDryRun(opts) : await runLive(opts)
  console.log(opts.json ? JSON.stringify(report, null, 2) : renderText(report))
  const faults = report.mode === 'dry-run' ? report.problems.length : report.providerErrors
  return faults > 0 ? 1 : 0
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  let run: () => Promise<number>
  try {
    if (asksProverLoop(argv)) {
      const opts = parseLoopArgs(argv)
      run = () => runProverLoopMode(opts)
    } else {
      const opts = parseEvalArgs(argv)
      run = () => runEvalMode(opts)
    }
  } catch (err) {
    console.error(`${err instanceof Error ? err.message : String(err)}\n${USAGE}`)
    return 2
  }
  try {
    return await run()
  } catch (err) {
    if (!(err instanceof EvalUsageError)) throw err
    console.error(`eval-prompt-turns: ${err.message}`)
    return 2
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().then(
    exit => {
      process.exitCode = exit
    },
    err => {
      console.error(
        `eval-prompt-turns: ${err instanceof Error ? `${err.name}: ${err.message}` : String(err)}`,
      )
      process.exitCode = 1
    },
  )
}
