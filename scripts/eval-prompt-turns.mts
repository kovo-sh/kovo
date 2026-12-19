#!/usr/bin/env node
/**
 * Single-turn prompt & tool-surface evaluator (SPEED-PROCESS-V2 a): measure a prompt / SDK / tool-surface change in
 * seconds before spending a container scan on it. Renders the 20 frozen decision-point fixtures
 * (`lib/eval-prompt-turn-fixtures.mts`) through the live coding-swarm prompt builders, then:
 *
 *   --mode dry-run  ($0, offline) checks every snapshot assembles, every session tool schema is well formed, every
 *                   replayed / canned call fits the offered schemas, every grader passes its positive mock and rejects
 *                   its negative mock, and no fixture-authored text carries a corpus-manifest repo token (exit 1 on
 *                   any failure).
 *   --mode live     sends all 20 turns concurrently through the production LLM provider (`runtime/llm/provider.ts`
 *                   `provider()` over the profile resolver `preflight-provider-canary.mjs` uses: enabled,
 *                   non-open-circuit profiles in `$KOVO_DATA_DIR/kovo.sqlite`), grades each reply and prints
 *                   per-category adoption, total score, orientation reads (turns spent on `--help` or re-reading
 *                   /kovo-shared / /kovo-sdk docs, graded apart from wrong actions), wall time and USD cost. The
 *                   score is a measurement, never a gate: exit 0 when every turn was answered, 1 when any provider call failed (sanitized error code
 *                   per fixture; keys, headers and free-text provider messages are never printed).
 *
 * Usage: node scripts/eval-prompt-turns.mts --mode dry-run|live [--model <slug>] [--concurrency <n>]
 *          [--data-dir <dir>] [--corpus-manifest <path>] [--json]
 * Exit codes: 0 = completed, 1 = fixture / provider failure, 2 = usage error.
 */
import type { Api, AssistantMessage, Context, Message, Model, Tool } from '@earendil-works/pi-ai'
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

export const USAGE =
  'Usage: node scripts/eval-prompt-turns.mts --mode dry-run|live [--model <slug>] [--concurrency <n>] ' +
  '[--data-dir <dir>] [--corpus-manifest <path>] [--json]'
const LIVE_MODEL_SLUG = 'deepseek/deepseek-v4.1-flash-1017'
/** Wall-clock deadline of one live single-turn call (the provider aborts the stream past it). */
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
    throw new EvalUsageError('--mode must be dry-run or live')
  const concurrency = Number(values.concurrency ?? '10')
  if (!Number.isInteger(concurrency) || concurrency < 1)
    throw new EvalUsageError('--concurrency must be a positive integer')
  return {
    mode,
    model: values.model ?? LIVE_MODEL_SLUG,
    concurrency,
    dataDir: resolve(values['data-dir'] ?? env.KOVO_DATA_DIR ?? join(homedir(), 'guardian-data')),
    corpusManifest: values['corpus-manifest'] ?? null,
    json: values.json === true,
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

async function liveTurn(
  f: DecisionFixture,
  profile: ResolvedModelProfile,
  canary: CanaryLib,
): Promise<LiveRow> {
  const { provider } = await import('../src/server/runtime/llm/provider.ts')
  const { providerOptionsFor } = await import('../src/server/provider-runtime-policy.ts')
  const started = performance.now()
  let costUsd = 0
  let httpStatus = 0
  const options = providerOptionsFor(undefined, 'any', 'worker', {
    maxCalls: 1,
    signal: AbortSignal.timeout(LIVE_CALL_DEADLINE_MS),
    onUsage: u => {
      costUsd += u.costUsd
    },
    record: call => {
      httpStatus = call.status ?? 0
    },
  })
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
    const { models, model, lastFailure } = provider(profile, 'eval-prompt-turns', options)
    const stream = models.stream(model, buildTurnContext(model, renderDecisionTurn(f)))
    for await (const _event of stream);
    const result = await stream.result()
    if (result.stopReason === 'error' || result.stopReason === 'aborted')
      throw new EvalCallError(
        httpStatus,
        lastFailure()?.kind ?? null,
        String(result.errorMessage ?? ''),
      )
    const calls: EvalToolCall[] = []
    const text: string[] = []
    for (const part of result.content) {
      if (part.type === 'toolCall') calls.push({ name: part.name, arguments: part.arguments })
      else if (part.type === 'text') text.push(part.text)
    }
    return row(
      f.evaluateDecision(calls, text.join('')),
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

async function runLive(opts: EvalOptions): Promise<LiveReport> {
  const canary = (await import(
    new URL('./preflight-provider-canary.mjs', import.meta.url).href
  )) as CanaryLib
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

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  let opts: EvalOptions
  try {
    opts = parseEvalArgs(argv)
  } catch (err) {
    console.error(`${err instanceof Error ? err.message : String(err)}\n${USAGE}`)
    return 2
  }
  let report: DryRunReport | LiveReport
  try {
    report = opts.mode === 'dry-run' ? await runDryRun(opts) : await runLive(opts)
  } catch (err) {
    if (!(err instanceof EvalUsageError)) throw err
    console.error(`eval-prompt-turns: ${err.message}`)
    return 2
  }
  console.log(opts.json ? JSON.stringify(report, null, 2) : renderText(report))
  const faults = report.mode === 'dry-run' ? report.problems.length : report.providerErrors
  return faults > 0 ? 1 : 0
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
