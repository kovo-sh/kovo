#!/usr/bin/env node
// @coord-callable: run cheap live target-model DX blind-tests
/**
 * flash-dx-eval.mts — ONE reusable live micro-eval for LLM-facing changes (prompt cards, SDK docs, tool help):
 * blind A/B/C arms x scenarios x trials on the production target model, graded by deterministic host graders.
 *
 *   node scripts/flash-dx-eval.mts --spec <file.json|file.mts> [--trials 2] [--concurrency 6]
 *     [--model deepseek/deepseek-v4.1-flash-1017] [--max-output-tokens 8000] [--out <report.json|report.md>]
 *     [--dump-dir <dir>] [--credential-id <id>] [--base-url https://openrouter.ai/api/v1] [--timeout-ms 180000]
 *     [--price-in-per-mtok 0.3] [--price-out-per-mtok 1.2] [--min-pass-rate 0..1] [--if-changed <git-base>]
 *     [--dry-run] [--help]
 *
 * Spec (JSON, or a `.mts` whose default export is the same object; `grader` may then be a function):
 *   { "arms": [{ "id", "label", "systemPrompt"?, "promptCard" }],
 *     "scenarios": [{ "id", "prompt", "checks"?: Check[] }],
 *     "checks"?: Check[],            // applied to every scenario without its own `checks`
 *     "grader"?: "./grader.mts",     // module exporting `grade(input) => { pass: true } | { pass: false, failureClass, detail }`
 *                                    //   (or `{ pass: false, failures: [{ failureClass, detail }, ...] }`)
 *     "replyFormat"?: "proof_script" | "json_object",  // json_object: grade the last fenced block that is a JSON object
 *     "maxOutputTokens"?: number,    // completion tokens per call, reasoning included (--max-output-tokens wins)
 *     "maxReasoningTokens"?: number } // sent as `reasoning: { max_tokens }`; the rest is reserved for the answer
 *   Check = { "kind": "ts-typecheck", "oracle"?: string, "mode"?: string }   // host preflight + strict tsc vs kovo.d.ts
 *         | { "kind": "ast-assert", "calls"?: string[], "forbidCalls"?: string[], "forbidIdentifiers"?: string[] }
 *         | { "kind": "line-count", "min"?: number, "max": number }
 *         | { "kind": "token-estimate", "max": number }
 *
 * Each call sends system = `systemPrompt` + `promptCard`, user = scenario `prompt`; the model never sees arm ids.
 * Outputs are checked for truncation (`finish_reason !== 'stop'`, `length` = truncated), unclosed code fences and
 * a missing visible answer (`answer_in_reasoning_channel`, `tool_call_only`, else `empty_output`) BEFORE grading. A stopped
 * `json_object` reply whose complete fenced JSON closes its reasoning is graded and dumped with
 * `reasoningChannelRecovered: true`. Cost is the exact `usage.cost` the provider returns (never estimated; a call without it is
 * counted as `cost unknown`). Every trial (raw text included) is dumped to `<dump-dir>/trials.jsonl` and every failed
 * trial to `failures.jsonl`, so authors audit harness / eval bugs before trusting scores.
 * `--dump-dir` defaults to `~/runs/flash-dx-eval/<utc-stamp>/` (on disk, never `/tmp`).
 *
 * The API key is read from `$KOVO_DATA_DIR/credentials/<credential-id>` (owner-only file, never printed); without
 * `--credential-id` the single provider credential there is used (`persona-*` target-app persona credentials are never
 * candidates), and an ambiguous dir fails closed.
 * `--if-changed <git-base>` gates the spend on `git diff --name-only <git-base>...HEAD`: when no changed path is in the
 * transitive static import closure of this script + the spec (+ its string grader) (`modelFacingClosure`), it prints
 * one `FLASH_DX_SKIPPED_UNCHANGED` line and exits 0 at $0 before any provider call; otherwise it prints
 * `FLASH_DX_TRIGGERED` with the changed paths and runs normally. A git failure (unknown base, not a repo) or an
 * unresolvable local import exits 1 (fail closed, never a silent skip).
 * `--min-pass-rate r` turns the eval into a gate: the overall pass rate (passed / all trials) below `r` exits 1.
 * Exit: 0 eval complete (scores are data; or at / above `--min-pass-rate`), 1 usage / spec / credential error or below
 * `--min-pass-rate`, 2 a call failed at the transport layer.
 */
import { execFileSync } from 'node:child_process'
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { kovoCredentialsDir } from '../src/server/core/config/kovo-paths.ts'
import { credentialPathInDir } from '../src/server/runtime/llm/model-settings-credentials.ts'
import {
  codeLineCount,
  type CheckFailure,
  customGraderFailures,
  estimateTokens,
  outputShapeOf,
  type ReplyChannels,
  runChecks,
} from './lib/flash-dx-eval-graders.mts'
import {
  type ArmSpec,
  type EvalSpec,
  isRecord,
  loadSpec,
  type ScenarioSpec,
  SpecError,
} from './lib/flash-dx-eval-spec.mts'
import { extractResolvedImports, loadResolverConfig, toPosix } from './lib/ts-imports.ts'

// ---------------------------------------------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------------------------------------------

export interface CompletionRequest {
  readonly model: string
  readonly system: string
  readonly user: string
  readonly maxOutputTokens: number
  /** Sent as `reasoning.max_tokens` (`null`: no reasoning cap is sent). */
  readonly maxReasoningTokens: number | null
}

interface CompletionTelemetry {
  /** The upstream provider's own finish reason, before the gateway normalized it. */
  readonly nativeFinishReason: string | null
  readonly promptTokens: number | null
  /** Reasoning tokens included. */
  readonly completionTokens: number | null
  readonly reasoningTokens: number | null
  /** Exact USD from the provider's `usage.cost`; `null` when the response carried none (never estimated). */
  readonly costUsd: number | null
}

export type CompletionResult =
  | ({ readonly ok: true } & ReplyChannels & CompletionTelemetry)
  | { readonly ok: false; readonly error: string }

export type Transport = (req: CompletionRequest) => Promise<CompletionResult>

const numOrNull = (v: unknown): number | null =>
  typeof v === 'number' && Number.isFinite(v) ? v : null
const stringOrNull = (v: unknown): string | null => (typeof v === 'string' ? v : null)

function toolCallsOf(raw: unknown): ReplyChannels['toolCalls'] {
  if (!Array.isArray(raw)) return []
  return raw.map((call: unknown) => {
    const fn = isRecord(call) && isRecord(call.function) ? call.function : {}
    return {
      name: stringOrNull(fn.name) ?? '(unnamed)',
      arguments: stringOrNull(fn.arguments) ?? '',
    }
  })
}

/** Decode one OpenAI-compatible `/chat/completions` body (OpenRouter `usage.cost` included). */
export function decodeChatCompletion(body: unknown): CompletionResult {
  const choice = isRecord(body) && Array.isArray(body.choices) ? body.choices[0] : undefined
  if (!isRecord(choice) || !isRecord(choice.message))
    return {
      ok: false,
      error: `response has no choices[0].message: ${JSON.stringify(body).slice(0, 300)}`,
    }
  const { content, reasoning, reasoning_content: reasoningContent, tool_calls } = choice.message
  const usage = isRecord(body) && isRecord(body.usage) ? body.usage : {}
  const details = isRecord(usage.completion_tokens_details) ? usage.completion_tokens_details : {}
  return {
    ok: true,
    text: stringOrNull(content) ?? '',
    finishReason: stringOrNull(choice.finish_reason),
    nativeFinishReason: stringOrNull(choice.native_finish_reason),
    // OpenRouter names the channel `reasoning`; DeepSeek's own endpoint names it `reasoning_content`.
    reasoning: stringOrNull(reasoning) ?? stringOrNull(reasoningContent) ?? '',
    toolCalls: toolCallsOf(tool_calls),
    promptTokens: numOrNull(usage.prompt_tokens),
    completionTokens: numOrNull(usage.completion_tokens),
    reasoningTokens: numOrNull(details.reasoning_tokens),
    costUsd: numOrNull(usage.cost),
  }
}

export function chatCompletionsTransport(
  baseUrl: string,
  apiKey: string,
  timeoutMs: number,
): Transport {
  const redact = (s: string): string => s.split(apiKey).join('[redacted]')
  return async req => {
    try {
      const res = await fetch(`${baseUrl.replace(/\/+$/, '')}/chat/completions`, {
        method: 'POST',
        headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          model: req.model,
          max_tokens: req.maxOutputTokens,
          ...(req.maxReasoningTokens === null
            ? {}
            : { reasoning: { max_tokens: req.maxReasoningTokens } }),
          usage: { include: true },
          messages: [
            ...(req.system ? [{ role: 'system', content: req.system }] : []),
            { role: 'user', content: req.user },
          ],
        }),
        signal: AbortSignal.timeout(timeoutMs),
      })
      const raw = await res.text()
      if (!res.ok) return { ok: false, error: `HTTP ${res.status}: ${redact(raw.slice(0, 300))}` }
      return decodeChatCompletion(JSON.parse(raw))
    } catch (err) {
      return {
        ok: false,
        error: redact(err instanceof Error ? `${err.name}: ${err.message}` : String(err)),
      }
    }
  }
}

/**
 * The API key under `<dataDir>/credentials/<id>` (owner-only; an ambiguous dir without `--credential-id` fails).
 * `persona-*` files are target-app persona credentials, never a provider key: they are not candidates.
 */
export function readApiKey(dataDir: string, credentialId: string | null): string {
  const dir = kovoCredentialsDir(dataDir)
  let id = credentialId
  if (id === null) {
    const ids = readdirSync(dir).filter(
      n => !n.startsWith('.') && !n.endsWith('.pin') && !n.startsWith('persona-'),
    )
    if (ids.length !== 1)
      throw new Error(
        `${dir} holds ${ids.length} credentials; pass --credential-id <one of: ${ids.join(', ')}>`,
      )
    id = ids[0]!
  }
  const key = readFileSync(credentialPathInDir(dir, id), 'utf8').trim()
  if (!key) throw new Error(`credential ${id} is empty`)
  return key
}

// ---------------------------------------------------------------------------------------------------------------
// Run + report
// ---------------------------------------------------------------------------------------------------------------

export interface EvalOptions {
  readonly model: string
  readonly trials: number
  readonly concurrency: number
  readonly maxOutputTokens: number
  readonly maxReasoningTokens: number | null
}

export interface TrialRecord extends ReplyChannels, CompletionTelemetry {
  readonly armId: string
  readonly scenarioId: string
  readonly trial: number
  readonly pass: boolean
  readonly failures: readonly CheckFailure[]
  readonly codeLines: number | null
  /** The graded answer came from the end of `reasoning`; `text` stays the empty visible channel. */
  readonly reasoningChannelRecovered: boolean
}

export interface EvalReport {
  readonly model: string
  readonly trials: number
  readonly arms: readonly { readonly id: string; readonly label: string; readonly letter: string }[]
  readonly scenarioIds: readonly string[]
  readonly records: readonly TrialRecord[]
  readonly totalCostUsd: number
  readonly callsWithoutCost: number
  readonly transportErrors: number
}

export const systemPromptOf = (arm: ArmSpec): string =>
  [arm.systemPrompt, arm.promptCard].filter((s): s is string => s !== null && s !== '').join('\n\n')

const armLetter = (i: number): string => (i < 26 ? String.fromCharCode(65 + i) : `#${i + 1}`)

async function pool<T, R>(
  items: readonly T[],
  width: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const out = new Array<R>(items.length)
  let next = 0
  const lane = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++
      out[i] = await fn(items[i]!)
    }
  }
  await Promise.all(Array.from({ length: Math.max(1, Math.min(width, items.length)) }, lane))
  return out
}

async function gradeTrial(
  spec: EvalSpec,
  arm: ArmSpec,
  scenario: ScenarioSpec,
  trial: number,
  res: CompletionResult,
): Promise<TrialRecord> {
  const base = { armId: arm.id, scenarioId: scenario.id, trial }
  if (!res.ok)
    return {
      ...base,
      pass: false,
      failures: [{ failureClass: 'transport_error', detail: res.error }],
      text: '',
      finishReason: null,
      nativeFinishReason: null,
      reasoning: '',
      toolCalls: [],
      costUsd: null,
      promptTokens: null,
      completionTokens: null,
      reasoningTokens: null,
      codeLines: null,
      reasoningChannelRecovered: false,
    }
  const { ok: _ok, ...answered } = res
  const shape = outputShapeOf(res, spec.replyFormat)
  if (shape.kind === 'malformed')
    return {
      ...base,
      ...answered,
      pass: false,
      failures: [{ failureClass: shape.failureClass, detail: shape.detail }],
      codeLines: null,
      reasoningChannelRecovered: false,
    }
  const reasoningChannelRecovered = shape.kind === 'recovered_from_reasoning'
  const text = reasoningChannelRecovered ? shape.code : res.text
  const failures = [
    ...runChecks(scenario.checks, text, shape.code),
    ...(spec.grader
      ? await customGraderFailures(spec.grader, { ...base, text, code: shape.code })
      : []),
  ]
  return {
    ...base,
    ...answered,
    pass: failures.length === 0,
    failures,
    codeLines: codeLineCount(shape.code),
    reasoningChannelRecovered,
  }
}

export async function runEval(
  spec: EvalSpec,
  opts: EvalOptions,
  transport: Transport,
): Promise<EvalReport> {
  const jobs = spec.arms.flatMap(arm =>
    spec.scenarios.flatMap(scenario =>
      Array.from({ length: opts.trials }, (_, t) => ({ arm, scenario, trial: t + 1 })),
    ),
  )
  const records = await pool(jobs, opts.concurrency, async ({ arm, scenario, trial }) => {
    const req = {
      model: opts.model,
      system: systemPromptOf(arm),
      user: scenario.prompt,
      maxOutputTokens: opts.maxOutputTokens,
      maxReasoningTokens: opts.maxReasoningTokens,
    }
    return gradeTrial(spec, arm, scenario, trial, await transport(req))
  })
  const called = records.filter(r => !r.failures.some(f => f.failureClass === 'transport_error'))
  return {
    model: opts.model,
    trials: opts.trials,
    arms: spec.arms.map((a, i) => ({ id: a.id, label: a.label, letter: armLetter(i) })),
    scenarioIds: spec.scenarios.map(s => s.id),
    records,
    totalCostUsd: called.reduce((sum, r) => sum + (r.costUsd ?? 0), 0),
    callsWithoutCost: called.filter(r => r.costUsd === null).length,
    transportErrors: records.length - called.length,
  }
}

const pct = (n: number, d: number): string => (d === 0 ? '-' : `${Math.round((100 * n) / d)}%`)
const usd = (n: number): string => `$${n.toFixed(4)}`
const cell = (s: string): string => s.replace(/\|/g, '\\|').replace(/\s+/g, ' ')

export function renderScorecard(report: EvalReport, dumpDir: string | null): string {
  const out = [
    `## DX micro-eval scorecard: ${report.model}, ${report.trials} trial(s) per cell`,
    '',
  ]
  out.push(
    '| arm | label | pass | rate | mean code lines | cost (usage) |',
    '|---|---|---|---|---|---|',
  )
  for (const arm of report.arms) {
    const rs = report.records.filter(r => r.armId === arm.id)
    const lines = rs.flatMap(r => (r.codeLines === null ? [] : [r.codeLines]))
    const mean = lines.length ? (lines.reduce((a, b) => a + b, 0) / lines.length).toFixed(1) : '-'
    const passed = rs.filter(r => r.pass).length
    const cost = rs.reduce((s, r) => s + (r.costUsd ?? 0), 0)
    out.push(
      `| ${arm.letter} \`${arm.id}\` | ${cell(arm.label)} | ${passed}/${rs.length} | ${pct(passed, rs.length)} | ${mean} | ${usd(cost)} |`,
    )
  }
  out.push('', '### Per-scenario matrix (passes/trials)', '')
  out.push(
    `| scenario | ${report.arms.map(a => a.letter).join(' | ')} |`,
    `|---|${report.arms.map(() => '---|').join('')}`,
  )
  for (const sid of report.scenarioIds) {
    const cells = report.arms.map(a => {
      const rs = report.records.filter(r => r.armId === a.id && r.scenarioId === sid)
      return `${rs.filter(r => r.pass).length}/${rs.length}`
    })
    out.push(`| \`${sid}\` | ${cells.join(' | ')} |`)
  }
  const classes = new Map<string, { count: number; arms: Set<string>; example: string }>()
  for (const r of report.records)
    for (const f of r.failures) {
      const row = classes.get(f.failureClass) ?? {
        count: 0,
        arms: new Set<string>(),
        example: f.detail,
      }
      row.count++
      row.arms.add(report.arms.find(a => a.id === r.armId)?.letter ?? r.armId)
      classes.set(f.failureClass, row)
    }
  out.push('', '### Failure classes', '')
  if (classes.size === 0) out.push('none')
  else {
    out.push('| class | count | arms | example |', '|---|---|---|---|')
    for (const [cls, row] of [...classes].sort((a, b) => b[1].count - a[1].count))
      out.push(
        `| ${cls} | ${row.count} | ${[...row.arms].sort().join(',')} | ${cell(row.example.slice(0, 160))} |`,
      )
  }
  out.push(
    '',
    `Total cost: ${usd(report.totalCostUsd)} (exact provider usage.cost)` +
      (report.callsWithoutCost
        ? `; ${report.callsWithoutCost} call(s) returned no usage.cost: cost unknown`
        : ''),
  )
  const reasoned = report.records.flatMap(r => r.reasoningTokens ?? [])
  if (reasoned.length > 0)
    out.push(
      `Reasoning tokens: ${reasoned.reduce((a, b) => a + b, 0)} over ${reasoned.length} call(s), ` +
        `most in one call ${reasoned.reduce((a, b) => Math.max(a, b))}`,
    )
  const recovered = report.records.filter(r => r.reasoningChannelRecovered).length
  if (recovered > 0) out.push(`Answers recovered from the reasoning channel: ${recovered}`)
  if (report.transportErrors)
    out.push(`Transport errors: ${report.transportErrors} (eval incomplete, exit 2)`)
  if (dumpDir !== null)
    out.push(
      `Raw dump (audit before trusting scores): ${join(dumpDir, 'failures.jsonl')} / ${join(dumpDir, 'trials.jsonl')}`,
    )
  return out.join('\n')
}

export function writeDump(dumpDir: string, report: EvalReport): void {
  mkdirSync(dumpDir, { recursive: true })
  const jsonl = (rs: readonly TrialRecord[]): string =>
    rs.map(r => JSON.stringify(r)).join('\n') + (rs.length ? '\n' : '')
  writeFileSync(join(dumpDir, 'trials.jsonl'), jsonl(report.records))
  writeFileSync(join(dumpDir, 'failures.jsonl'), jsonl(report.records.filter(r => !r.pass)))
}

// ---------------------------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------------------------

export const DEFAULT_MODEL = 'deepseek/deepseek-v4.1-flash-1017'
export const DEFAULT_BASE_URL = 'https://openrouter.ai/api/v1'

/** `--help`: this file's own header doc block (one source of truth for the usage text). */
function usageText(): string {
  const lines = readFileSync(new URL(import.meta.url), 'utf8').split('\n')
  const start = lines.indexOf('/**')
  const end = lines.indexOf(' */', start)
  return lines
    .slice(start + 1, end)
    .map(l => l.replace(/^ \*(?: |$)/, ''))
    .join('\n')
}

/** Repo root of this script (`scripts/..`): the root every closure path is relative to, like `git diff --name-only`. */
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/** A string `grader` module path a spec names (resolved like `loadSpec` does), or null for none / a function. */
async function specGraderPath(specAbs: string): Promise<string | null> {
  const raw: unknown = specAbs.endsWith('.json')
    ? JSON.parse(readFileSync(specAbs, 'utf8'))
    : ((await import(pathToFileURL(specAbs).href)) as { default?: unknown }).default
  return isRecord(raw) && typeof raw.grader === 'string'
    ? resolve(dirname(specAbs), raw.grader)
    : null
}

/**
 * Every repo-relative path whose change can alter what the target model reads or how this eval grades it: the
 * transitive static import closure (`ts-imports.ts` resolver: static/dynamic `import`, `export … from`, `require`) of
 * this script, the `--spec` file and its string `grader` module. Derived from the import graph, never a hand-kept list,
 * so a prompt renderer a spec imports (e.g. a Root opening-turn builder) can never read as unchanged. An unresolvable
 * local specifier throws (fail closed: an incomplete closure never reads as "nothing changed").
 * Memoized per (root, spec): the walk reads this process's own checkout. A failed walk is never kept.
 */
export function modelFacingClosure(
  specPath: string,
  root = REPO_ROOT,
): Promise<ReadonlySet<string>> {
  const specAbs = resolve(specPath)
  const key = JSON.stringify([resolve(root), specAbs])
  const known = closureMemo.get(key)
  if (known !== undefined) return known
  const walk = walkModelFacingClosure(specAbs, root).catch((err: unknown) => {
    closureMemo.delete(key)
    throw err
  })
  closureMemo.set(key, walk)
  return walk
}

const closureMemo = new Map<string, Promise<ReadonlySet<string>>>()

async function walkModelFacingClosure(specAbs: string, root: string): Promise<ReadonlySet<string>> {
  const config = loadResolverConfig(root)
  const grader = await specGraderPath(specAbs)
  const rel = (abs: string): string => toPosix(relative(root, abs))
  const queue = [
    rel(fileURLToPath(import.meta.url)),
    rel(specAbs),
    ...(grader === null ? [] : [rel(grader)]),
  ]
  const seen = new Set<string>()
  for (let file = queue.pop(); file !== undefined; file = queue.pop()) {
    if (seen.has(file)) continue
    seen.add(file)
    if (!/\.[cm]?[jt]sx?$/.test(file)) continue // .json specs / assets are leaves
    for (const edge of extractResolvedImports(file, config)) {
      if (edge.resolved !== null) queue.push(edge.resolved)
      else if (edge.isLocal)
        throw new SpecError([
          `--if-changed: ${file} imports unresolvable ${edge.specifier} (closure incomplete)`,
        ])
    }
  }
  return seen
}

/** The changed paths (git `--name-only` output) inside the spec's model-facing import closure. */
export function modelFacingChanges(
  changed: readonly string[],
  closure: ReadonlySet<string>,
): string[] {
  return changed.filter(path => closure.has(path))
}

/** `git diff --name-only <base>...HEAD` in `io.cwd` under `io.env`; a git failure throws (an unknown base never reads as unchanged). */
function changedPathsSince(base: string, io: Pick<CliIo, 'cwd' | 'env'>): string[] {
  let out: string
  try {
    out = execFileSync('git', ['diff', '--name-only', `${base}...HEAD`, '--'], {
      cwd: io.cwd,
      env: io.env,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
  } catch (err) {
    const stderr = (err as { stderr?: unknown }).stderr
    const why = typeof stderr === 'string' && stderr.trim() !== '' ? stderr.trim() : String(err)
    throw new SpecError([`--if-changed ${base}: git diff failed: ${why}`])
  }
  return out.split('\n').filter(l => l !== '')
}

export interface DryRunEstimate {
  readonly calls: number
  readonly inputTokens: number
  readonly maxOutputTokens: number
  readonly usdUpperBound: number
}

export function estimateDryRun(
  spec: EvalSpec,
  opts: EvalOptions,
  price: { readonly inPerMtok: number; readonly outPerMtok: number },
): DryRunEstimate {
  let inputTokens = 0
  for (const arm of spec.arms)
    for (const s of spec.scenarios)
      inputTokens += opts.trials * estimateTokens(systemPromptOf(arm) + s.prompt)
  const calls = spec.arms.length * spec.scenarios.length * opts.trials
  const maxOutputTokens = calls * opts.maxOutputTokens
  const usdUpperBound = (inputTokens * price.inPerMtok + maxOutputTokens * price.outPerMtok) / 1e6
  return { calls, inputTokens, maxOutputTokens, usdUpperBound }
}

export type TransportSource =
  | { readonly kind: 'credential' }
  | { readonly kind: 'injected'; readonly transport: Transport }

export interface CliIo {
  /** The checkout `--if-changed` diffs (path flags still resolve against the process's own cwd). */
  readonly cwd: string
  readonly env: NodeJS.ProcessEnv
  readonly stdout: (s: string) => void
  readonly stderr: (s: string) => void
  readonly transport: TransportSource
}

function positiveInt(raw: string, flag: string): number {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1)
    throw new SpecError([`${flag}: expected a positive integer, got ${raw}`])
  return n
}

function nonNegNumber(raw: string, flag: string): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n < 0)
    throw new SpecError([`${flag}: expected a non-negative number, got ${raw}`])
  return n
}

function unitInterval(raw: string, flag: string): number {
  const n = Number(raw)
  if (raw.trim() === '' || !Number.isFinite(n) || n < 0 || n > 1)
    throw new SpecError([`${flag}: expected a number in [0, 1], got ${raw}`])
  return n
}

/** The token split of every call: the flag, else the spec, else 8000 output tokens; a reasoning cap must leave an answer. */
function outputTokensOf(
  spec: EvalSpec,
  flag: string | undefined,
): Pick<EvalOptions, 'maxOutputTokens' | 'maxReasoningTokens'> {
  const { maxReasoningTokens } = spec
  const maxOutputTokens =
    flag === undefined ? (spec.maxOutputTokens ?? 8000) : positiveInt(flag, '--max-output-tokens')
  if (maxReasoningTokens !== null && maxReasoningTokens >= maxOutputTokens)
    throw new SpecError([
      `maxReasoningTokens ${maxReasoningTokens} leaves no visible answer within ${maxOutputTokens} output tokens`,
    ])
  return { maxOutputTokens, maxReasoningTokens }
}

/** Overall pass rate: passed trials / all trials (a transport error or malformed reply counts as a failure). */
const passRateOf = (report: EvalReport): number =>
  report.records.length === 0
    ? 0
    : report.records.filter(r => r.pass).length / report.records.length

const stampOf = (d: Date): string => d.toISOString().replace(/[:.]/g, '-')

export async function main(argv: readonly string[], io: CliIo): Promise<number> {
  try {
    const { values } = parseArgs({
      args: [...argv],
      strict: true,
      allowPositionals: false,
      options: {
        spec: { type: 'string' },
        trials: { type: 'string', default: '2' },
        concurrency: { type: 'string', default: '6' },
        model: { type: 'string', default: DEFAULT_MODEL },
        'max-output-tokens': { type: 'string' },
        out: { type: 'string' },
        'dump-dir': { type: 'string' },
        'credential-id': { type: 'string' },
        'base-url': { type: 'string', default: DEFAULT_BASE_URL },
        'timeout-ms': { type: 'string', default: '180000' },
        'price-in-per-mtok': { type: 'string', default: '0.3' },
        'price-out-per-mtok': { type: 'string', default: '1.2' },
        'min-pass-rate': { type: 'string' },
        'if-changed': { type: 'string' },
        'dry-run': { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    })
    if (values.help) {
      io.stdout(usageText())
      return 0
    }
    if (!values.spec) throw new SpecError(['--spec <file.json|file.mts> is required (see --help)'])
    const base = values['if-changed']
    if (base !== undefined) {
      const changed = changedPathsSince(base, io)
      const facing = modelFacingChanges(changed, await modelFacingClosure(values.spec))
      if (facing.length === 0) {
        io.stdout(
          `FLASH_DX_SKIPPED_UNCHANGED base=${base} changed=${changed.length} model_facing=0 cost_usd=0`,
        )
        return 0
      }
      io.stdout(
        `FLASH_DX_TRIGGERED base=${base} changed=${changed.length} model_facing=${facing.length} ` +
          `paths=${facing.join(',')}`,
      )
    }
    if (values.out !== undefined && !/\.(?:json|md)$/.test(values.out))
      throw new SpecError([`--out ${values.out}: expected a .json or .md path`])
    const spec = await loadSpec(values.spec)
    const opts: EvalOptions = {
      model: values.model,
      trials: positiveInt(values.trials, '--trials'),
      concurrency: positiveInt(values.concurrency, '--concurrency'),
      ...outputTokensOf(spec, values['max-output-tokens']),
    }
    const minPassRate =
      values['min-pass-rate'] === undefined
        ? null
        : unitInterval(values['min-pass-rate'], '--min-pass-rate')
    if (values['dry-run']) {
      const price = {
        inPerMtok: nonNegNumber(values['price-in-per-mtok'], '--price-in-per-mtok'),
        outPerMtok: nonNegNumber(values['price-out-per-mtok'], '--price-out-per-mtok'),
      }
      const est = estimateDryRun(spec, opts, price)
      io.stdout(
        [
          `dry-run: spec OK (${spec.arms.length} arms x ${spec.scenarios.length} scenarios x ${opts.trials} trials)`,
          `calls: ${est.calls} (0 sent)`,
          `estimated input tokens: ~${est.inputTokens}; output ceiling: ${est.maxOutputTokens}`,
          `estimated cost: <= ${usd(est.usdUpperBound)} at $${price.inPerMtok}/Mtok in, $${price.outPerMtok}/Mtok out ` +
            '(planning rates; live runs report exact usage.cost)',
        ].join('\n'),
      )
      return 0
    }
    const transport =
      io.transport.kind === 'injected'
        ? io.transport.transport
        : chatCompletionsTransport(
            values['base-url'],
            readApiKey(
              io.env.KOVO_DATA_DIR || join(homedir(), 'guardian-data'),
              values['credential-id'] ?? null,
            ),
            positiveInt(values['timeout-ms'], '--timeout-ms'),
          )
    const report = await runEval(spec, opts, transport)
    const dumpDir =
      values['dump-dir'] ?? join(homedir(), 'runs', 'flash-dx-eval', stampOf(new Date()))
    writeDump(dumpDir, report)
    const card = renderScorecard(report, dumpDir)
    io.stdout(card)
    if (values.out !== undefined) {
      mkdirSync(dirname(resolve(values.out)), { recursive: true })
      writeFileSync(
        values.out,
        values.out.endsWith('.md') ? `${card}\n` : `${JSON.stringify(report, null, 2)}\n`,
      )
    }
    if (report.transportErrors > 0) return 2
    const rate = passRateOf(report)
    if (minPassRate !== null && rate < minPassRate) {
      io.stderr(
        `flash-dx-eval: pass rate ${pct(report.records.filter(r => r.pass).length, report.records.length)} ` +
          `is below --min-pass-rate ${minPassRate}`,
      )
      return 1
    }
    return 0
  } catch (err) {
    io.stderr(`flash-dx-eval: ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }
}

if (import.meta.main) {
  process.exitCode = await main(process.argv.slice(2), {
    cwd: process.cwd(),
    env: process.env,
    stdout: s => process.stdout.write(`${s}\n`),
    stderr: s => process.stderr.write(`${s}\n`),
    transport: { kind: 'credential' },
  })
}
