#!/usr/bin/env node
// @coord-callable: run cheap live target-model DX blind-tests
/**
 * flash-dx-eval.mts — ONE reusable live micro-eval for LLM-facing changes (prompt cards, SDK docs, tool help):
 * blind A/B/C arms x scenarios x trials on the production target model, graded by deterministic host graders.
 *
 *   node scripts/flash-dx-eval.mts --spec <file.json|file.mts> [--trials 2] [--concurrency 6] [--budget-usd 1]
 *     [--out <report.json|report.md>] [--dump-dir <dir>] [--timeout-ms 180000] [--min-pass-rate 0..1]
 *     [--if-changed <git-base>] [--model-preset <name>] [--dry-run] [--help]
 *
 * Spec (JSON, or a `.mts` whose default export is the same object; `grader` may then be a function):
 *   { "arms": [{ "id", "label", "systemPrompt"?, "promptCard", "role"?, "replyFormat"?, "tools"? }],
 *     "scenarios": [{ "id", "prompt", "checks"?: Check[], "role"?, "polarity"? }],
 *     "checks"?: Check[],            // applied to every scenario without its own `checks`
 *     "grader"?: "./grader.mts",     // module exporting `grade(input) => { pass: true } | { pass: false, failureClass, detail }`
 *                                    //   (or `{ pass: false, failures: [{ failureClass, detail }, ...] }`)
 *     "replyFormat"?: "proof_script" | "json_object" | "tool_calls",  // json_object: grade the last fenced block that is a
 *                                    //   JSON object; tool_calls: grade the native calls of an arm that offers `tools`
 *     "provider"?: { "only"?: string[], "ignore"?: string[], "order"?, "allow_fallbacks"?, "sort"? }, // OpenRouter routing
 *     "inputs"?: { "modules": string[], "dirs": string[] } } // files the spec loads dynamically, for --if-changed
 *   A scenario with a `role` ("root" | "prover" | "tier2") and a `polarity` ("tp_must_catch" |
 *   "clean_twin_must_reject") is a decision point: only the arms of its role answer it (never arms x scenarios).
 *   Check = { "kind": "ts-typecheck", "oracle"?: string, "mode"?: string }   // host preflight + strict tsc vs kovo.d.ts
 *         | { "kind": "ast-assert", "calls"?: string[], "forbidCalls"?: string[], "forbidIdentifiers"?: string[] }
 *         | { "kind": "line-count", "min"?: number, "max": number }
 *         | { "kind": "token-estimate", "max": number }
 *
 * Each call sends system = arm `systemPrompt` + scenario `systemPrompt` + `promptCard`, user = scenario `prompt`, and the arm's
 * `tools` as native provider tools; the model never sees arm ids. It goes through the one live eval gateway
 * (`lib/open-live-eval-provider.mts`): always the locked production model, under the operator's own OpenRouter profile in
 * `$KOVO_DATA_DIR` (default `~/guardian-data`) with that profile's limits, and never inside a merge gate.
 * `--model-preset <name>` calls the first profile of that preset of `$KOVO_DATA_DIR/model-presets.json` instead, and the
 * report names both; no environment variable does this. A spec's `provider` is then refused unless that profile is at OpenRouter.
 * With `provider.only` / `provider.ignore`, a reply whose serving provider is unnamed or not allowed is never graded: the
 * trial fails as `provider_not_attested` and the eval is incomplete. The report counts replies per serving provider.
 * Outputs are checked for truncation (`finish_reason !== 'stop'`, `length` = truncated), unclosed code fences, tool calls the
 * host could not read and a missing visible answer (`answer_in_reasoning_channel`, `tool_call_only`, else `empty_output`)
 * BEFORE grading. A stopped `json_object` reply whose complete fenced JSON closes its reasoning is graded and dumped with
 * `reasoningChannelRecovered: true`. Cost is the exact `usage.cost` the provider returns (never estimated; a call without it is
 * counted as `cost unknown`). Every trial (raw text included) is dumped to `<dump-dir>/trials.jsonl` and every failed
 * trial to `failures.jsonl` (mode 0600, secrets redacted), so authors audit harness / eval bugs before trusting scores.
 * `--dump-dir` defaults to `~/runs/flash-dx-eval/<utc-stamp>/` (on disk, never `/tmp`).
 *
 * `--if-changed <git-base>` gates the spend on `git diff --name-only <git-base>...HEAD`: when no changed path is in the
 * transitive static import closure of this script + the spec (+ its string grader and `inputs`; `modelFacingClosure`), it
 * prints one `FLASH_DX_SKIPPED_UNCHANGED` line and exits 0 at $0 before any provider call; otherwise it prints
 * `FLASH_DX_TRIGGERED` with the changed paths and runs normally. A git failure (unknown base, not a repo) or an
 * unresolvable local import exits 1 (fail closed, never a silent skip).
 * `--budget-usd n` never sends a call, or a retry of one, whose worst case could pass `n` beside what is already spent or
 * in flight; a call it refuses is a failed trial and the eval is incomplete.
 * `--min-pass-rate r` turns the eval into a gate: the overall pass rate (passed / all trials) below `r` exits 1.
 * Exit: 0 eval complete (scores are data; or at / above `--min-pass-rate`), 1 usage / spec / credential error, below
 * `--min-pass-rate`, or ANY `clean_twin_fp` (`FP_P0`, whatever the pass rate), 2
 * the eval is incomplete (a call failed at the transport layer, `--budget-usd` refused one, or a reply is
 * `provider_not_attested`).
 */
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import type { Api, Context, Model } from '@earendil-works/pi-ai'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'
import {
  noProviderTestSeams,
  type ProviderTestSeams,
} from '../src/server/runtime/llm/provider-core-options.ts'
import { assertNever } from '../src/shared/run-status.ts'
import { writeFileAtomic } from './lib/atomic-write.mts'
import {
  changedPathsSince,
  modelFacingChanges,
  modelFacingFiles,
} from './lib/flash-dx-eval-discovery.mts'
import { writeDump, writeRedactedJson } from './lib/flash-dx-eval-dump.mts'
import {
  codeLineCount,
  type CheckFailure,
  customGraderFailures,
  estimateTokens,
  outputShapeOf,
  runChecks,
} from './lib/flash-dx-eval-graders.mts'
import {
  type ArmSpec,
  DECISION_ROLES,
  evalPairs,
  type EvalSpec,
  loadSpec,
  type ScenarioSpec,
  SpecError,
  specInputsOf,
} from './lib/flash-dx-eval-spec.mts'
import {
  cleanTwinTrialsOf,
  type EvalReport,
  passRateOf,
  pct,
  renderScorecard,
  type TrialRecord,
  usd,
} from './lib/flash-dx-eval-scorecard.mts'
import { channelsOf, PROVIDER_NOT_ATTESTED, usageOf } from './lib/flash-dx-eval-transport.mts'
import {
  type EvalCallSpend,
  type EvalCompletion,
  type LiveEvalProvider,
  openLiveEvalProvider,
} from './lib/open-live-eval-provider.mts'

// ---------------------------------------------------------------------------------------------------------------
// Run + report
// ---------------------------------------------------------------------------------------------------------------

interface EvalOptions {
  readonly trials: number
  readonly concurrency: number
  readonly timeoutMs: number
}

const systemPromptOf = (arm: ArmSpec, scenario: ScenarioSpec): string =>
  [arm.systemPrompt, scenario.systemPrompt, arm.promptCard]
    .filter((s): s is string => s !== null && s !== '')
    .join('\n\n')

/** The call one trial sends, as the production provider takes it. */
const contextOf = (arm: ArmSpec, scenario: ScenarioSpec): Context => ({
  systemPrompt: systemPromptOf(arm, scenario),
  messages: [{ role: 'user', content: scenario.prompt, timestamp: 0 }],
  ...(arm.tools.length === 0 ? {} : { tools: [...arm.tools] }),
})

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

/** Failure classes of a trial no reply came back for. */
const TRANSPORT_ERROR = 'transport_error'
const BUDGET_REFUSED = 'budget_refused'

type TrialKey = Pick<TrialRecord, 'armId' | 'scenarioId' | 'trial'>

/** Exact dollars, or `null` when an attempt may have been charged without saying how much. */
const exactCostOf = ({ unpricedAttempts, exactUsd }: EvalCallSpend): number | null =>
  unpricedAttempts === 0 ? exactUsd : null

const unansweredTrial = (
  key: TrialKey,
  { failureClass, detail }: CheckFailure,
  spend: EvalCallSpend,
  servingProvider: string | null = null,
): TrialRecord => ({
  ...key,
  pass: false,
  failures: [{ failureClass, detail }],
  text: '',
  finishReason: null,
  nativeFinishReason: null,
  servingProvider,
  reasoning: '',
  toolCalls: [],
  costUsd: exactCostOf(spend),
  promptTokens: null,
  completionTokens: null,
  reasoningTokens: null,
  codeLines: null,
  reasoningChannelRecovered: false,
})

async function gradeReply(
  spec: EvalSpec,
  arm: ArmSpec,
  scenario: ScenarioSpec,
  key: TrialKey,
  { message, servingProvider, spend }: Extract<EvalCompletion, { kind: 'reply' }>,
): Promise<TrialRecord> {
  const reply = channelsOf(message)
  const answered = {
    ...{ ...key, ...reply, ...usageOf(message) },
    ...{ servingProvider, costUsd: exactCostOf(spend) },
  }
  const shape = outputShapeOf(reply, arm.replyFormat)
  if (shape.kind === 'malformed') {
    const { failureClass, detail } = shape
    return {
      ...answered,
      ...{ pass: false, failures: [{ failureClass, detail }], codeLines: null },
      reasoningChannelRecovered: false,
    }
  }
  const reasoningChannelRecovered = shape.kind === 'recovered_from_reasoning'
  const text = reasoningChannelRecovered ? shape.code : reply.text
  const toolCalls = shape.kind === 'tool_calls' ? shape.toolCalls : []
  const failures = [
    ...(await runChecks(scenario.checks, text, shape.code)),
    ...(spec.grader
      ? await customGraderFailures(spec.grader, { ...key, text, code: shape.code, toolCalls })
      : []),
  ]
  return {
    ...answered,
    ...{ pass: failures.length === 0, failures, codeLines: codeLineCount(shape.code) },
    reasoningChannelRecovered,
  }
}

/** One completion as its trial record: only a reply from an attested provider is graded. */
function trialOf(
  spec: EvalSpec,
  arm: ArmSpec,
  scenario: ScenarioSpec,
  key: TrialKey,
  completion: EvalCompletion,
): TrialRecord | Promise<TrialRecord> {
  const unanswered = (failureClass: string, c: { detail: string; spend: EvalCallSpend }) =>
    unansweredTrial(key, { failureClass, detail: c.detail }, c.spend)
  switch (completion.kind) {
    case 'reply':
      return gradeReply(spec, arm, scenario, key, completion)
    case 'provider_not_attested': {
      const { detail, spend, servingProvider } = completion
      const failure = { failureClass: PROVIDER_NOT_ATTESTED, detail }
      return unansweredTrial(key, failure, spend, servingProvider)
    }
    case 'over_budget':
      return unanswered(BUDGET_REFUSED, completion)
    case 'failed':
      return unanswered(TRANSPORT_ERROR, completion)
    default:
      return assertNever(completion)
  }
}

async function runEval(
  spec: EvalSpec,
  opts: EvalOptions,
  gateway: LiveEvalProvider,
): Promise<EvalReport> {
  const startedAt = Date.now()
  const jobs = evalPairs(spec).flatMap(pair =>
    Array.from({ length: opts.trials }, (_, t) => ({ ...pair, trial: t + 1 })),
  )
  const records = await pool(jobs, opts.concurrency, async ({ arm, scenario, trial }) => {
    const completion = await gateway.complete({
      scenario: `flash-dx-eval:${scenario.id}`,
      contextOf: (_model: Model<Api>) => contextOf(arm, scenario),
      signal: AbortSignal.timeout(opts.timeoutMs),
    })
    const key = { armId: arm.id, scenarioId: scenario.id, trial }
    return trialOf(spec, arm, scenario, key, completion)
  })
  const spent = gateway.report()
  return {
    model: spent.model ?? 'injected replies',
    modelPreset: spent.modelPreset,
    trials: opts.trials,
    arms: spec.arms.map((a, i) => ({ id: a.id, label: a.label, letter: armLetter(i) })),
    scenarioIds: spec.scenarios.map(s => s.id),
    decisionPoints: spec.scenarios.flatMap(s =>
      s.kind === 'plain' ? [] : [{ id: s.id, role: s.role, polarity: s.polarity }],
    ),
    records,
    totalCostUsd: spent.exactUsd,
    callsWithoutCost: records.filter(r => r.costUsd === null).length,
    transportErrors: spent.failed,
    budgetRefusals: spent.overBudget,
    providerRefusals: spent.notAttested,
    servingProviders: spent.servingProviders,
    wallMs: Date.now() - startedAt,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------------------------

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

/**
 * Every repo-relative path whose change can alter what the target model reads or how this eval grades it: the
 * transitive static import closure (`ts-imports.ts` resolver: static/dynamic `import`, `export … from`, `require`) of
 * this script, the `--spec` file, its string `grader` module and its `inputs.modules`, plus every file below its
 * `inputs.dirs` (`modelFacingFiles`). Derived from the import graph, never a hand-kept list,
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
  const { modules, dirs } = await specInputsOf(specAbs)
  return modelFacingFiles(root, [fileURLToPath(import.meta.url), specAbs, ...modules], dirs)
}

/** What a run of every call would read, and cost at most at the locked model's listed prices and default output limit. */
function estimateOf(spec: EvalSpec, trials: number) {
  const { inputCostPerMtok, outputCostPerMtok, maxTokens } = DEFAULT_PROVIDER
  const inputs = evalPairs(spec).map(({ arm, scenario }) => {
    const { systemPrompt = '', tools = [] } = contextOf(arm, scenario)
    return estimateTokens(systemPrompt + scenario.prompt + JSON.stringify(tools))
  })
  const calls = inputs.length * trials
  const inputTokens = trials * inputs.reduce((sum, n) => sum + n, 0)
  const outputTokens = calls * maxTokens
  const worstUsd = (inputTokens * inputCostPerMtok + outputTokens * outputCostPerMtok) / 1e6
  return { calls, inputTokens, outputTokens, worstUsd }
}

/** Plan a run without a key, a data dir or a socket. */
function dryRunText(
  spec: EvalSpec,
  trials: number,
  budgetUsd: number,
  modelPreset: string | null,
): string {
  const { calls, inputTokens, outputTokens, worstUsd } = estimateOf(spec, trials)
  const withTools = spec.arms.filter(arm => arm.tools.length > 0)
  return [
    `dry-run: spec OK (${sizeOf(spec, trials)})`,
    modelPreset === null
      ? `model: ${DEFAULT_PROVIDER.model} (locked)`
      : `model preset: ${modelPreset} (not read by a dry run; the estimate is for ${DEFAULT_PROVIDER.model})`,
    ...withTools.map(arm => `native tools of ${arm.id}: ${arm.tools.map(t => t.name).join(', ')}`),
    `calls: ${calls} (0 sent)`,
    `estimated input tokens: ~${inputTokens}; output ceiling: ${outputTokens}`,
    `estimated cost: <= ${usd(worstUsd)} at listed prices (live runs report exact usage.cost)`,
    `spend ceiling: ${usd(budgetUsd)}`,
  ].join('\n')
}

/** The dry run's size line: arms x scenarios, or a decision-point spec's scenarios per role. */
function sizeOf(spec: EvalSpec, trials: number): string {
  const points = spec.scenarios.filter(s => s.kind === 'decision_point')
  if (points.length === 0)
    return `${spec.arms.length} arms x ${spec.scenarios.length} scenarios x ${trials} trials`
  const roles = DECISION_ROLES.map(r => `${r} ${points.filter(s => s.role === r).length}`)
  const twins = points.filter(s => s.polarity === 'clean_twin_must_reject').length
  return `${points.length} decision points x ${trials} trials: ${roles.join(', ')}; ${twins} clean twins`
}

export interface CliIo {
  /** The checkout `--if-changed` diffs (path flags still resolve against the process's own cwd). */
  readonly cwd: string
  readonly env: NodeJS.ProcessEnv
  readonly stdout: (s: string) => void
  readonly stderr: (s: string) => void
  /** Replaces the wire below the production provider (`noProviderTestSeams`: nothing does). */
  readonly seams: ProviderTestSeams
}

function positiveInt(raw: string, flag: string): number {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1)
    throw new SpecError([`${flag}: expected a positive integer, got ${raw}`])
  return n
}

function positiveUsd(raw: string, flag: string): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0)
    throw new SpecError([`${flag}: expected a positive number, got ${raw}`])
  return n
}

function unitInterval(raw: string, flag: string): number {
  const n = Number(raw)
  if (raw.trim() === '' || !Number.isFinite(n) || n < 0 || n > 1)
    throw new SpecError([`${flag}: expected a number in [0, 1], got ${raw}`])
  return n
}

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
        out: { type: 'string' },
        'dump-dir': { type: 'string' },
        'timeout-ms': { type: 'string', default: '180000' },
        'budget-usd': { type: 'string', default: '1' },
        'min-pass-rate': { type: 'string' },
        'if-changed': { type: 'string' },
        'model-preset': { type: 'string' },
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
      trials: positiveInt(values.trials, '--trials'),
      concurrency: positiveInt(values.concurrency, '--concurrency'),
      timeoutMs: positiveInt(values['timeout-ms'], '--timeout-ms'),
    }
    const minPassRate =
      values['min-pass-rate'] === undefined
        ? null
        : unitInterval(values['min-pass-rate'], '--min-pass-rate')
    const budgetUsd = positiveUsd(values['budget-usd'], '--budget-usd')
    const presetName = values['model-preset'] ?? null
    if (values['dry-run']) {
      io.stdout(dryRunText(spec, opts.trials, budgetUsd, presetName))
      return 0
    }
    const dataDir = io.env.KOVO_DATA_DIR || join(homedir(), 'guardian-data')
    const opened = await openLiveEvalProvider(
      {
        mode: {
          ...(presetName === null
            ? { kind: 'production_locked_flash' }
            : { kind: 'preset', presetName }),
          ...{ dataDir, budgetUsd, routing: spec.provider },
        },
        trigger: { kind: 'always' }, // `--if-changed` above also covers the dry run
        ...{ env: io.env, print: io.stdout },
      },
      io.seams,
    )
    if (opened.kind === 'unchanged') return 0
    using gateway = opened
    const report = await runEval(spec, opts, gateway)
    const dumpDir =
      values['dump-dir'] ?? join(homedir(), 'runs', 'flash-dx-eval', stampOf(new Date()))
    writeDump(dumpDir, report.records)
    const card = renderScorecard(report, dumpDir)
    io.stdout(card)
    if (values.out !== undefined) {
      const out = resolve(values.out)
      if (out.endsWith('.md')) writeFileAtomic(out, `${card}\n`)
      else writeRedactedJson(out, report)
    }
    const { trials: twins, convicted } = cleanTwinTrialsOf(report)
    if (convicted.length > 0) {
      const ids = [...new Set(convicted.map(r => r.scenarioId))].join(', ')
      io.stderr(`flash-dx-eval: FP_P0 clean_twin_fp=${convicted.length}/${twins.length}: ${ids}`)
      return 1
    }
    if (report.transportErrors + report.budgetRefusals + report.providerRefusals > 0) return 2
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
    seams: noProviderTestSeams,
  })
}
