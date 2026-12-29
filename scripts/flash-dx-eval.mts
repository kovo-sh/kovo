#!/usr/bin/env node
// @coord-callable: run cheap live target-model DX blind-tests
/**
 * flash-dx-eval.mts — ONE reusable live micro-eval for LLM-facing changes (prompt cards, SDK docs, tool help):
 * blind A/B/C arms x scenarios x trials on the production target model, graded by deterministic host graders.
 *
 *   node scripts/flash-dx-eval.mts --spec <file.json|file.mts> [--trials 2] [--concurrency 6]
 *     [--model deepseek/deepseek-v4.1-flash-1017] [--max-output-tokens 8000] [--out <report.json|report.md>]
 *     [--dump-dir <dir>] [--credential-id <id>] [--base-url https://openrouter.ai/api/v1] [--timeout-ms 180000]
 *     [--price-in-per-mtok 0.3] [--price-out-per-mtok 1.2] [--budget-usd <n>] [--min-pass-rate 0..1]
 *     [--if-changed <git-base>] [--dry-run] [--help]
 *
 * Spec (JSON, or a `.mts` whose default export is the same object; `grader` may then be a function):
 *   { "arms": [{ "id", "label", "systemPrompt"?, "promptCard", "role"?, "replyFormat"? }],
 *     "scenarios": [{ "id", "prompt", "checks"?: Check[], "role"?, "polarity"? }],
 *     "checks"?: Check[],            // applied to every scenario without its own `checks`
 *     "grader"?: "./grader.mts",     // module exporting `grade(input) => { pass: true } | { pass: false, failureClass, detail }`
 *                                    //   (or `{ pass: false, failures: [{ failureClass, detail }, ...] }`)
 *     "replyFormat"?: "proof_script" | "json_object",  // json_object: grade the last fenced block that is a JSON object
 *     "maxOutputTokens"?: number,    // completion tokens per call, reasoning included (--max-output-tokens wins)
 *     "maxReasoningTokens"?: number, // sent as `reasoning: { max_tokens }`; the rest is reserved for the answer
 *     "reasoningEffort"?: "low" | "medium" | "high", // sent as `reasoning: { effort }`; never beside maxReasoningTokens
 *     "provider"?: { "only"?: string[], "ignore"?: string[], "order"?, "allow_fallbacks"?, "sort"? }, // OpenRouter routing
 *     "inputs"?: { "modules": string[], "dirs": string[] } } // files the spec loads dynamically, for --if-changed
 *   A scenario with a `role` ("root" | "prover" | "tier2") and a `polarity` ("tp_must_catch" |
 *   "clean_twin_must_reject") is a decision point: only the arms of its role answer it (never arms x scenarios).
 *   Check = { "kind": "ts-typecheck", "oracle"?: string, "mode"?: string }   // host preflight + strict tsc vs kovo.d.ts
 *         | { "kind": "ast-assert", "calls"?: string[], "forbidCalls"?: string[], "forbidIdentifiers"?: string[] }
 *         | { "kind": "line-count", "min"?: number, "max": number }
 *         | { "kind": "token-estimate", "max": number }
 *
 * Each call sends system = arm `systemPrompt` + scenario `systemPrompt` + `promptCard`, user = scenario `prompt`, temperature 0; the model never sees
 * arm ids.
 * With `provider.only` / `provider.ignore`, a reply whose serving provider is unnamed or not allowed is never graded: the
 * trial fails as `provider_not_attested` and the eval is incomplete. The report counts replies per serving provider.
 * Outputs are checked for truncation (`finish_reason !== 'stop'`, `length` = truncated), unclosed code fences and
 * a missing visible answer (`answer_in_reasoning_channel`, `tool_call_only`, else `empty_output`) BEFORE grading. A stopped
 * `json_object` reply whose complete fenced JSON closes its reasoning is graded and dumped with
 * `reasoningChannelRecovered: true`. Cost is the exact `usage.cost` the provider returns (never estimated; a call without it is
 * counted as `cost unknown`). Every trial (raw text included) is dumped to `<dump-dir>/trials.jsonl` and every failed
 * trial to `failures.jsonl` (mode 0600, secrets redacted), so authors audit harness / eval bugs before trusting scores.
 * `--dump-dir` defaults to `~/runs/flash-dx-eval/<utc-stamp>/` (on disk, never `/tmp`).
 *
 * The API key is read from `$KOVO_DATA_DIR/credentials/<credential-id>` (owner-only file, never printed); without
 * `--credential-id` the single provider credential there is used (`persona-*` target-app persona credentials are never
 * candidates), and an ambiguous dir fails closed.
 * `--if-changed <git-base>` gates the spend on `git diff --name-only <git-base>...HEAD`: when no changed path is in the
 * transitive static import closure of this script + the spec (+ its string grader and `inputs`; `modelFacingClosure`), it
 * prints one `FLASH_DX_SKIPPED_UNCHANGED` line and exits 0 at $0 before any provider call; otherwise it prints
 * `FLASH_DX_TRIGGERED` with the changed paths and runs normally. A git failure (unknown base, not a repo) or an
 * unresolvable local import exits 1 (fail closed, never a silent skip).
 * `--budget-usd n` never sends a call whose worst case (planning rates, full output tokens) could pass `n` beside what
 * is already spent (exact `usage.cost`) or in flight; a call it refuses is a failed trial and the eval is incomplete.
 * `--min-pass-rate r` turns the eval into a gate: the overall pass rate (passed / all trials) below `r` exits 1.
 * Exit: 0 eval complete (scores are data; or at / above `--min-pass-rate`), 1 usage / spec / credential error, below
 * `--min-pass-rate`, or ANY `clean_twin_fp` on a `clean_twin_must_reject` scenario (`FP_P0`, whatever the pass rate), 2
 * the eval is incomplete (a call failed at the transport layer, `--budget-usd` refused one, or a reply is
 * `provider_not_attested`).
 */
import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { kovoCredentialsDir } from '../src/server/core/config/kovo-paths.ts'
import { credentialPathInDir } from '../src/server/runtime/llm/model-settings-credentials.ts'
import { writeFileAtomic } from './lib/atomic-write.mts'
import { modelFacingChanges, modelFacingFiles } from './lib/flash-dx-eval-discovery.mts'
import { SpendCeiling, writeDump, writeRedactedJson } from './lib/flash-dx-eval-dump.mts'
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
  CLEAN_TWIN_FP,
  DECISION_ROLES,
  type DecisionPointScenario,
  evalPairs,
  type EvalSpec,
  loadSpec,
  type ScenarioSpec,
  SpecError,
  specInputsOf,
} from './lib/flash-dx-eval-spec.mts'
import {
  chatCompletionsTransport,
  type CompletionResult,
  type CompletionTelemetry,
  PROVIDER_NOT_ATTESTED,
  providerFailureOf,
  type ServingProviderCount,
  servingProviderCounts,
  type Transport,
} from './lib/flash-dx-eval-transport.mts'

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
  readonly decisionPoints: readonly Pick<DecisionPointScenario, 'id' | 'role' | 'polarity'>[]
  readonly records: readonly TrialRecord[]
  readonly totalCostUsd: number
  readonly callsWithoutCost: number
  readonly transportErrors: number
  /** Calls `--budget-usd` refused to send. */
  readonly budgetRefusals: number
  /** Replies refused because no allowed provider is known to have served them. */
  readonly providerRefusals: number
  readonly servingProviders: readonly ServingProviderCount[]
  readonly wallMs: number
}

/** The operator's spend limit on the eval, at the planning rates a call's worst case is priced with. */
export interface SpendPolicy {
  readonly ceiling: SpendCeiling
  readonly price: TokenPrice
}

export const systemPromptOf = (arm: ArmSpec, scenario: ScenarioSpec): string =>
  [arm.systemPrompt, scenario.systemPrompt, arm.promptCard]
    .filter((s): s is string => s !== null && s !== '')
    .join('\n\n')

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

const unansweredTrial = (key: TrialKey, failureClass: string, detail: string): TrialRecord => ({
  ...key,
  pass: false,
  failures: [{ failureClass, detail }],
  text: '',
  finishReason: null,
  nativeFinishReason: null,
  servingProvider: null,
  reasoning: '',
  toolCalls: [],
  costUsd: null,
  promptTokens: null,
  completionTokens: null,
  reasoningTokens: null,
  codeLines: null,
  reasoningChannelRecovered: false,
})

async function gradeTrial(
  spec: EvalSpec,
  arm: ArmSpec,
  scenario: ScenarioSpec,
  base: TrialKey,
  res: CompletionResult,
): Promise<TrialRecord> {
  if (!res.ok) return unansweredTrial(base, TRANSPORT_ERROR, res.error)
  const { ok: _ok, ...answered } = res
  const ungraded = ({ failureClass, detail }: CheckFailure): TrialRecord => ({
    ...base,
    ...answered,
    pass: false,
    failures: [{ failureClass, detail }],
    codeLines: null,
    reasoningChannelRecovered: false,
  })
  const providerFailure = providerFailureOf(spec.provider, res.servingProvider)
  if (providerFailure !== null) return ungraded(providerFailure)
  const shape = outputShapeOf(res, arm.replyFormat)
  if (shape.kind === 'malformed') return ungraded(shape)
  const reasoningChannelRecovered = shape.kind === 'recovered_from_reasoning'
  const text = reasoningChannelRecovered ? shape.code : res.text
  const failures = [
    ...(await runChecks(scenario.checks, text, shape.code)),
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
  spend: SpendPolicy | null,
): Promise<EvalReport> {
  const startedAt = Date.now()
  const jobs = evalPairs(spec).flatMap(pair =>
    Array.from({ length: opts.trials }, (_, t) => ({ ...pair, trial: t + 1 })),
  )
  const reasoning =
    opts.maxReasoningTokens !== null
      ? { max_tokens: opts.maxReasoningTokens }
      : spec.reasoningEffort !== null
        ? { effort: spec.reasoningEffort }
        : null
  const records = await pool(jobs, opts.concurrency, async ({ arm, scenario, trial }) => {
    const key = { armId: arm.id, scenarioId: scenario.id, trial }
    const settle =
      spend === null
        ? () => {}
        : await spend.ceiling.admit(worstCaseUsd(arm, scenario, opts, spend.price))
    if (settle === null)
      return unansweredTrial(key, BUDGET_REFUSED, `not sent: --budget-usd could be exceeded`)
    const res = await transport({
      model: opts.model,
      system: systemPromptOf(arm, scenario),
      user: scenario.prompt,
      maxOutputTokens: opts.maxOutputTokens,
      reasoning,
      provider: spec.provider,
    })
    settle(res.ok ? res.costUsd : null)
    return gradeTrial(spec, arm, scenario, key, res)
  })
  const isFailedAs = (r: TrialRecord, cls: string): boolean =>
    r.failures.some(f => f.failureClass === cls)
  const failedAs = (cls: string): number => records.filter(r => isFailedAs(r, cls)).length
  const [transportErrors, budgetRefusals] = [failedAs(TRANSPORT_ERROR), failedAs(BUDGET_REFUSED)]
  const costs = records.flatMap(r => r.costUsd ?? [])
  return {
    model: opts.model,
    trials: opts.trials,
    arms: spec.arms.map((a, i) => ({ id: a.id, label: a.label, letter: armLetter(i) })),
    scenarioIds: spec.scenarios.map(s => s.id),
    decisionPoints: spec.scenarios.flatMap(s =>
      s.kind === 'plain' ? [] : [{ id: s.id, role: s.role, polarity: s.polarity }],
    ),
    records,
    totalCostUsd: costs.reduce((sum, c) => sum + c, 0),
    callsWithoutCost: records.length - transportErrors - budgetRefusals - costs.length,
    transportErrors,
    budgetRefusals,
    providerRefusals: failedAs(PROVIDER_NOT_ATTESTED),
    servingProviders: servingProviderCounts(
      records.filter(r => !isFailedAs(r, TRANSPORT_ERROR) && !isFailedAs(r, BUDGET_REFUSED)),
    ),
    wallMs: Date.now() - startedAt,
  }
}

/** The clean-twin trials of the eval, and those whose reply convicted the twin. */
export function cleanTwinTrialsOf(report: EvalReport): {
  readonly trials: readonly TrialRecord[]
  readonly convicted: readonly TrialRecord[]
} {
  const twins = new Set(
    report.decisionPoints.filter(d => d.polarity === 'clean_twin_must_reject').map(d => d.id),
  )
  const trials = report.records.filter(r => twins.has(r.scenarioId))
  const cls = `grader:${CLEAN_TWIN_FP}`
  return { trials, convicted: trials.filter(r => r.failures.some(f => f.failureClass === cls)) }
}

/** `root 6/6 | prover 7/8 | ... | clean_twin_fp=0/10 | wall=104s | cost=$0.1800`. */
function decisionSummary(report: EvalReport): string {
  const roles = DECISION_ROLES.flatMap(role => {
    const ids = new Set(report.decisionPoints.filter(d => d.role === role).map(d => d.id))
    const rs = report.records.filter(r => ids.has(r.scenarioId))
    return rs.length === 0 ? [] : [`${role} ${rs.filter(r => r.pass).length}/${rs.length}`]
  })
  const { trials, convicted } = cleanTwinTrialsOf(report)
  return [
    ...roles,
    `clean_twin_fp=${convicted.length}/${trials.length}`,
    `wall=${Math.round(report.wallMs / 1000)}s`,
    `cost=${usd(report.totalCostUsd)}`,
  ].join(' | ')
}

const pct = (n: number, d: number): string => (d === 0 ? '-' : `${Math.round((100 * n) / d)}%`)
const usd = (n: number): string => `$${n.toFixed(4)}`
const cell = (s: string): string => s.replace(/\|/g, '\\|').replace(/\s+/g, ' ')

export function renderScorecard(report: EvalReport, dumpDir: string | null): string {
  const out = [
    `## DX micro-eval scorecard: ${report.model}, ${report.trials} trial(s) per cell`,
    '',
  ]
  if (report.decisionPoints.length > 0) out.push(decisionSummary(report), '')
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
      return rs.length === 0 ? '-' : `${rs.filter(r => r.pass).length}/${rs.length}`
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
  if (report.servingProviders.length > 0)
    out.push(
      `Serving providers: ${report.servingProviders
        .map(({ provider, calls }) => `${cell(provider ?? '(not named)')} ${calls}`)
        .join(', ')}`,
    )
  if (report.providerRefusals)
    out.push(
      `Replies from no attested provider: ${report.providerRefusals} (eval incomplete, exit 2)`,
    )
  if (report.transportErrors)
    out.push(`Transport errors: ${report.transportErrors} (eval incomplete, exit 2)`)
  if (report.budgetRefusals)
    out.push(`Calls refused by --budget-usd: ${report.budgetRefusals} (eval incomplete, exit 2)`)
  if (dumpDir !== null)
    out.push(
      `Raw dump (audit before trusting scores): ${join(dumpDir, 'failures.jsonl')} / ${join(dumpDir, 'trials.jsonl')}`,
    )
  return out.join('\n')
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

export interface TokenPrice {
  readonly inPerMtok: number
  readonly outPerMtok: number
}

const inputTokensOf = (arm: ArmSpec, scenario: ScenarioSpec): number =>
  estimateTokens(systemPromptOf(arm, scenario) + scenario.prompt)

/** One call at the planning rates, were it to use every output token. */
const worstCaseUsd = (
  arm: ArmSpec,
  scenario: ScenarioSpec,
  { maxOutputTokens }: EvalOptions,
  price: TokenPrice,
): number =>
  (inputTokensOf(arm, scenario) * price.inPerMtok + maxOutputTokens * price.outPerMtok) / 1e6

export function estimateDryRun(
  spec: EvalSpec,
  opts: EvalOptions,
  price: TokenPrice,
): DryRunEstimate {
  const pairs = evalPairs(spec)
  const sum = (of: (pair: (typeof pairs)[number]) => number): number =>
    opts.trials * pairs.reduce((n, pair) => n + of(pair), 0)
  const calls = pairs.length * opts.trials
  return {
    calls,
    inputTokens: sum(({ arm, scenario }) => inputTokensOf(arm, scenario)),
    maxOutputTokens: calls * opts.maxOutputTokens,
    usdUpperBound: sum(({ arm, scenario }) => worstCaseUsd(arm, scenario, opts, price)),
  }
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

export type TransportSource =
  | { readonly kind: 'credential' }
  | { readonly kind: 'injected'; readonly transport: Transport }

/** The provider transport, with the key every artifact of the run must redact. */
const credentialTransport = (baseUrl: string, apiKey: string, timeoutMs: number) => ({
  transport: chatCompletionsTransport(baseUrl, apiKey, timeoutMs),
  secrets: [{ value: apiKey, placeholder: '[redacted]' }],
})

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
        'budget-usd': { type: 'string' },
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
    const price: TokenPrice = {
      inPerMtok: nonNegNumber(values['price-in-per-mtok'], '--price-in-per-mtok'),
      outPerMtok: nonNegNumber(values['price-out-per-mtok'], '--price-out-per-mtok'),
    }
    const budgetUsd = values['budget-usd']
    const spend: SpendPolicy | null =
      budgetUsd === undefined
        ? null
        : { ceiling: new SpendCeiling(nonNegNumber(budgetUsd, '--budget-usd')), price }
    if (values['dry-run']) {
      const est = estimateDryRun(spec, opts, price)
      io.stdout(
        [
          `dry-run: spec OK (${sizeOf(spec, opts.trials)})`,
          `calls: ${est.calls} (0 sent)`,
          `estimated input tokens: ~${est.inputTokens}; output ceiling: ${est.maxOutputTokens}`,
          `estimated cost: <= ${usd(est.usdUpperBound)} at $${price.inPerMtok}/Mtok in, $${price.outPerMtok}/Mtok out ` +
            '(planning rates; live runs report exact usage.cost)',
          ...(spend === null ? [] : [`spend ceiling: ${usd(spend.ceiling.budgetUsd)}`]),
        ].join('\n'),
      )
      return 0
    }
    const { transport, secrets } =
      io.transport.kind === 'injected'
        ? { transport: io.transport.transport, secrets: [] }
        : credentialTransport(
            values['base-url'],
            readApiKey(
              io.env.KOVO_DATA_DIR || join(homedir(), 'guardian-data'),
              values['credential-id'] ?? null,
            ),
            positiveInt(values['timeout-ms'], '--timeout-ms'),
          )
    const report = await runEval(spec, opts, transport, spend)
    const dumpDir =
      values['dump-dir'] ?? join(homedir(), 'runs', 'flash-dx-eval', stampOf(new Date()))
    writeDump(dumpDir, report.records, secrets)
    const card = renderScorecard(report, dumpDir)
    io.stdout(card)
    if (values.out !== undefined) {
      const out = resolve(values.out)
      if (out.endsWith('.md')) writeFileAtomic(out, `${card}\n`)
      else writeRedactedJson(out, report, secrets)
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
    transport: { kind: 'credential' },
  })
}
