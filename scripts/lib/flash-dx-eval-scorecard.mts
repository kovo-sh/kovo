/**
 * The scorecard of one flash-dx-eval run (`scripts/flash-dx-eval.mts`): its trial records and report, the clean-twin and
 * pass-rate measures its exit code reads, and the markdown it prints. Pure: no provider call, no file access.
 */
import { join } from 'node:path'
import type { CheckFailure, ReplyChannels } from './flash-dx-eval-graders.mts'
import { CLEAN_TWIN_FP, DECISION_ROLES, type DecisionPointScenario } from './flash-dx-eval-spec.mts'
import type { CompletionTelemetry, ServingProviderCount } from './flash-dx-eval-transport.mts'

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
  /** The `--model-preset` the model came from (`null`: the locked production model). */
  readonly modelPreset: string | null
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

/** Overall pass rate: passed trials / all trials (a transport error or malformed reply counts as a failure). */
export const passRateOf = (report: EvalReport): number =>
  report.records.length === 0
    ? 0
    : report.records.filter(r => r.pass).length / report.records.length

/**
 * The clean-twin trials of the eval, and those that convicted the twin. A `tp_must_catch` trial whose proof the host also
 * confirmed on the clean twin of its own app is one of them.
 */
export function cleanTwinTrialsOf(report: EvalReport): {
  readonly trials: readonly TrialRecord[]
  readonly convicted: readonly TrialRecord[]
} {
  const twins = new Set(
    report.decisionPoints.filter(d => d.polarity === 'clean_twin_must_reject').map(d => d.id),
  )
  const cls = `grader:${CLEAN_TWIN_FP}`
  const convicts = (r: TrialRecord): boolean => r.failures.some(f => f.failureClass === cls)
  const trials = report.records.filter(r => twins.has(r.scenarioId) || convicts(r))
  return { trials, convicted: trials.filter(convicts) }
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

export const pct = (n: number, d: number): string =>
  d === 0 ? '-' : `${Math.round((100 * n) / d)}%`
export const usd = (n: number): string => `$${n.toFixed(4)}`
const cell = (s: string): string => s.replace(/\|/g, '\\|').replace(/\s+/g, ' ')

export function renderScorecard(report: EvalReport, dumpDir: string | null): string {
  const out = [
    `## DX micro-eval scorecard: ${report.model}, ${report.trials} trial(s) per cell`,
    '',
  ]
  if (report.modelPreset !== null)
    out.push(`Model preset: ${report.modelPreset} (not the locked production profile)`, '')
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
