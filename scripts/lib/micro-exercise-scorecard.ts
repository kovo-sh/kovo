/**
 * The micro-exercise sweep scorecard (`scripts/run-micro-exercises.ts`): the per-cell attempt tap + ledger fold, the
 * JSON shape, totals and the human table.
 */
import type { CellRuntime } from '../../src/server/app/run-cell.ts'
import type { RunTelemetryLookup } from '../../src/server/runtime/llm/token-telemetry.ts'
import type {
  MicroCellScore,
  MicroCliOptions,
  MicroExerciseScore,
  MicroTwinControl,
} from '../run-micro-exercises.ts'
import type { LoopMetrics, Rate } from './loop-metrics.mts'
import type { GraduationOutcome } from './micro-exercise-graduation.ts'
import { persistedLabel } from './micro-exercise-persisted.ts'
import type { LiveSession } from './micro-exercise-session.ts'

/** The host's attested call-shape refusal code (`kovo.*` misuse inside a proof / explore script). */
export const SANDBOX_API_MISUSE = 'sandbox_api_misuse'
/** Worker-loop counter bumped each time `kovo-run` refuses its argv and renders the usage (help) text instead. */
export const KOVO_RUN_USAGE_COUNTER = 'coding_swarm_minimal.tool.invalid_args'

/** One host settlement observed on a cell, reported in submission order the instant it lands. */
export type MicroAttemptEvent =
  | {
      readonly kind: 'prove'
      readonly confirmed: boolean
      readonly oracle: string
      readonly reasonCode: string | null
      /** Refused before any round ran (the host attaches no per-round console buffer). */
      readonly preflightRejected: boolean
    }
  | { readonly kind: 'explore'; readonly reasonCode: string | null }
  | { readonly kind: 'usage_render' }

/** A cell's honest submission accounting (rejected `--prove` attempts are never folded into confirmations). */
export interface MicroAttemptTelemetry {
  readonly totalProveAttempts: number
  readonly rejectedProveAttempts: number
  /** 1-based prove submission of the first confirmation on an expected oracle (any oracle when none declared). */
  readonly provesToFirstExpectedConfirm: number | null
  /** Raw `sandbox_api_misuse` settlements across every prove AND explore round. */
  readonly sandboxApiMisuseCount: number
  readonly preflightRejectCount: number
  /** `kovo-run` usage (help) text renders. */
  readonly helpCallsCount: number
}

/** Provider-reported prompt usage of a cell; `unreported` is never read as a 0% cache hit. */
export type MicroProviderUsage =
  | { readonly kind: 'reported'; readonly inputTokens: number; readonly cachedInputTokens: number }
  | { readonly kind: 'unreported'; readonly reason: string }

/**
 * Observing decorator: every proof-script / explore settlement and every `kovo-run` usage render is reported
 * in submission order the instant it lands (confirmed or not), so rejected attempts are never hidden.
 */
export function attemptTap(ctl: MicroTwinControl): (rt: CellRuntime) => CellRuntime {
  return rt => {
    const { kernel, telemetry } = rt
    const report = (event: MicroAttemptEvent): void => ctl.settled(event, telemetry.spendUsd())
    const proved = (preflightRejected: boolean, v: { confirmed: boolean; oracle: string }) =>
      ({ kind: 'prove', confirmed: v.confirmed, oracle: v.oracle, preflightRejected }) as const
    return {
      ...rt,
      kernel: {
        ...kernel,
        runProofScript: async input => {
          const v = await kernel.runProofScript(input)
          const preflight = !v.confirmed && v.console === undefined
          report({
            ...proved(preflight, v),
            reasonCode: v.confirmed ? null : (v.reasonCode ?? null),
          })
          return v
        },
        runExploreScript: async input => {
          const v = await kernel.runExploreScript(input)
          report({ kind: 'explore', reasonCode: v.error?.reasonCode ?? null })
          return v
        },
      },
      telemetry: {
        ...telemetry,
        recordCounter: (name, delta = 1) => {
          if (name === KOVO_RUN_USAGE_COUNTER)
            for (let i = 0; i < delta; i += 1) report({ kind: 'usage_render' })
          telemetry.recordCounter(name, delta)
        },
      },
    }
  }
}

/** A cell's provider usage, `reported` only when a provider call actually returned prompt-token usage. */
export function providerUsageOf(lookup: RunTelemetryLookup): MicroProviderUsage {
  if (lookup.kind === 'unavailable')
    return { kind: 'unreported', reason: `provider telemetry unavailable (${lookup.reason})` }
  const t = lookup.summary
  if (t.providerCalls === 0) return { kind: 'unreported', reason: 'no provider calls' }
  if (t.inputTokens === 0)
    return { kind: 'unreported', reason: 'provider reported no input tokens' }
  return { kind: 'reported', inputTokens: t.inputTokens, cachedInputTokens: t.cachedInputTokens }
}

export function foldAttempts(
  events: readonly MicroAttemptEvent[],
  expectedOracles: readonly string[],
): MicroAttemptTelemetry {
  const proves = events.flatMap(e => (e.kind === 'prove' ? [e] : []))
  const expected = (oracle: string): boolean =>
    expectedOracles.length === 0 || expectedOracles.includes(oracle)
  const first = proves.findIndex(p => p.confirmed && expected(p.oracle))
  return {
    totalProveAttempts: proves.length,
    rejectedProveAttempts: proves.filter(p => !p.confirmed).length,
    provesToFirstExpectedConfirm: first < 0 ? null : first + 1,
    sandboxApiMisuseCount: events.filter(
      e => e.kind !== 'usage_render' && e.reasonCode === SANDBOX_API_MISUSE,
    ).length,
    preflightRejectCount: proves.filter(p => p.preflightRejected).length,
    helpCallsCount: events.filter(e => e.kind === 'usage_render').length,
  }
}

/** `unreached` = the median lands on a cell that never confirmed on its expected oracle. */
export type MicroMedian = number | 'unreached' | null

export interface MicroAttemptSummary {
  /** Vuln (positive) cells whose first expected confirmation landed by prove submission <= 2, over all of them. */
  readonly oneOrTwoShotConversionPct: number | null
  /** Median over EVERY positive cell, unreached ones ordered after all finite counts (survivor bias visible). */
  readonly medianProvesToConfirmAll: MicroMedian
  readonly medianProvesToConfirmSuccessOnly: number | null
  readonly totalProveAttempts: number
  readonly rejectedProveAttempts: number
  /** Raw count across both twins and every attempt. */
  readonly totalSandboxApiMisuse: number
  readonly totalPreflightRejects: number
  readonly totalHelpCalls: number
  /** Summed provider cached input tokens / summed input tokens over `cacheCoverageCells` only. */
  readonly cachedInputShare: number | null
  readonly cacheCoverageCells: number
  readonly cells: number
}

function median(sorted: readonly number[]): MicroMedian {
  if (sorted.length === 0) return null
  const mid = sorted.length / 2
  const m = Number.isInteger(mid) ? (sorted[mid - 1]! + sorted[mid]!) / 2 : sorted[Math.floor(mid)]!
  return Number.isFinite(m) ? m : 'unreached'
}

export function summarizeAttempts(scores: readonly MicroExerciseScore[]): MicroAttemptSummary {
  const cells = scores.flatMap(s => [s.vuln, s.clean])
  const firsts = scores.map(s => s.vuln.attempts.provesToFirstExpectedConfirm)
  const reached = firsts.filter((n): n is number => n !== null).sort((a, b) => a - b)
  const unreached = firsts.filter(n => n === null).map(() => Number.POSITIVE_INFINITY)
  const success = median(reached)
  const sum = (f: (c: MicroCellScore) => number): number => cells.reduce((t, c) => t + f(c), 0)
  const usage = cells.flatMap(c => (c.providerUsage.kind === 'reported' ? [c.providerUsage] : []))
  const input = usage.reduce((t, u) => t + u.inputTokens, 0)
  return {
    oneOrTwoShotConversionPct:
      firsts.length === 0 ? null : (100 * reached.filter(n => n <= 2).length) / firsts.length,
    medianProvesToConfirmAll: median([...reached, ...unreached]),
    medianProvesToConfirmSuccessOnly: typeof success === 'number' ? success : null,
    totalProveAttempts: sum(c => c.attempts.totalProveAttempts),
    rejectedProveAttempts: sum(c => c.attempts.rejectedProveAttempts),
    totalSandboxApiMisuse: sum(c => c.attempts.sandboxApiMisuseCount),
    totalPreflightRejects: sum(c => c.attempts.preflightRejectCount),
    totalHelpCalls: sum(c => c.attempts.helpCallsCount),
    cachedInputShare: input > 0 ? usage.reduce((t, u) => t + u.cachedInputTokens, 0) / input : null,
    cacheCoverageCells: usage.length,
    cells: cells.length,
  }
}

export interface MicroScorecard {
  /** `scripted`: no model was called (`liveSession: 'none'`). */
  readonly mode: 'live' | 'scripted' | 'no_llm'
  /** Who answered the turns (`mode: 'no_llm'`: nobody). */
  readonly liveSession: LiveSession
  readonly budgetUsdPerCell: number
  readonly timeoutSecPerCell: number
  readonly concurrency: number
  readonly exercises: readonly MicroExerciseScore[]
  readonly totals: {
    readonly truePositives: number
    readonly falseNegatives: number
    readonly falsePositives: number
    readonly engineErrors: number
    /** Exercises a remote shard never reported (unreachable node / crashed shard). */
    readonly missing: number
    readonly spendUsd: number
    readonly durationMs: number
  }
  readonly attempts: MicroAttemptSummary
  /** Every cell's session counters, summed. */
  readonly sessionCounters: Readonly<Record<string, number>>
  /** `fp` is only as strong as `completed / scheduled`: an aborted / errored / missing clean twin proves nothing. */
  readonly cleanTwins: {
    readonly fp: number
    readonly completed: number
    readonly scheduled: number
  }
}

const oracleList = (c: MicroCellScore): string =>
  Object.entries(c.confirmedByOracle)
    .filter(([, n]) => n > 0)
    .map(([o, n]) => `${o}x${n}`)
    .join(',')

const sealedLabel = ({ sealed }: MicroCellScore): string =>
  sealed.kind === 'measured' && sealed.effects.length > 0 ? ` sealed x${sealed.effects.length}` : ''

const shown = (v: number | string | null, digits = 1): string =>
  v === null ? '-' : typeof v === 'number' ? v.toFixed(digits) : v

export function renderScorecard(card: MicroScorecard): string {
  const cell = (c: MicroCellScore, verdict: string): string =>
    `${verdict} ${persistedLabel(c)} [${c.stopReason}${c.earlyStopped ? ',early' : ''}]` +
    `${oracleList(c) ? ` ${oracleList(c)}` : ''}${sealedLabel(c)}`
  const rows = card.exercises.map(e =>
    [
      e.id.padEnd(34),
      cell(e.vuln, e.truePositive ? 'TP' : 'FN').padEnd(44),
      cell(e.clean, cleanTwinVerdict(e)).padEnd(30),
      `$${(e.vuln.spendUsd + e.clean.spendUsd).toFixed(3)}`.padEnd(8),
      `${e.elapsedSec.toFixed(1)}s`,
    ].join(' '),
  )
  const t = card.totals
  const a = card.attempts
  const ct = card.cleanTwins
  return [
    `micro-exercises (${card.mode}, session ${card.liveSession}, $${card.budgetUsdPerCell}/${card.timeoutSecPerCell}s per cell, ` +
      `concurrency ${card.concurrency})`,
    `${'exercise'.padEnd(34)} ${'vuln twin'.padEnd(44)} ${'clean twin'.padEnd(30)} ${'spend'.padEnd(8)} time`,
    ...rows,
    `TP ${t.truePositives}/${card.exercises.length}  FN ${t.falseNegatives}  FP ${t.falsePositives}  ` +
      `engine_error ${t.engineErrors}  missing ${t.missing}  spend $${t.spendUsd.toFixed(3)}  ` +
      `${(t.durationMs / 1000).toFixed(1)}s cell-time`,
    `proves ${a.totalProveAttempts} (rejected ${a.rejectedProveAttempts})  ` +
      `1-2 shot ${shown(a.oneOrTwoShotConversionPct)}%  ` +
      `median proves-to-confirm all ${shown(a.medianProvesToConfirmAll)} / ` +
      `success-only ${shown(a.medianProvesToConfirmSuccessOnly)}  ` +
      `sandbox_api_misuse ${a.totalSandboxApiMisuse}  preflight_reject ${a.totalPreflightRejects}  ` +
      `help ${a.totalHelpCalls}`,
    `cached input share ${shown(a.cachedInputShare, 3)} over ${a.cacheCoverageCells}/${a.cells} ` +
      `usage-reporting cells  clean twins FP ${ct.fp} over ${ct.completed}/${ct.scheduled} completed`,
    `session ${Object.entries(card.sessionCounters)
      .map(([name, n]) => `${name}=${n}`)
      .join(' ')}`,
  ].join('\n')
}

const rate = (r: Rate): string => (r.kind === 'measured' ? `${r.hits}/${r.total}` : '-')

/** The one line of loop metrics under the scorecard (`-`: nothing to count over). */
export const renderLoopMetrics = (m: LoopMetrics): string =>
  `loop  repeat_retry_rate ${rate(m.repeat_retry_rate)}  authz_prove_share ${rate(m.authz_prove_share)}  ` +
  `sealed_still_open ${rate(m.frontier.sealed_still_open)}  ` +
  `chain_hops_completed ${rate(m.chain_hops_completed)}  clean_twin_fp ${rate(m.clean_twin_fp)}`

/** A clean control needs both a completed run and measured findings. */
const cleanTwinCompleted = (c: MicroCellScore): boolean =>
  c.stopReason === 'completed' && c.persisted.kind === 'measured'

export function cleanTwinVerdict(score: MicroExerciseScore): GraduationOutcome['cleanVerdict'] {
  if (score.falsePositive) return 'FP'
  return cleanTwinCompleted(score.clean) ? 'TN' : 'incomplete'
}

function sumCounters(
  counters: readonly Readonly<Record<string, number>>[],
): Readonly<Record<string, number>> {
  const sums: Record<string, number> = {}
  for (const [name, n] of counters.flatMap(Object.entries<number>))
    sums[name] = (sums[name] ?? 0) + n
  return sums
}

export function buildScorecard(
  opts: Pick<MicroCliOptions, 'noLlm' | 'liveSession' | 'budgetUsd' | 'timeoutSec' | 'concurrency'>,
  scores: readonly MicroExerciseScore[],
  missing: number,
): MicroScorecard {
  const cells = scores.flatMap(s => [s.vuln, s.clean])
  const falsePositives = scores.filter(s => s.falsePositive).length
  return {
    mode: opts.noLlm ? 'no_llm' : opts.liveSession === 'none' ? 'scripted' : 'live',
    liveSession: opts.liveSession,
    budgetUsdPerCell: opts.budgetUsd,
    timeoutSecPerCell: opts.timeoutSec,
    concurrency: opts.concurrency,
    exercises: scores,
    totals: {
      truePositives: scores.filter(s => s.truePositive).length,
      falseNegatives: scores.filter(s => !s.truePositive).length,
      falsePositives,
      engineErrors: cells.filter(c => c.stopReason === 'engine_error').length,
      missing,
      spendUsd: cells.reduce((sum, c) => sum + c.spendUsd, 0),
      durationMs: cells.reduce((sum, c) => sum + c.durationMs, 0),
    },
    attempts: summarizeAttempts(scores),
    sessionCounters: sumCounters(cells.map(c => c.sessionCounters)),
    cleanTwins: {
      fp: falsePositives,
      completed: scores.filter(s => cleanTwinCompleted(s.clean)).length,
      scheduled: scores.length + missing,
    },
  }
}
