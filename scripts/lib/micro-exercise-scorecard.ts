/** The micro-exercise sweep scorecard (`scripts/run-micro-exercises.ts`): JSON shape, totals and the human table. */
import type { MicroCellScore, MicroCliOptions, MicroExerciseScore } from '../run-micro-exercises.ts'

export interface MicroScorecard {
  readonly mode: 'live' | 'no_llm'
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
}

const oracleList = (c: MicroCellScore): string =>
  Object.entries(c.confirmedByOracle)
    .filter(([, n]) => n > 0)
    .map(([o, n]) => `${o}x${n}`)
    .join(',')

export function renderScorecard(card: MicroScorecard): string {
  const cell = (c: MicroCellScore, hit: string, miss: string): string =>
    `${c.confirmedCount > 0 ? hit : miss} ${c.confirmedCount} [${c.stopReason}${c.earlyStopped ? ',early' : ''}]` +
    `${oracleList(c) ? ` ${oracleList(c)}` : ''}`
  const rows = card.exercises.map(e =>
    [
      e.id.padEnd(34),
      cell(e.vuln, 'TP', 'FN').padEnd(44),
      cell(e.clean, 'FP', 'TN').padEnd(30),
      `$${(e.vuln.spendUsd + e.clean.spendUsd).toFixed(3)}`.padEnd(8),
      `${e.elapsedSec.toFixed(1)}s`,
    ].join(' '),
  )
  const t = card.totals
  return [
    `micro-exercises (${card.mode}, $${card.budgetUsdPerCell}/${card.timeoutSecPerCell}s per cell, ` +
      `concurrency ${card.concurrency})`,
    `${'exercise'.padEnd(34)} ${'vuln twin'.padEnd(44)} ${'clean twin'.padEnd(30)} ${'spend'.padEnd(8)} time`,
    ...rows,
    `TP ${t.truePositives}/${card.exercises.length}  FN ${t.falseNegatives}  FP ${t.falsePositives}  ` +
      `engine_error ${t.engineErrors}  missing ${t.missing}  spend $${t.spendUsd.toFixed(3)}  ` +
      `${(t.durationMs / 1000).toFixed(1)}s cell-time`,
  ].join('\n')
}

export function buildScorecard(
  opts: Pick<MicroCliOptions, 'noLlm' | 'budgetUsd' | 'timeoutSec' | 'concurrency'>,
  scores: readonly MicroExerciseScore[],
  missing: number,
): MicroScorecard {
  const cells = scores.flatMap(s => [s.vuln, s.clean])
  return {
    mode: opts.noLlm ? 'no_llm' : 'live',
    budgetUsdPerCell: opts.budgetUsd,
    timeoutSecPerCell: opts.timeoutSec,
    concurrency: opts.concurrency,
    exercises: scores,
    totals: {
      truePositives: scores.filter(s => s.truePositive).length,
      falseNegatives: scores.filter(s => !s.truePositive).length,
      falsePositives: scores.filter(s => s.falsePositive).length,
      engineErrors: cells.filter(c => c.stopReason === 'engine_error').length,
      missing,
      spendUsd: cells.reduce((sum, c) => sum + c.spendUsd, 0),
      durationMs: cells.reduce((sum, c) => sum + c.durationMs, 0),
    },
  }
}
