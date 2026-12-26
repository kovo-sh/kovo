/**
 * Summary + ranked FN Death-Map for the TP-invariance fuzzer (`scripts/kernel-tp-invariance-fuzzer.mts`): every TP drop
 * (`confirmed -> rejected`) grouped by transform, oracle family and reject reason, single / combo / stack survival, and
 * the mirror-decoy FP + FP identity-miss counts (must be 0).
 */
import type { BaselineDiff, CellResult, IdentityMiss } from './tp-invariance-baseline.mts'
import type { FuzzRun } from './tp-invariance-engine.mts'

export interface SurvivalStats {
  readonly tpEvaluated: number
  readonly tpSurvived: number
  readonly tpSurvivalRate: number
  readonly fpEvaluated: number
  readonly mirrorDecoyFp: number
}

export interface DeathMapRow {
  readonly transformKey: string
  readonly oracleFamily: string
  readonly rejectReason: string
  readonly count: number
}

export interface CountRow {
  readonly key: string
  readonly drops: number
  readonly evaluated: number
}

export interface TpInvarianceReport {
  readonly schema: 'kovo.tp-invariance-report/v1'
  readonly fixtures: FuzzRun['fixtures']
  readonly identityMisses: readonly IdentityMiss[]
  /** Noise seeds the kernel reached no verdict on (never fuzzed). */
  readonly unreadable: FuzzRun['unreadable']
  /** Untransformed clean twins that confirm: must be 0 (never baselined). */
  readonly fpIdentityMisses: number
  readonly transforms: number
  readonly comboPairs: number
  readonly stacks: number
  readonly inapplicablePairs: readonly string[]
  readonly single: SurvivalStats
  readonly combo: SurvivalStats
  readonly stack: SurvivalStats
  /** The benign-noise lane over recorded capsules (`runNoiseLane`). */
  readonly noise: SurvivalStats
  /** Confirming transformed clean twins: must be 0 (never baselined). */
  readonly mirrorDecoyFp: number
  readonly mirrorDecoyCounterexamples: readonly CellResult[]
  readonly deathMap: readonly DeathMapRow[]
  readonly byTransform: readonly CountRow[]
  readonly byFamily: readonly CountRow[]
  readonly byReason: readonly CountRow[]
  readonly baseline: {
    readonly regressions: readonly string[]
    readonly healed: readonly string[]
    readonly unbaselined: readonly string[]
    readonly lost: readonly string[]
  }
  readonly cells: readonly CellResult[]
}

function stats(cells: readonly CellResult[]): SurvivalStats {
  const tp = cells.filter(c => c.side === 'tp')
  const fp = cells.filter(c => c.side === 'fp')
  const survived = tp.filter(c => c.confirmed).length
  return {
    tpEvaluated: tp.length,
    tpSurvived: survived,
    tpSurvivalRate: tp.length === 0 ? 1 : Math.round((survived / tp.length) * 10_000) / 10_000,
    fpEvaluated: fp.length,
    mirrorDecoyFp: fp.filter(c => c.confirmed).length,
  }
}

function countBy(cells: readonly CellResult[], key: (c: CellResult) => string): CountRow[] {
  const rows = new Map<string, { drops: number; evaluated: number }>()
  for (const c of cells) {
    const row = rows.get(key(c)) ?? { drops: 0, evaluated: 0 }
    row.evaluated++
    if (!c.confirmed) row.drops++
    rows.set(key(c), row)
  }
  return [...rows]
    .map(([k, r]) => ({ key: k, ...r }))
    .filter(r => r.drops > 0)
    .sort((a, b) => b.drops - a.drops || (a.key < b.key ? -1 : 1))
}

/** Folds a fuzz run + baseline diff into the report (combo keys `a+b` rank as their own death-map rows). */
export function buildReport(run: FuzzRun, diff: BaselineDiff): TpInvarianceReport {
  const tp = run.cells.filter(c => c.side === 'tp')
  const drops = tp.filter(c => !c.confirmed)
  const triples = new Map<string, DeathMapRow>()
  for (const d of drops) {
    const k = `${d.transformKey}\u0000${d.family}\u0000${d.reason}`
    const prev = triples.get(k)
    triples.set(k, {
      transformKey: d.transformKey,
      oracleFamily: d.family,
      rejectReason: d.reason,
      count: (prev?.count ?? 0) + 1,
    })
  }
  const deathMap = [...triples.values()].sort(
    (a, b) =>
      b.count - a.count ||
      (a.transformKey < b.transformKey
        ? -1
        : a.transformKey > b.transformKey
          ? 1
          : a.oracleFamily < b.oracleFamily
            ? -1
            : 1),
  )
  const counterexamples = run.cells.filter(c => c.side === 'fp' && c.confirmed)
  const single = stats(run.cells.filter(c => c.kind === 'single'))
  const combo = stats(run.cells.filter(c => c.kind === 'combo'))
  const stack = stats(run.cells.filter(c => c.kind === 'stack'))
  const noise = stats(run.cells.filter(c => c.kind === 'noise'))
  return {
    schema: 'kovo.tp-invariance-report/v1',
    fixtures: run.fixtures,
    identityMisses: run.identityMisses,
    unreadable: run.unreadable,
    fpIdentityMisses: run.identityMisses.filter(m => m.side === 'fp' && m.confirmed).length,
    transforms: run.transforms,
    comboPairs: run.comboPairs,
    stacks: run.stacks,
    inapplicablePairs: run.inapplicablePairs,
    single,
    combo,
    stack,
    noise,
    mirrorDecoyFp: counterexamples.length,
    mirrorDecoyCounterexamples: counterexamples,
    deathMap,
    byTransform: countBy(tp, c => c.transformKey),
    byFamily: countBy(tp, c => c.family),
    byReason: countBy(tp, c => c.reason),
    baseline: {
      regressions: diff.regressions.map(c => c.cell),
      healed: diff.healed.map(c => c.cell),
      unbaselined: diff.unbaselined.map(c => c.cell),
      lost: diff.lost,
    },
    cells: run.cells,
  }
}

const pct = (r: number): string => `${(r * 100).toFixed(1)}%`
const esc = (s: string): string => s.replaceAll('|', '\\|')

function table(head: readonly string[], rows: readonly (readonly (string | number)[])[]): string {
  const line = (cols: readonly (string | number)[]): string =>
    `| ${cols.map(c => esc(String(c))).join(' | ')} |`
  return [line(head), line(head.map(() => '---')), ...rows.map(line)].join('\n')
}

/** Markdown FN Death-Map (top-`topN` transform x family x reason rows + per-axis rollups). */
export function renderDeathMap(r: TpInvarianceReport, topN: number): string {
  const s = (label: string, x: SurvivalStats): string =>
    `| ${label} | ${x.tpEvaluated} | ${x.tpSurvived} | ${pct(x.tpSurvivalRate)} | ${x.fpEvaluated} | ${x.mirrorDecoyFp} |`
  return [
    '# TP-Invariance FN Death-Map',
    '',
    `Fixtures: ${r.fixtures.tp} TP + ${r.fixtures.fp} mirror decoys (identity misses: ${r.identityMisses.length}, ` +
      `confirming clean twins: ${r.fpIdentityMisses}); ` +
      `${r.transforms} single transforms, ${r.comboPairs} pairwise combos (${r.inapplicablePairs.length} inapplicable), ` +
      `${r.stacks} empirical stacks. ` +
      `**mirrorDecoyFp = ${r.mirrorDecoyFp}**`,
    '',
    '| Mode | TP evaluated | TP survived | Survival | Decoys evaluated | mirrorDecoyFp |',
    '| --- | --- | --- | --- | --- | --- |',
    s('single', r.single),
    s('combo', r.combo),
    s('stack', r.stack),
    s('noise', r.noise),
    '',
    `## Top-${topN} FN Death-Map (transform x oracle family x reject reason)`,
    '',
    table(
      ['#', 'transformId', 'oracleFamily', 'rejectReason', 'count'],
      r.deathMap
        .slice(0, topN)
        .map((d, i) => [i + 1, d.transformKey, d.oracleFamily, d.rejectReason, d.count]),
    ),
    '',
    '## Drops by transform',
    '',
    table(
      ['transformId', 'drops', 'evaluated'],
      r.byTransform.slice(0, 40).map(x => [x.key, x.drops, x.evaluated]),
    ),
    '',
    '## Drops by oracle family',
    '',
    table(
      ['oracleFamily', 'drops', 'evaluated'],
      r.byFamily.map(x => [x.key, x.drops, x.evaluated]),
    ),
    '',
    '## Drops by reject reason',
    '',
    table(
      ['rejectReason', 'drops'],
      r.byReason.slice(0, 25).map(x => [x.key, x.drops]),
    ),
    '',
    `Baseline: ${r.baseline.regressions.length} regression(s), ${r.baseline.healed.length} healed, ` +
      `${r.baseline.unbaselined.length} unbaselined FN cell(s), ${r.baseline.lost.length} lost with their fixture.`,
    '',
  ].join('\n')
}
