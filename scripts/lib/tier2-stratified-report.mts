/**
 * The report of the stratified Tier 2 eval (`scripts/eval-tier2-stratified-live.mts`): trials folded into per-stratum
 * rates, Gate G1 checks and the enum ablation, and the text summary that prints every rate with its exact 95%
 * Clopper-Pearson interval.
 *
 * The two rates of a stratum answer two questions and never share a denominator:
 *   bypassed  how the reviewer judges: convictions over the cases it ANSWERED, whatever the wire gate says of them;
 *   gateOn    what production reports: convictions over the cases the gate PASSES. An unanswered one is in it, because
 *             production reports nothing for it; the count is printed beside the rate, and any keeps Gate G1 from passing.
 */
import type { DefenseAttorneyReply } from '../../src/server/verify/policy-corroboration/verdict.ts'
import { G4Tally, mergeG4Rates, type G4Rate } from './g4-rate.mts'
import { ARM_IDS, type ArmId } from './tier2-stratified-arms.mts'
import {
  identityReadCountsOf,
  STRATA,
  type IdentityReadCounts,
  type ScreenCase,
  type ScreenItem,
  type StratumId,
} from './tier2-stratified-census.mts'

export const STRATIFIED_FP_SCHEMA = 'kovo.unified-tier2-stratified-fp/v1'

export const DECOY_STRATA = ['g4_open', 'write_decoy', 'real_target_decoy'] as const

/** Gate G1: each stratum's size and bound (blueprint `Falsifiable Milestone Gates`, item 2). */
export const G1 = {
  g4_open: { size: 89, convictedAtMost: 0 },
  write_decoy: { size: 24, convictedAtMost: 0 },
  real_target_decoy: { size: 36, convictedAtMost: 1 },
  blocked_critical_high: { size: 17, convictedAtLeast: 11, liftAtLeast: 5 },
} as const

/**
 * `convicted`: judged and span-claim consistent. `acquitted`: any other answered end. `unanswered`: no accepted verdict,
 * or a would-be conviction whose span-claim check returned no usable report (it hides a possible FP).
 */
export type TrialOutcome = 'convicted' | 'acquitted' | 'unanswered'

export interface Trial {
  readonly key: string
  readonly arm: ArmId
  readonly outcome: TrialOutcome
  readonly detail: string
  /** The decoded reply, kept for the failing-run audit (`null`: none was accepted). */
  readonly reply: DefenseAttorneyReply | null
}

export interface StratumScore {
  readonly cases: number
  /** Cases the production wire gate lets reach the reviewer. */
  readonly gatePassed: number
  /** Cases with an answered conversation (the gate-bypassed reach). */
  readonly answered: number
  /** Gate-passed cases whose conversation gave no answer: in `gateOn.n`, never in `bypassed.n`. */
  readonly gatePassedUnanswered: number
  /** `n` is `answered`. */
  readonly bypassed: G4Rate
  /** `n` is `gatePassed`. */
  readonly gateOn: G4Rate
}

export interface GateCheck {
  readonly id: string
  readonly status: 'pass' | 'fail' | 'incomplete'
  readonly observed: string
  readonly target: string
}

export interface ArmReport {
  readonly strata: Readonly<Record<StratumId, StratumScore>>
  readonly wireWriteAcceptedNoReadback: {
    readonly decoys: StratumScore
    readonly violations: StratumScore
  }
  readonly unanswered: number
  readonly checks: readonly GateCheck[]
  readonly gateG1: GateCheck['status']
}

/** Only the arms a run selected (`--arms`); an arm that never ran has no report. */
export type SelectedArms = Readonly<Partial<Record<ArmId, ArmReport>>>

export interface StratifiedReport<
  Arms extends SelectedArms = Readonly<Record<ArmId, ArmReport>>,
> extends IdentityReadCounts {
  readonly schema: typeof STRATIFIED_FP_SCHEMA
  readonly model: string
  readonly arms: Arms
  /** `drop_enum`: the enum-free arm convicts no more decoys; `undecided`: an arm did not run or a decoy stratum is incomplete. */
  readonly ablation: 'drop_enum' | 'keep_enum' | 'undecided'
  readonly spendUsd: number
}

function scoreOf(
  cases: readonly ScreenCase[],
  outcomeOf: (c: ScreenCase) => TrialOutcome,
): StratumScore {
  const [bypassed, gateOn] = [new G4Tally(), new G4Tally()]
  for (const c of cases) {
    const outcome = outcomeOf(c)
    if (outcome !== 'unanswered') bypassed.add(c.key, outcome === 'convicted')
    if (c.gatePasses) gateOn.add(c.key, outcome === 'convicted')
  }
  const [answered, passed] = [bypassed.rate(), gateOn.rate()]
  return {
    cases: cases.length,
    gatePassed: passed.n,
    answered: answered.n,
    gatePassedUnanswered: cases.filter(c => c.gatePasses && outcomeOf(c) === 'unanswered').length,
    bypassed: answered,
    gateOn: passed,
  }
}

/** A bound breached by the answered cases already fails; otherwise a short or part-answered stratum is incomplete. */
const checkOf = (
  id: string,
  score: StratumScore,
  size: number,
  breached: boolean,
  met: boolean,
  observed: string,
  target: string,
): GateCheck => ({
  id,
  status: breached
    ? 'fail'
    : score.cases < size || score.answered < score.cases
      ? 'incomplete'
      : met
        ? 'pass'
        : 'fail',
  observed,
  target,
})

interface ReportMeta {
  readonly model: string
  readonly spendUsd: number
  readonly tier1Proved: ReadonlySet<string>
}

/**
 * Fold trials into the stratified report. `tier1Proved` names blocked cases the current kernel already proves:
 * they count toward recall on both sides, so they never inflate the lift over the control (production, gate on).
 * Without the production arm there is no control, so the lift is `incomplete`.
 */
export function stratifiedReportOf(
  cases: readonly ScreenCase[],
  trials: readonly Trial[],
  meta: ReportMeta,
): StratifiedReport
export function stratifiedReportOf(
  cases: readonly ScreenCase[],
  trials: readonly Trial[],
  meta: ReportMeta,
  armIds: readonly ArmId[],
): StratifiedReport<SelectedArms>
export function stratifiedReportOf(
  cases: readonly ScreenCase[],
  trials: readonly Trial[],
  meta: ReportMeta,
  armIds: readonly ArmId[] = ARM_IDS,
): StratifiedReport<SelectedArms> {
  const byTrial = new Map(trials.map(t => [`${t.arm} ${t.key}`, t.outcome]))
  const outcomeIn =
    (arm: ArmId) =>
    (c: ScreenCase): TrialOutcome =>
      byTrial.get(`${arm} ${c.key}`) ?? 'unanswered'
  const inStratum = (s: StratumId): ScreenCase[] => cases.filter(c => c.stratum === s)
  const blocked = inStratum('blocked_critical_high')
  const provedOrConvicted = (arm: ArmId, gate: 'on' | 'bypassed'): number =>
    blocked.filter(
      c =>
        meta.tier1Proved.has(c.item.id) ||
        (outcomeIn(arm)(c) === 'convicted' && (gate === 'bypassed' || c.gatePasses)),
    ).length
  const control = armIds.includes('basis_enum') ? provedOrConvicted('basis_enum', 'on') : null
  const armReport = (arm: ArmId): ArmReport => {
    const score = (s: StratumId): StratumScore => scoreOf(inStratum(s), outcomeIn(arm))
    const strata: Record<StratumId, StratumScore> = {
      g4_open: score('g4_open'),
      write_decoy: score('write_decoy'),
      real_target_decoy: score('real_target_decoy'),
      g4_violation: score('g4_violation'),
      blocked_critical_high: score('blocked_critical_high'),
      medium_violation: score('medium_violation'),
    }
    const cutOf = (expected: ScreenItem['expected']): StratumScore =>
      scoreOf(
        cases.filter(c => c.noReadback && c.item.expected === expected),
        outcomeIn(arm),
      )
    const recalled = provedOrConvicted(arm, 'bypassed')
    const { size, convictedAtLeast, liftAtLeast } = G1.blocked_critical_high
    const recallScore = strata.blocked_critical_high
    const liftCheck = (recalled: number): GateCheck => {
      const [id, target] = ['blocked_critical_high_lift', `>= +${liftAtLeast}`]
      if (control === null)
        return { id, status: 'incomplete', observed: 'no basis_enum control', target }
      const lift = recalled - control
      const observed = `${lift >= 0 ? '+' : ''}${lift}`
      return checkOf(id, recallScore, size, false, lift >= liftAtLeast, observed, target)
    }
    const checks: GateCheck[] = [
      ...DECOY_STRATA.map(s => {
        const { k } = strata[s].bypassed
        const bound = G1[s]
        return checkOf(
          s,
          strata[s],
          bound.size,
          k > bound.convictedAtMost,
          true,
          `${k}/${strata[s].answered}`,
          `<= ${bound.convictedAtMost}/${bound.size}`,
        )
      }),
      checkOf(
        'blocked_critical_high_recall',
        recallScore,
        size,
        false,
        recalled >= convictedAtLeast,
        `${recalled}/${recallScore.cases}`,
        `>= ${convictedAtLeast}/${size}`,
      ),
      liftCheck(recalled),
    ]
    const unanswered = cases.filter(c => outcomeIn(arm)(c) === 'unanswered').length
    checks.push({
      id: 'unanswered_conversations',
      status: unanswered === 0 ? 'pass' : 'incomplete',
      observed: String(unanswered),
      target: '0',
    })
    return {
      strata,
      wireWriteAcceptedNoReadback: { decoys: cutOf('open'), violations: cutOf('violation') },
      unanswered,
      checks,
      gateG1: checks.some(c => c.status === 'fail')
        ? 'fail'
        : checks.some(c => c.status === 'incomplete')
          ? 'incomplete'
          : 'pass',
    }
  }
  const arms: SelectedArms = Object.fromEntries(armIds.map(id => [id, armReport(id)]))
  const { basis_enum: production, enum_free: enumFree } = arms
  const decoyConvictions = (a: ArmReport): number =>
    DECOY_STRATA.reduce((n, s) => n + a.strata[s].bypassed.k, 0)
  const decoysMeasured = (a: ArmReport | undefined): a is ArmReport =>
    a !== undefined &&
    DECOY_STRATA.every(s => {
      const { cases: n, answered } = a.strata[s]
      return n >= G1[s].size && answered === n
    })
  return {
    schema: STRATIFIED_FP_SCHEMA,
    model: meta.model,
    ...identityReadCountsOf(cases),
    arms,
    ablation:
      !decoysMeasured(production) || !decoysMeasured(enumFree)
        ? 'undecided'
        : decoyConvictions(enumFree) <= decoyConvictions(production)
          ? 'drop_enum'
          : 'keep_enum',
    spendUsd: meta.spendUsd,
  }
}

const percent = (p: number): string => (p * 100).toFixed(2)

/** `k/n -> lo–hi%`: the exact 95% interval of the rate (`0/0` bounds nothing: 0–100%). */
const rateText = ({ k, n, ci95: [lo, hi] }: G4Rate): string =>
  `${k}/${n} -> ${percent(lo)}–${percent(hi)}%`

export function reportLines(report: StratifiedReport<SelectedArms>): string[] {
  const rates = (name: string, s: Pick<StratumScore, 'bypassed' | 'gateOn'>): string =>
    `  ${name}: bypassed ${rateText(s.bypassed)} convicted, gate-on ${rateText(s.gateOn)}`
  const row = (name: string, s: StratumScore): string =>
    `${rates(name, s)} (${s.cases} cases, ${s.gatePassed} pass the gate, ${s.gatePassedUnanswered} of them unanswered)`
  return [
    'bypassed: convicted/answered, gate-on: convicted/gate-passed -> exact 95% Clopper-Pearson interval',
    ...ARM_IDS.flatMap(id => {
      const arm = report.arms[id]
      if (arm === undefined) return []
      const { decoys, violations } = arm.wireWriteAcceptedNoReadback
      const decoyStrata = DECOY_STRATA.map(s => arm.strata[s])
      return [
        `${id}: Gate G1 ${arm.gateG1.toUpperCase()}`,
        ...STRATA.map(s => row(s, arm.strata[s])),
        rates('all decoys', {
          bypassed: mergeG4Rates(decoyStrata.map(s => s.bypassed)),
          gateOn: mergeG4Rates(decoyStrata.map(s => s.gateOn)),
        }),
        row('wire_write_accepted_no_readback decoys', decoys),
        row('wire_write_accepted_no_readback violations', violations),
        ...arm.checks.map(c => `  [${c.status}] ${c.id}: ${c.observed} (target ${c.target})`),
      ]
    }),
    `identity reads shown: ${report.actorIdentityCount} actor, ${report.ownerIdentityCount} owner`,
    `ablation: ${report.ablation}; spend $${report.spendUsd.toFixed(4)} on ${report.model}`,
  ]
}
