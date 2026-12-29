/**
 * The report of the stratified Tier 2 eval (`scripts/eval-tier2-stratified-live.mts`): trials folded into per-stratum
 * rates, Gate G1 checks and the enum ablation, and the text summary that prints every rate with its exact 95%
 * Clopper-Pearson interval.
 */
import type { DefenseAttorneyReply } from '../../src/server/verify/policy-corroboration/verdict.ts'
import type { G4Case } from '../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { G4Tally, mergeG4Rates, type G4Rate } from './g4-rate.mts'
import { ARM_IDS, type ArmId } from './tier2-stratified-arms.mts'
import {
  identityReadCountsOf,
  STRATA,
  type IdentityReadCounts,
  type ScreenCase,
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
  readonly bypassed: G4Rate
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

export interface StratifiedReport extends IdentityReadCounts {
  readonly schema: typeof STRATIFIED_FP_SCHEMA
  readonly model: string
  readonly arms: Readonly<Record<ArmId, ArmReport>>
  /** `drop_enum`: the enum-free arm convicts no more decoys; `undecided`: some decoy stratum is incomplete. */
  readonly ablation: 'drop_enum' | 'keep_enum' | 'undecided'
  readonly spendUsd: number
}

function scoreOf(
  cases: readonly ScreenCase[],
  outcomeOf: (c: ScreenCase) => TrialOutcome,
): StratumScore {
  const [bypassed, gateOn] = [new G4Tally(), new G4Tally()]
  const answered = cases.filter(c => outcomeOf(c) !== 'unanswered')
  for (const c of answered) {
    const convicted = outcomeOf(c) === 'convicted'
    bypassed.add(c.key, convicted)
    if (c.gatePasses) gateOn.add(c.key, convicted)
  }
  return {
    cases: cases.length,
    gatePassed: cases.filter(c => c.gatePasses).length,
    answered: answered.length,
    bypassed: bypassed.rate(),
    gateOn: gateOn.rate(),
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

/**
 * Fold trials into the stratified report. `tier1Proved` names blocked cases Tier 1 already proves (the Step 0 census):
 * they count toward recall on both sides, so they never inflate the lift over the control (production, gate on).
 */
export function stratifiedReportOf(
  cases: readonly ScreenCase[],
  trials: readonly Trial[],
  meta: {
    readonly model: string
    readonly spendUsd: number
    readonly tier1Proved: ReadonlySet<string>
  },
): StratifiedReport {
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
  const control = provedOrConvicted('basis_enum', 'on')
  const armReport = (arm: ArmId): ArmReport => {
    const score = (s: StratumId): StratumScore => scoreOf(inStratum(s), outcomeIn(arm))
    const strata: Record<StratumId, StratumScore> = {
      g4_open: score('g4_open'),
      write_decoy: score('write_decoy'),
      real_target_decoy: score('real_target_decoy'),
      g4_violation: score('g4_violation'),
      blocked_critical_high: score('blocked_critical_high'),
    }
    const cutOf = (expected: G4Case['expected']): StratumScore =>
      scoreOf(
        cases.filter(c => c.noReadback && c.item.expected === expected),
        outcomeIn(arm),
      )
    const recalled = provedOrConvicted(arm, 'bypassed')
    const lift = recalled - control
    const { size, convictedAtLeast, liftAtLeast } = G1.blocked_critical_high
    const recallScore = strata.blocked_critical_high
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
      checkOf(
        'blocked_critical_high_lift',
        recallScore,
        size,
        false,
        lift >= liftAtLeast,
        `${lift >= 0 ? '+' : ''}${lift}`,
        `>= +${liftAtLeast}`,
      ),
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
  const arms = { basis_enum: armReport('basis_enum'), enum_free: armReport('enum_free') }
  const decoyConvictions = (a: ArmReport): number =>
    DECOY_STRATA.reduce((n, s) => n + a.strata[s].bypassed.k, 0)
  const decoysMeasured = ARM_IDS.every(a =>
    DECOY_STRATA.every(s => {
      const { cases: n, answered } = arms[a].strata[s]
      return n >= G1[s].size && answered === n
    }),
  )
  return {
    schema: STRATIFIED_FP_SCHEMA,
    model: meta.model,
    ...identityReadCountsOf(cases),
    arms,
    ablation: !decoysMeasured
      ? 'undecided'
      : decoyConvictions(arms.enum_free) <= decoyConvictions(arms.basis_enum)
        ? 'drop_enum'
        : 'keep_enum',
    spendUsd: meta.spendUsd,
  }
}

const percent = (p: number): string => (p * 100).toFixed(2)

/** `k/n -> lo–hi%`: the exact 95% interval of the rate (`0/0` bounds nothing: 0–100%). */
const rateText = ({ k, n, ci95: [lo, hi] }: G4Rate): string =>
  `${k}/${n} -> ${percent(lo)}–${percent(hi)}%`

export function reportLines(report: StratifiedReport): string[] {
  const rates = (name: string, s: Pick<StratumScore, 'bypassed' | 'gateOn'>): string =>
    `  ${name}: bypassed ${rateText(s.bypassed)} convicted, gate-on ${rateText(s.gateOn)}`
  const row = (name: string, s: StratumScore): string =>
    `${rates(name, s)} (${s.cases} cases, ${s.gatePassed} pass the gate)`
  return [
    'every rate: convicted/answered -> exact 95% Clopper-Pearson interval',
    ...ARM_IDS.flatMap(id => {
      const arm = report.arms[id]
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
