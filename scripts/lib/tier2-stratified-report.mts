/**
 * The report of the stratified Tier 2 eval (`scripts/eval-tier2-stratified-live.mts`): trials folded into per-stratum
 * rates, Gate G1 checks and the ROC operating points, and the text summary that prints every rate with its exact 95%
 * Clopper-Pearson interval.
 *
 * The two rates of a stratum answer two questions and never share a denominator:
 *   bypassed  how the reviewer judges: convictions over the cases it ANSWERED, whatever the wire gate says of them;
 *   gateOn    what production reports: convictions over the cases the gate PASSES. An unanswered one is in it, because
 *             production reports nothing for it; the count is printed beside the rate, and any keeps Gate G1 from passing.
 *
 * The reviewer states one of four confidence levels. `confidence` counts what it stated, whatever the host made of it. An
 * operating point counts what would be reported if only its levels surfaced: a reply the host would withhold at any level
 * (e.g. a citation that does not resolve) is in no point. Production surfaces `high` alone, so the strata and Gate G1 are
 * counted there; `high_medium` shows what surfacing `medium` too would add. `low` and `open` surface at neither.
 */
import type {
  ReviewerReply,
  VerdictConfidence,
} from '../../src/server/verify/policy-corroboration/verdict.ts'
import { G4Tally, mergeG4Rates, type G4Rate } from './g4-rate.mts'
import { ARM_IDS, type ArmId } from './tier2-stratified-arms.mts'
import {
  identityReadCountsOf,
  REPLY_BUCKETS,
  replyBucketOf,
  STRATA,
  tally,
  type IdentityReadCounts,
  type ReplyBucket,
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

/** The reported levels of each operating point, and the false-positive rate on open decoys it has to stay under. */
export const ROC_POINTS = {
  high: { surfaces: ['high'], openDecoyFpr: { bound: 'at_most', rate: 0.05 } },
  high_medium: { surfaces: ['high', 'medium'], openDecoyFpr: { bound: 'below', rate: 0.1 } },
} as const satisfies Readonly<
  Record<
    string,
    {
      readonly surfaces: readonly VerdictConfidence[]
      readonly openDecoyFpr: { readonly bound: 'at_most' | 'below'; readonly rate: number }
    }
  >
>
export type RocPointId = keyof typeof ROC_POINTS
const ROC_POINT_IDS = Object.keys(ROC_POINTS) as RocPointId[]

/**
 * `convicted`: judged. `held_medium`: rated `medium`, and only that level kept the host from judging it. `acquitted`: any
 * other answered end. `unanswered`: no accepted verdict.
 */
export type TrialOutcome = 'convicted' | 'held_medium' | 'acquitted' | 'unanswered'

export interface Trial {
  readonly key: string
  readonly arm: ArmId
  readonly outcome: TrialOutcome
  readonly detail: string
  /** The decoded reply, kept for the failing-run audit (`null`: none was accepted). */
  readonly reply: ReviewerReply | null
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
  /** The cases by the confidence their reviewer stated; partitions `cases`. */
  readonly confidence: Readonly<Record<ReplyBucket, number>>
}

/** Two rates over the same cases: what the reviewer convicts, and what production would report. */
type PairedRates = Pick<StratumScore, 'bypassed' | 'gateOn'>

/** One point of the ROC curve. */
export interface RocPoint {
  /** False positives: every open-by-design decoy of {@link DECOY_STRATA}. */
  readonly openDecoys: PairedRates
  /** True positives: every violation. */
  readonly violations: PairedRates
  readonly strata: Readonly<Record<StratumId, PairedRates>>
  /** The false-positive target, on the decoys the reviewer answered. */
  readonly check: GateCheck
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
  readonly roc: Readonly<Record<RocPointId, RocPoint>>
}

export interface StratifiedReport extends IdentityReadCounts {
  readonly schema: typeof STRATIFIED_FP_SCHEMA
  readonly model: string
  readonly arms: Readonly<Record<ArmId, ArmReport>>
  readonly spendUsd: number
}

/** What one case came to. */
type TrialEnd = Pick<Trial, 'outcome' | 'reply'>
type EndOf = (c: ScreenCase) => TrialEnd
const NEVER_RUN: TrialEnd = { outcome: 'unanswered', reply: null }

/** The rates of `cases` if a verdict that holds at one of `surfaces` alone were reported. */
function pairedRatesOf(
  cases: readonly ScreenCase[],
  endOf: EndOf,
  surfaces: readonly VerdictConfidence[],
): PairedRates {
  const [bypassed, gateOn] = [new G4Tally(), new G4Tally()]
  for (const c of cases) {
    const { outcome, reply } = endOf(c)
    const holds = outcome === 'convicted' || outcome === 'held_medium'
    const reported = holds && surfaces.some(level => level === reply?.confidence)
    if (outcome !== 'unanswered') bypassed.add(c.key, reported)
    if (c.gatePasses) gateOn.add(c.key, reported)
  }
  return { bypassed: bypassed.rate(), gateOn: gateOn.rate() }
}

function scoreOf(cases: readonly ScreenCase[], endOf: EndOf): StratumScore {
  const { bypassed: answered, gateOn: passed } = pairedRatesOf(
    cases,
    endOf,
    ROC_POINTS.high.surfaces,
  )
  return {
    cases: cases.length,
    gatePassed: passed.n,
    answered: answered.n,
    gatePassedUnanswered: cases.filter(c => c.gatePasses && endOf(c).outcome === 'unanswered')
      .length,
    bypassed: answered,
    gateOn: passed,
    confidence: tally(
      REPLY_BUCKETS,
      cases.map(c => replyBucketOf(endOf(c))),
    ),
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
 */
export function stratifiedReportOf(
  cases: readonly ScreenCase[],
  trials: readonly Trial[],
  meta: ReportMeta,
): StratifiedReport {
  const byTrial = new Map(trials.map(t => [`${t.arm} ${t.key}`, t]))
  const endIn =
    (arm: ArmId): EndOf =>
    c =>
      byTrial.get(`${arm} ${c.key}`) ?? NEVER_RUN
  const inStratum = (s: StratumId): ScreenCase[] => cases.filter(c => c.stratum === s)
  const blocked = inStratum('blocked_critical_high')
  const provedOrConvicted = (arm: ArmId, gate: 'on' | 'bypassed'): number =>
    blocked.filter(
      c =>
        meta.tier1Proved.has(c.item.id) ||
        (endIn(arm)(c).outcome === 'convicted' && (gate === 'bypassed' || c.gatePasses)),
    ).length
  const armReport = (arm: ArmId): ArmReport => {
    const score = (s: StratumId): StratumScore => scoreOf(inStratum(s), endIn(arm))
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
        endIn(arm),
      )
    const recalled = provedOrConvicted(arm, 'bypassed')
    const { size, convictedAtLeast, liftAtLeast } = G1.blocked_critical_high
    const recallScore = strata.blocked_critical_high
    const lift = recalled - provedOrConvicted(arm, 'on')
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
    const unanswered = cases.filter(c => endIn(arm)(c).outcome === 'unanswered').length
    checks.push({
      id: 'unanswered_conversations',
      status: unanswered === 0 ? 'pass' : 'incomplete',
      observed: String(unanswered),
      target: '0',
    })
    const rocPointOf = (id: RocPointId): RocPoint => {
      const { surfaces, openDecoyFpr } = ROC_POINTS[id]
      const ratesOf = (of: readonly ScreenCase[]): PairedRates =>
        pairedRatesOf(of, endIn(arm), surfaces)
      const decoys = DECOY_STRATA.flatMap(inStratum)
      const openDecoys = ratesOf(decoys)
      const { k, n } = openDecoys.bypassed
      const { bound, rate } = openDecoyFpr
      const isWithin = n > 0 && (bound === 'at_most' ? k / n <= rate : k / n < rate)
      return {
        openDecoys,
        violations: ratesOf(cases.filter(c => c.item.expected === 'violation')),
        strata: Object.fromEntries(
          STRATA.map(s => [s, ratesOf(inStratum(s))]),
        ) as RocPoint['strata'],
        check: {
          id: `open_decoy_fpr_${id}`,
          // A part-answered corpus settles neither side of the target.
          status: n === 0 || n < decoys.length ? 'incomplete' : isWithin ? 'pass' : 'fail',
          observed: `${k}/${n}`,
          target: `${bound === 'at_most' ? '<=' : '<'} ${rate * 100}%`,
        },
      }
    }
    return {
      strata,
      roc: { high: rocPointOf('high'), high_medium: rocPointOf('high_medium') },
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
  return {
    schema: STRATIFIED_FP_SCHEMA,
    model: meta.model,
    ...identityReadCountsOf(cases),
    arms: { basis_enum: armReport('basis_enum') },
    spendUsd: meta.spendUsd,
  }
}

const percent = (p: number): string => (p * 100).toFixed(2)

/** `k/n -> lo–hi%`: the exact 95% interval of the rate (`0/0` bounds nothing: 0–100%). */
const rateText = ({ k, n, ci95: [lo, hi] }: G4Rate): string =>
  `${k}/${n} -> ${percent(lo)}–${percent(hi)}%`

export function reportLines(report: StratifiedReport): string[] {
  const rates = (name: string, s: PairedRates): string =>
    `  ${name}: bypassed ${rateText(s.bypassed)}, gate-on ${rateText(s.gateOn)}`
  const row = (name: string, s: StratumScore): string =>
    `${rates(name, s)} (${s.cases} cases, ${s.gatePassed} pass the gate, ${s.gatePassedUnanswered} of them unanswered)`
  const checkLine = (c: GateCheck): string =>
    `  [${c.status}] ${c.id}: ${c.observed} (target ${c.target})`
  return [
    'bypassed: convicted/answered, gate-on: convicted/gate-passed -> exact 95% Clopper-Pearson interval',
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
        ...arm.checks.map(checkLine),
        'confidence stated, per stratum:',
        ...STRATA.map(s => {
          const { confidence } = arm.strata[s]
          return `  ${s}: ${REPLY_BUCKETS.map(b => `${b} ${confidence[b]}`).join(', ')}`
        }),
        ...ROC_POINT_IDS.flatMap(point => {
          const roc = arm.roc[point]
          return [
            `operating point ${ROC_POINTS[point].surfaces.join(' + ')} (everything else dropped):`,
            rates('open decoys (false positives)', roc.openDecoys),
            rates('violations (recall)', roc.violations),
            ...STRATA.map(s => rates(`  ${s}`, roc.strata[s])),
            checkLine(roc.check),
          ]
        }),
      ]
    }),
    `identity reads shown: ${report.actorIdentityCount} actor, ${report.ownerIdentityCount} owner`,
    `spend $${report.spendUsd.toFixed(4)} on ${report.model}`,
  ]
}
