/**
 * C105 M7 informational `armDemandCoverage` for the `$0` Proof-GT replay (`scripts/proof-gt-replay.mts`).
 *
 * Every replayed cassette's DECLARED oracle is resolved through the production auto-armer plan resolver
 * (`resolveAutoArmerPlan`: canonical route -> generated registry arm + the `oracleModeContractsOf` anonymous-control
 * gate), so the report shows which host settlement arm each finding / clean twin would be dispatched to and whether
 * that kernel consumes a host anonymous control. Telemetry only: it never gates (the hard gate stays
 * `fpP0 === 0 && explicitlyRejectedTwins === decoysChecked`) and never reads raw capsule bodies.
 *
 * `auditSubbuckets` is the same kind of telemetry for `--autopsy-subbuckets`: it folds the per-capsule autopsies
 * (`proof-gt-autopsy.mts`) of the findings the pair accounting did not credit.
 */
import {
  resolveAutoArmerPlan,
  type ArmerDispatchKey,
} from '../../src/server/verify/coding-prove/choreography/arm-plan.ts'
import type { SubbucketAutopsy } from './proof-gt-autopsy.mts'

/** The replay row fields the audit reads. */
export interface ArmDemandCase {
  readonly oracleId: string
  readonly isDecoy: boolean
  readonly confirmed: boolean
}

/** Per-arm demand: how many findings / twins dispatch to the arm and how the findings settled offline. */
export interface ArmDemandBucket {
  findings: number
  confirmedFindings: number
  rejectedFindings: number
  decoys: number
  /** Cases (findings + twins) whose kernel consumes a host anonymous control (`+anon` mode contract). */
  anonControlArmed: number
}

export interface ArmDemandCoverage {
  /** Always true: the audit is telemetry and never a gate. */
  readonly informational: true
  /** Per dispatch key (settlement arm, or `unrouted`), sorted by key. */
  readonly arms: Readonly<Record<string, ArmDemandBucket>>
  /** Declared oracles with no canonical route (each settles on the terminal / v8 fallback), sorted, de-duplicated. */
  readonly unroutedOracles: readonly string[]
  /** The resolver's own counters (`coding_prove.auto_armer.*`), summed across the replayed cases. */
  readonly planCounters: Readonly<Record<string, number>>
}

const emptyBucket = (): ArmDemandBucket => ({
  findings: 0,
  confirmedFindings: 0,
  rejectedFindings: 0,
  decoys: 0,
  anonControlArmed: 0,
})

/** Resolve every case's arm plan and aggregate the informational demand coverage. */
export function auditSnapshotArmDemands(cases: readonly ArmDemandCase[]): ArmDemandCoverage {
  const counters: Record<string, number> = {}
  const onCounter = (name: string, delta = 1): void => {
    counters[name] = (counters[name] ?? 0) + delta
  }
  const arms = new Map<ArmerDispatchKey, ArmDemandBucket>()
  const unrouted = new Set<string>()
  for (const c of cases) {
    const plan = resolveAutoArmerPlan({ oracle: c.oracleId }, onCounter)
    const key: ArmerDispatchKey = plan.kind === 'resolved' ? plan.route.settlement : 'unrouted'
    if (plan.kind === 'unrouted') unrouted.add(plan.oracle)
    const b = arms.get(key) ?? emptyBucket()
    arms.set(key, b)
    if (plan.anonControl.kind === 'armed') b.anonControlArmed++
    if (c.isDecoy) {
      b.decoys++
      continue
    }
    b.findings++
    if (c.confirmed) b.confirmedFindings++
    else b.rejectedFindings++
  }
  const sorted = <V,>(m: Iterable<[string, V]>): Record<string, V> =>
    Object.fromEntries([...m].sort((a, b) => a[0].localeCompare(b[0])))
  return {
    informational: true,
    arms: sorted(arms),
    unroutedOracles: [...unrouted].sort(),
    planCounters: sorted(Object.entries(counters)),
  }
}

/** One-line text rendering (`arm=findings/twins` per arm, then `unrouted=` oracle names). */
export function renderArmDemandLine(coverage: ArmDemandCoverage): string {
  const arms = Object.entries(coverage.arms)
    .map(([arm, b]) => `${arm}=${b.findings}/${b.decoys}`)
    .join(' ')
  const unrouted = coverage.unroutedOracles.length > 0 ? coverage.unroutedOracles.join(',') : '-'
  return `armDemand (informational, findings/twins): ${arms || '-'} unroutedOracles=${unrouted}`
}

/** One replayed case beside its capsule autopsy (`null`: a decoy). */
export interface SubbucketCase {
  readonly caseId: string
  readonly isDecoy: boolean
  readonly confirmed: boolean
  readonly rejectReason: string | null
  readonly kernelOracle: string
  readonly autopsy: SubbucketAutopsy | null
}

export interface UnprovableFinding extends SubbucketAutopsy {
  readonly caseId: string
  readonly kernelOracle: string
  /** `null`: the kernel confirmed it, but no clean twin earns it credit. */
  readonly rejectReason: string | null
}

type StateTally = Readonly<Record<string, number>>

export interface SubbucketReport {
  /** Always true: the autopsy is telemetry and never a gate. */
  readonly informational: true
  /** Every finding not provable at 0 FP, in replay order. */
  readonly unprovable: readonly UnprovableFinding[]
  /** Unprovable findings per state of each dimension (each tally sums to `unprovable.length`). */
  readonly tallies: Readonly<Record<SubbucketDimension, StateTally>>
  /** The findings provable at 0 FP, and how many of them rest on a static (off-wire) role premise. */
  readonly credited: {
    readonly findings: number
    readonly staticPremise: number
    readonly premises: StateTally
  }
}

const DIMENSIONS = [
  'planted_row_custody',
  'db_create_span',
  'bracket_span',
  'witnessCanaries',
  'prg',
  'policyPremise',
  'rbac',
] as const satisfies readonly (keyof SubbucketAutopsy)[]
type SubbucketDimension = (typeof DIMENSIONS)[number]

/** One dimension's state with its closed detail: `sealed`, `refused:<codes>`, `bound:<arm>`, `static:<kind>`. */
function stateLabel(d: SubbucketAutopsy[SubbucketDimension]): string {
  if ('codes' in d && d.state === 'refused')
    return `refused:${[...new Set(d.codes)].sort().join('+')}`
  if ('detail' in d) return `refused:${d.detail}`
  if ('arm' in d) return `bound:${d.arm}`
  if ('kind' in d) return `${d.state}:${d.kind}`
  if ('arms' in d)
    return d.arms.siblingDenialPairs > 0 ? 'sibling_denial_on_wire' : 'no_sibling_denial'
  return d.state
}

function tally(labels: readonly string[]): StateTally {
  const out: Record<string, number> = {}
  for (const l of labels) out[l] = (out[l] ?? 0) + 1
  return Object.fromEntries(
    Object.entries(out).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
  )
}

/** Fold the autopsies: `credited[i]` is `pairAccounting`'s credit of `cases[i]` (the one provable-at-0-FP authority). */
export function auditSubbuckets(
  cases: readonly SubbucketCase[],
  credited: readonly boolean[],
): SubbucketReport {
  const unprovable: UnprovableFinding[] = []
  const creditedPremises: SubbucketAutopsy['policyPremise'][] = []
  cases.forEach((c, i) => {
    if (c.isDecoy) return
    if (c.autopsy === null) throw new Error(`${c.caseId}: finding replayed without its autopsy`)
    if (credited[i] === true) creditedPremises.push(c.autopsy.policyPremise)
    else
      unprovable.push({
        caseId: c.caseId,
        kernelOracle: c.kernelOracle,
        rejectReason: c.rejectReason,
        ...c.autopsy,
      })
  })
  return {
    informational: true,
    unprovable,
    tallies: Object.fromEntries(
      DIMENSIONS.map(d => [d, tally(unprovable.map(u => stateLabel(u[d])))]),
    ) as Record<SubbucketDimension, StateTally>,
    credited: {
      findings: creditedPremises.length,
      staticPremise: creditedPremises.filter(p => p.state === 'static').length,
      premises: tally(creditedPremises.map(stateLabel)),
    },
  }
}

const armText = (arms: object): string =>
  Object.entries(arms)
    .map(([k, v]) => `${k}:${Number(v)}`)
    .join(',')

/** Text rendering: the credited line, one tally line per dimension, then one line per unprovable finding. */
export function renderSubbucketLines(r: SubbucketReport): string[] {
  const { credited: c } = r
  return [
    `autopsy (informational): unprovable=${r.unprovable.length} credited=${c.findings} ` +
      `creditedStaticPremise=${c.staticPremise}`,
    ...DIMENSIONS.map(
      d =>
        `autopsy ${d}: ${
          Object.entries(r.tallies[d])
            .map(([k, n]) => `${k}=${n}`)
            .join(' ') || '-'
        }`,
    ),
    ...r.unprovable.map(
      u =>
        `AUTOPSY ${u.caseId} oracle=${u.kernelOracle} reject=${u.rejectReason ?? 'confirmed_uncredited'} ` +
        DIMENSIONS.map(d => `${d}=${stateLabel(u[d])}`).join(' ') +
        (u.witnessCanaries.state === 'present' ? ` witnessCount=${u.witnessCanaries.count}` : '') +
        (u.rbac.state === 'rbac' ? ` arms=${armText(u.rbac.arms)}` : ''),
    ),
  ]
}
