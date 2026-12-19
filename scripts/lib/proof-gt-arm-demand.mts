/**
 * C105 M7 informational `armDemandCoverage` for the `$0` Proof-GT replay (`scripts/proof-gt-replay.mts`).
 *
 * Every replayed cassette's DECLARED oracle is resolved through the production auto-armer plan resolver
 * (`resolveAutoArmerPlan`: canonical route -> generated registry arm + the `oracleModeContractsOf` anonymous-control
 * gate), so the report shows which host settlement arm each finding / clean twin would be dispatched to and whether
 * that kernel consumes a host anonymous control. Telemetry only: it never gates (the hard gate stays
 * `fpP0 === 0 && explicitlyRejectedTwins === decoysChecked`) and never reads raw capsule bodies.
 */
import { resolveAutoArmerPlan } from '../../src/server/verify/coding-prove/auto-armer/plan.ts'
import type { ArmerDispatchKey } from '../../src/server/verify/coding-prove/auto-armer/types.ts'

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
