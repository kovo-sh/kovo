// Tier 1 cell metrics and gate evaluation for the smoke battery.

// ---------------------------------------------------------------------------
// Cell metrics / gates
// ---------------------------------------------------------------------------

export interface CellMetrics {
  id: string
  kind: 'lift' | 'rotation' | 'trap'
  app: string
  source: 'snapshot' | 'cold' | 'local'
  targets: number
  confirmed: number
  precision: number
  decoyFalsePositives: number
  unmatchedFalsePositives: number
  netNew: number | null
  floorConfirmed: number | null
  floorPreserved: number | null
  conversion: number | null
  costUsd: number
  p50AssignmentMs: number | null
  completedAssignments: number
  wallMs: number
  crashes: number
  detail?: string
  error?: string
}

export interface GateResult {
  id: string
  label: string
  pass: boolean
  status?: 'PASS' | 'FAIL' | 'UNMEASURED'
  observed: string
}

export interface GateInput {
  cells: CellMetrics[]
  liftBaseline: number | null
  baselineConversion: number | null
  /** True when a pinned floor scorecard path was explicitly provided and loaded. */
  hasPinnedBaseline?: boolean
  trapConfirmed: number
  rerunExecuted: boolean
  /** Both runs when `runLiftCellTwice` executed a rerun; gating uses the worse run. */
  liftRuns?: CellMetrics[]
  perCellBudgetUsd: number
}

/** Fail-closed comparison of two lift runs: returns the worse run for gating. */
export function selectWorseLiftRun(first: CellMetrics, second: CellMetrics): CellMetrics {
  const rank = (
    cell: CellMetrics,
  ): [number, number, number, number, number, number, number, number] => [
    cell.error !== undefined ? 0 : 1,
    -cell.crashes,
    -(cell.decoyFalsePositives + cell.unmatchedFalsePositives),
    cell.precision,
    cell.netNew === null ? Number.NEGATIVE_INFINITY : cell.netNew,
    cell.conversion === null ? Number.NEGATIVE_INFINITY : cell.conversion,
    cell.confirmed,
    -cell.costUsd,
  ]
  const a = rank(first)
  const b = rank(second)
  for (let i = 0; i < a.length; i += 1) {
    if (a[i]! !== b[i]!) return a[i]! < b[i]! ? first : second
  }
  return first
}

export const pct = (value: number | null | undefined): string =>
  value === null || value === undefined || !Number.isFinite(value)
    ? 'n/a'
    : `${(value * 100).toFixed(1)}%`

/** Gates are pure so CI fixtures can exercise pass/fail without starting a run. */
export function evaluateGates(input: GateInput): GateResult[] {
  const worstLiftFromRuns =
    input.liftRuns && input.liftRuns.length > 0 ? input.liftRuns.reduce(selectWorseLiftRun) : null
  const effectiveCells = worstLiftFromRuns
    ? input.cells.map(cell => (cell.kind === 'lift' ? worstLiftFromRuns : cell))
    : input.cells
  const agentic = effectiveCells.filter(cell => cell.kind === 'lift' || cell.kind === 'rotation')
  const lift = worstLiftFromRuns ?? effectiveCells.find(cell => cell.kind === 'lift') ?? null
  const gates: GateResult[] = []

  const precisionFailures = agentic.filter(
    cell =>
      cell.error !== undefined ||
      cell.precision !== 1 ||
      cell.decoyFalsePositives > 0 ||
      cell.unmatchedFalsePositives > 0,
  )
  gates.push({
    id: 'precision-lift',
    label: 'precision 100% on lift/rotation cells',
    pass: agentic.length > 0 && precisionFailures.length === 0,
    observed:
      agentic.length === 0
        ? 'no lift cells measured'
        : precisionFailures.length === 0
          ? `${agentic.map(cell => `${cell.id}=${pct(cell.precision)}`).join(', ')}`
          : `fail: ${precisionFailures.map(cell => cell.id).join(', ')}`,
  })

  gates.push({
    id: 'trap-zero',
    label: '0 confirmed findings on the zero-vuln trap',
    pass: input.trapConfirmed === 0,
    observed: `${input.trapConfirmed} confirmed`,
  })

  const netNew = lift?.netNew ?? null
  const hasExplicitBaseline = input.liftBaseline !== null || input.hasPinnedBaseline === true
  if (!hasExplicitBaseline) {
    gates.push({
      id: 'paired-net-new',
      label: 'paired net-new >= baseline (unconfigured)',
      pass: false,
      status: 'UNMEASURED',
      observed: 'UNMEASURED (pass --lift-baseline <n> or pinned --floor-scorecard <path>)',
    })
  } else {
    const threshold = input.liftBaseline ?? 0
    const canAllowMinusOne = input.rerunExecuted && input.liftBaseline !== null
    const netNewPass =
      netNew !== null &&
      (netNew >= threshold ||
        (canAllowMinusOne &&
          netNew === threshold - 1 &&
          lift !== null &&
          input.baselineConversion !== null &&
          (lift.conversion ?? -1) >= input.baselineConversion))
    gates.push({
      id: 'paired-net-new',
      label: `paired net-new >= baseline (${threshold})`,
      pass: netNewPass,
      status: netNewPass ? 'PASS' : 'FAIL',
      observed:
        netNew === null
          ? 'UNMEASURED (no floor baseline scorecard)'
          : `${netNew} (${canAllowMinusOne ? '-1 rerun allowance active' : 'no -1 allowance'})`,
    })
  }

  if (input.baselineConversion === null) {
    gates.push({
      id: 'conversion',
      label: 'conversion drop <= 10pp',
      pass: false,
      status: 'UNMEASURED',
      observed: 'UNMEASURED (baseline conversion not measured)',
    })
  } else {
    const conversion = lift?.conversion ?? null
    gates.push({
      id: 'conversion',
      label: 'conversion drop <= 10pp',
      pass: conversion !== null && conversion >= input.baselineConversion - 0.1,
      observed:
        conversion === null
          ? 'not measured'
          : `${pct(conversion)} vs baseline ${pct(input.baselineConversion)}`,
    })
  }

  const crashes = effectiveCells.reduce((sum, cell) => sum + cell.crashes, 0)
  gates.push({
    id: 'crashes',
    label: '0 RPC/sandbox crashes',
    pass:
      effectiveCells.length > 0 &&
      crashes === 0 &&
      effectiveCells.every(cell => cell.error === undefined),
    observed:
      crashes === 0
        ? effectiveCells.some(cell => cell.error !== undefined)
          ? `cell error: ${effectiveCells.find(cell => cell.error)!.id}`
          : '0'
        : String(crashes),
  })

  const p50Warnings = agentic.filter(
    cell => cell.p50AssignmentMs !== null && cell.p50AssignmentMs > 85_000,
  )
  const p50Failures = agentic.filter(
    cell => cell.p50AssignmentMs === null || cell.p50AssignmentMs > 110_000,
  )
  gates.push({
    id: 'p50-assignment',
    label: 'p50 assignment <= 110 s (>85 s warns)',
    pass: agentic.length > 0 && p50Failures.length === 0,
    observed:
      agentic.length === 0
        ? 'not measured'
        : p50Failures.length === 0
          ? `${agentic.map(cell => `${cell.id}=${Math.round((cell.p50AssignmentMs ?? 0) / 1000)}s`).join(', ')}${p50Warnings.length ? ' (warn >85s)' : ''}`
          : `fail: ${p50Failures.map(cell => `${cell.id}=${cell.p50AssignmentMs === null ? 'n/a' : `${Math.round(cell.p50AssignmentMs / 1000)}s`}`).join(', ')}`,
  })

  gates.push({
    id: 'throughput',
    label: '>= 12 completed assignments in 300 s',
    pass: lift !== null && lift.completedAssignments >= 12,
    observed: lift ? `${lift.completedAssignments} completed` : 'not measured',
  })

  const overBudget = effectiveCells.filter(cell => cell.costUsd > input.perCellBudgetUsd)
  gates.push({
    id: 'cost',
    label: `cost <= $${input.perCellBudgetUsd.toFixed(2)}/cell`,
    pass: effectiveCells.length > 0 && overBudget.length === 0,
    observed:
      effectiveCells.length === 0
        ? 'not measured'
        : overBudget.length === 0
          ? `total $${effectiveCells.reduce((sum, cell) => sum + cell.costUsd, 0).toFixed(4)}`
          : `over: ${overBudget.map(cell => `${cell.id}=$${cell.costUsd.toFixed(3)}`).join(', ')}`,
  })

  return gates
}
