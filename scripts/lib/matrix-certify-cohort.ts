/**
 * Certified-cohort completeness gate for `benchmark-agentic-matrix --certify`.
 *
 * A certifying matrix is a statement about the WHOLE planned cohort (every app x seed x mode cell). If any planned
 * cell is missing from the results (lost) or failed/inert, the surviving cells are a biased subset, so the run must
 * fail closed: the matrix artifact and every ledger row are stamped non-certifying and the CLI exits non-zero,
 * naming the exact missing / failed / invalid cell labels. A cell whose effective config was not observed
 * (`effectiveConfigObserved: false`: the ledger writes it INVALID) is no certified evidence either, so it refuses too.
 */

export interface CohortCell {
  readonly label: string
}

export interface CohortCellResult {
  readonly label: string
  readonly ok: boolean
  readonly cellState?: string
  /** False: the cell's effective config was never observed (its ledger row is INVALID). */
  readonly effectiveConfigObserved?: boolean
}

export type CertifyCohortStamp =
  | {
      readonly kind: 'not_requested'
      readonly certifying: false
      readonly nonCertifyingReason: string | null
    }
  | { readonly kind: 'complete'; readonly certifying: true; readonly nonCertifyingReason: null }
  | {
      readonly kind: 'incomplete'
      readonly certifying: false
      readonly nonCertifyingReason: string
      readonly missingCells: readonly string[]
      readonly failedCells: readonly string[]
      readonly invalidCells: readonly string[]
    }

/** Decide whether a `--certify` matrix may stamp its cohort certifying; any lost, failed or invalid cell refuses. */
export function stampCertifyCohort(input: {
  readonly certifyRequested: boolean
  readonly nonCertifyingReason: string | null
  readonly expected: readonly CohortCell[]
  readonly results: readonly CohortCellResult[]
}): CertifyCohortStamp {
  if (!input.certifyRequested) {
    return {
      kind: 'not_requested',
      certifying: false,
      nonCertifyingReason: input.nonCertifyingReason,
    }
  }
  const byLabel = new Map<string, CohortCellResult[]>()
  for (const result of input.results)
    byLabel.set(result.label, [...(byLabel.get(result.label) ?? []), result])
  const missingCells: string[] = []
  const failedCells: string[] = []
  const invalidCells: string[] = []
  for (const cell of input.expected) {
    const got = byLabel.get(cell.label) ?? []
    if (got.length === 0) missingCells.push(cell.label)
    else if (got.length > 1 || got.some(r => !r.ok || r.cellState === 'failed_inert'))
      failedCells.push(cell.label)
    else if (got.some(r => r.effectiveConfigObserved === false)) invalidCells.push(cell.label)
  }
  const expectedLabels = new Set(input.expected.map(cell => cell.label))
  for (const label of byLabel.keys()) if (!expectedLabels.has(label)) failedCells.push(label)
  if (missingCells.length === 0 && failedCells.length === 0 && invalidCells.length === 0) {
    return { kind: 'complete', certifying: true, nonCertifyingReason: null }
  }
  missingCells.sort()
  failedCells.sort()
  invalidCells.sort()
  const parts = [
    ...(missingCells.length > 0 ? [`missing=${missingCells.join(',')}`] : []),
    ...(failedCells.length > 0 ? [`failed=${failedCells.join(',')}`] : []),
    ...(invalidCells.length > 0 ? [`invalid=${invalidCells.join(',')}`] : []),
  ]
  return {
    kind: 'incomplete',
    certifying: false,
    nonCertifyingReason: `incomplete-certify-cohort (${parts.join('; ')})`,
    missingCells,
    failedCells,
    invalidCells,
  }
}
