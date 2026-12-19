/**
 * Certified-cohort completeness gate for `benchmark-agentic-matrix --certify`.
 *
 * A certifying matrix is a statement about the WHOLE planned cohort (every app x seed x mode cell). If any planned
 * cell is missing from the results (lost) or failed/inert, the surviving cells are a biased subset, so the run must
 * fail closed: the matrix artifact and every ledger row are stamped non-certifying and the CLI exits non-zero,
 * naming the exact missing / failed cell labels.
 */

export interface CohortCell {
  readonly label: string
}

export interface CohortCellResult {
  readonly label: string
  readonly ok: boolean
  readonly cellState?: string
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
    }

/** Decide whether a `--certify` matrix may stamp its cohort certifying; any lost or failed planned cell refuses. */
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
  for (const cell of input.expected) {
    const got = byLabel.get(cell.label) ?? []
    if (got.length === 0) missingCells.push(cell.label)
    else if (got.length > 1 || got.some(r => !r.ok || r.cellState === 'failed_inert'))
      failedCells.push(cell.label)
  }
  const expectedLabels = new Set(input.expected.map(cell => cell.label))
  for (const label of byLabel.keys()) if (!expectedLabels.has(label)) failedCells.push(label)
  if (missingCells.length === 0 && failedCells.length === 0) {
    return { kind: 'complete', certifying: true, nonCertifyingReason: null }
  }
  missingCells.sort()
  failedCells.sort()
  const parts = [
    ...(missingCells.length > 0 ? [`missing=${missingCells.join(',')}`] : []),
    ...(failedCells.length > 0 ? [`failed=${failedCells.join(',')}`] : []),
  ]
  return {
    kind: 'incomplete',
    certifying: false,
    nonCertifyingReason: `incomplete-certify-cohort (${parts.join('; ')})`,
    missingCells,
    failedCells,
  }
}
