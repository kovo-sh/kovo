/** Structural evidence of a cross-file surface cohort lead (`PolicyModel.cohortLeads`). */
export interface CamCohortEvidence {
  readonly cohort: string
  readonly guardedSiblings: readonly string[]
  readonly summary: string
  readonly widerRoles?: readonly string[]
  readonly routeHint?: string
  readonly nextActionId?: string
}

/** Advisory leads (`PolicyModel.guardLevelLeads` + surface cohort leads); never kernel premises. */
export interface CamAdvisoryLead {
  readonly id: string
  readonly kind: 'guard_level' | 'privilege_lattice_amplification' | 'cohort_guard_divergence'
  readonly file: string
  readonly line: number
  readonly operationHint?: string
  readonly cohort?: CamCohortEvidence
}
