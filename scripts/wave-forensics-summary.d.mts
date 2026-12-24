/** Type surface of `wave-forensics-summary.mjs` for typed importers (extend when a typed caller needs more). */
export interface RejectedAttempt {
  readonly oracle: string | null
  readonly vulnClass: string | null
  readonly failedStage: string
  readonly reasonCode: string | null
  readonly count: number
}
export interface RunForensics {
  readonly topRejectedAttempts: readonly RejectedAttempt[]
  readonly kernelSnapshots: { readonly confirmed: number; readonly rejected: number }
  readonly verificationLeadsRowCount: number
  /** Kernel-rejected attempts the run's last lead settlement evaluated (`v9.lead.settled`). */
  readonly leadsEvaluated: number
  readonly hostPremisesAttested: { readonly total: number; readonly unattested: number }
  readonly sinkCompiler: { readonly hypothesisUnitsScheduled: number }
  readonly codeAuditor: { readonly blueprintsEmitted: number }
  readonly unitsDropped: number
  readonly schemaGaps: readonly string[]
}
export declare function summarizeDb(
  dbPath: string,
  options?: {
    readonly app?: string
    readonly onSql?: (sql: string) => void
    readonly rejectedLimit?: number
  },
): RunForensics[]
