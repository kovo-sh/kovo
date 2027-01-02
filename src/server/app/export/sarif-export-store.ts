/**
 * Store readers feeding `exportReportSarif`: hydrate report findings with persisted proof /
 * triage metadata, and project patch proposals + coverage entries into SARIF inputs.
 */
import { eq } from 'drizzle-orm'
import type { CodeLocation, Finding } from '../../../domain.ts'
import { resolveSavedReportTriage, type OperatorTriageOverlay } from '../../../findings-view.ts'
import { FindingCodec } from '../../core/dedup/finding-codec.ts'
import { findings as findingsTable, replaySpecs } from '../../storage/schema.ts'
import type { Store } from '../../store.ts'
import { decodeStoredCompositeProof } from './receipt-export-retest.ts'
import type {
  SarifCodeLocation,
  SarifCoverageInput,
  SarifFindingInput,
  SarifPatchInput,
} from './sarif-export-types.ts'

const sarifCodeLocation = ({
  repo,
  file,
  startLine,
  endLine,
  label,
}: CodeLocation): SarifCodeLocation => ({
  repo,
  file,
  startLine,
  endLine,
  ...(label !== undefined ? { label } : {}),
})

export function hydrateFindingsForSarif(
  storage: Store,
  runId: string,
  baseFindings: readonly Finding[],
  specRows: ReadonlyArray<typeof replaySpecs.$inferSelect>,
): SarifFindingInput[] {
  const rowsById = new Map(
    storage.db
      .select()
      .from(findingsTable)
      .where(eq(findingsTable.runId, runId))
      .all()
      .map(row => [row.id, row]),
  )
  const specsById = new Map(specRows.map(s => [s.id, s]))
  const specsByFindingId = new Map(specRows.map(s => [s.findingId, s]))
  return baseFindings.map(f => {
    const row = rowsById.get(f.id)
    const decoded = row ? FindingCodec.fromRow(row) : undefined
    const specRow =
      ((f.replaySpecId ?? row?.replaySpecId)
        ? specsById.get((f.replaySpecId ?? row?.replaySpecId)!)
        : undefined) ?? specsByFindingId.get(f.id)
    const rawProof = specRow?.proofReceipt as Record<string, unknown> | null | undefined
    const hasCompositeReceipt = decodeStoredCompositeProof(rawProof).kind === 'decoded'
    const hasReceipt = Boolean(rawProof && 'receipt' in rawProof && rawProof.receipt)
    const hasOobBacking = Boolean(
      hasReceipt && (specRow?.proofReceipt?.receipt?.oobEventIds?.length ?? 0) > 0,
    )
    const replaySpecKind =
      specRow?.spec && typeof specRow.spec === 'object'
        ? String((specRow.spec as { kind?: unknown }).kind ?? '')
        : null
    const securityPolicyDisclaimer = f.securityPolicyDisclaimer ?? decoded?.securityPolicyDisclaimer
    const verificationTier = f.verificationTier ?? row?.verificationTier
    return {
      ...f,
      ...(securityPolicyDisclaimer ? { securityPolicyDisclaimer } : {}),
      ...(verificationTier ? { verificationTier } : {}),
      verificationStatus: decoded?.verificationStatus ?? row?.verificationClass ?? null,
      provenance: decoded?.provenance ?? row?.provenance ?? null,
      sourceOrigins: row?.sourceOrigins ?? null,
      assetId: row?.assetId ?? null,
      operatorTriage:
        resolveSavedReportTriage<OperatorTriageOverlay>(
          (f as { operatorTriage?: OperatorTriageOverlay | null }).operatorTriage,
          decoded?.operatorTriage,
        ) ?? null,
      hasReceipt,
      hasCompositeReceipt,
      hasOobBacking,
      replaySpecKind,
      fingerprintHash: f.fingerprintHash ?? row?.fingerprintHash ?? null,
      supersededByFindingId: f.supersededByFindingId ?? row?.supersededByFindingId ?? null,
      counterevidence: f.counterevidence ?? row?.counterevidence ?? null,
      confidenceRationale: f.confidenceRationale ?? row?.confidenceRationale ?? null,
      severityChangeConditions: f.severityChangeConditions ?? row?.severityChangeConditions ?? null,
      codeLocations: (f.codeLocations ?? row?.codeLocations)?.map(sarifCodeLocation) ?? null,
      method: specRow?.proofReceipt?.receipt?.target?.method ?? null,
      param: specRow?.proofReceipt?.receipt?.target?.param ?? null,
    }
  })
}

export function readPatchProposalsFromStore(storage: Store, runId: string): SarifPatchInput[] {
  return storage.listPatchProposals(runId).map(row => ({
    id: row.id,
    findingId: row.findingId,
    repo: row.repo,
    status: row.status,
    callerCompatibility: row.callerCompatibility,
    diff: row.diff,
    codeLocations: row.codeLocations.map(sarifCodeLocation),
    reviewNotes: row.reviewNotes,
    dynamicRetestVerdict: row.dynamicRetestVerdict,
  }))
}

export function readCoverageEntriesFromStore(
  storage: Store,
  runId: string,
  goalRevision: number,
): SarifCoverageInput[] {
  return storage.listCoverageEntries(runId, goalRevision).map(row => ({
    origin: row.origin,
    category: row.category,
    status: row.status,
    summary: row.summary,
    enforcingControl: row.enforcingControl,
    proofGapReason: row.proofGapReason,
    linkedFindingId: row.linkedFindingId,
  }))
}
