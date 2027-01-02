/**
 * Portable ProofReceipt export — single-hop finding record pieces: redacted receipt/verification,
 * transcript slices + reproducer steps, verified replay-spec summary, and the curl command hint.
 */
import { summarizeVerifiedReplaySpec } from '../../../replay-spec.ts'
import {
  portableCoverageSummary,
  type PortableCoverageSummary,
} from '../../../shared/coverage-summary.ts'
import type { FindingCodec } from '../../core/dedup/finding-codec.ts'
import type { ProofReceipt } from '../../core/receipts/receipt-schemas.ts'
import type { NamedSecret } from '../../redact.ts'
import { latestRunCoverageSummary } from '../../storage/repos/run-coverage-reads.ts'
import type { ReplayProofReceiptRow, brokerExchanges } from '../../storage/schema.ts'
import type { StoreDb } from '../../storage/store-session.ts'
import { scrubText, scrubTranscriptSlice } from './receipt-export-common.ts'
import type {
  PortableReceiptRecord,
  PortableReproducerStep,
  PortableTranscriptSlice,
} from './receipt-export-types.ts'

export function buildVerifiedReplaySpecExport(
  specRow:
    | {
        spec: unknown
        proofKind?: string | null
        proofScriptSha256?: string | null
      }
    | undefined,
  receipt: ProofReceipt | null,
): PortableReceiptRecord['verifiedReplaySpec'] {
  if (!specRow) return undefined
  const summary = summarizeVerifiedReplaySpec(specRow.spec, {
    proofKind: specRow.proofKind,
    proofScriptSha256: specRow.proofScriptSha256,
  })
  return { ...summary, ...(receipt?.vulnClass ? { vulnClass: receipt.vulnClass } : {}) }
}

/**
 * C39-W0-E: the run's latest persisted `coverageSummary` for the portable bundle — counts only; the open-frontier
 * snapshot (engine payloads for `--resume-run`) never leaves the workspace. `undefined` for legacy reports and for
 * a persisted summary that fails its integrity invariants (never signed).
 */
export function buildReceiptExportCoverageSummary(
  db: StoreDb,
  runId: string,
): PortableCoverageSummary | undefined {
  const read = latestRunCoverageSummary(db, runId)
  return read.kind === 'valid' ? portableCoverageSummary(read.summary) : undefined
}

/** Redact a persisted single-hop `ProofReceipt` for portable export. */
export function scrubPersistedProofReceipt(
  persistedReceipt: ReplayProofReceiptRow,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): ProofReceipt {
  return {
    vulnClass: persistedReceipt.receipt.vulnClass,
    target: {
      origin: persistedReceipt.receipt.target.origin,
      ...(persistedReceipt.receipt.target.method
        ? { method: persistedReceipt.receipt.target.method }
        : {}),
      ...(persistedReceipt.receipt.target.pathAndQuery
        ? { pathAndQuery: scrubText(persistedReceipt.receipt.target.pathAndQuery, secrets, zdr) }
        : {}),
      ...(persistedReceipt.receipt.target.param
        ? { param: persistedReceipt.receipt.target.param }
        : {}),
    },
    exchangeIds: [...persistedReceipt.receipt.exchangeIds],
    oobEventIds: [...persistedReceipt.receipt.oobEventIds],
    browserTraceIds: [...persistedReceipt.receipt.browserTraceIds],
    claimedDelta: scrubText(persistedReceipt.receipt.claimedDelta, secrets, zdr),
    ...(persistedReceipt.receipt.oracleEvents
      ? { oracleEvents: [...persistedReceipt.receipt.oracleEvents] }
      : {}),
    ...(persistedReceipt.receipt.resourceTenant
      ? { resourceTenant: persistedReceipt.receipt.resourceTenant }
      : {}),
    ...(persistedReceipt.receipt.expectControlDenied !== undefined
      ? { expectControlDenied: persistedReceipt.receipt.expectControlDenied }
      : {}),
  }
}

/** What Kovo observed; `null` when the stored text is only a copy of the claim. Compares raw text, before redaction. */
function observedTextOf({ receipt, verification }: ReplayProofReceiptRow): string | null {
  return verification.observed === receipt.claimedDelta ? null : verification.observed
}

/** Redacted verification summary: the persisted receipt verdict, or a legacy unreceipted fallback. */
export function buildReceiptExportVerification(
  persistedReceipt: ReplayProofReceiptRow | undefined,
  f: Pick<
    ReturnType<typeof FindingCodec.fromRow>,
    'category' | 'verification' | 'reason' | 'check'
  >,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): PortableReceiptRecord['verification'] {
  const observedText = persistedReceipt
    ? observedTextOf(persistedReceipt)
    : (f.check?.observed ?? null)
  const observed = observedText === null ? null : scrubText(observedText, secrets, zdr)
  return persistedReceipt
    ? {
        confirmed: persistedReceipt.verification.confirmed,
        vulnClass: persistedReceipt.verification.vulnClass,
        rule: persistedReceipt.verification.rule,
        reason: scrubText(persistedReceipt.verification.reason, secrets, zdr),
        observed,
        expected: scrubText(persistedReceipt.verification.expected, secrets, zdr),
      }
    : {
        confirmed: false,
        vulnClass: f.category || 'unknown',
        rule: 'legacy_unreceipted',
        reason: scrubText(f.verification ?? f.reason, secrets, zdr),
        observed,
        expected: scrubText(f.check?.expected ?? 'denied or safe control behavior', secrets, zdr),
      }
}

/** Redacted transcript slices and reproducer steps for a finding's cited broker exchanges. */
export function buildFindingTranscript(
  rawExchangeIds: readonly string[],
  exchangesById: ReadonlyMap<string, typeof brokerExchanges.$inferSelect>,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): { transcriptSlices: PortableTranscriptSlice[]; reproSteps: PortableReproducerStep[] } {
  const transcriptSlices: PortableTranscriptSlice[] = []
  const reproSteps: PortableReproducerStep[] = []
  for (const exId of new Set(rawExchangeIds)) {
    const ex = exchangesById.get(exId)
    if (!ex) continue
    const slice = scrubTranscriptSlice(ex, secrets, zdr)
    transcriptSlices.push(slice)
    reproSteps.push({
      method: slice.method,
      origin: slice.origin,
      pathAndQuery: slice.pathAndQuery,
      personaHandle: slice.personaHandle,
      headers: slice.reqHeaders,
      observedStatus: slice.status,
    })
  }
  return { transcriptSlices, reproSteps }
}
