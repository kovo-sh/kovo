/**
 * A settled Tier 3 verdict as an older run stored it. The review that minted these is retired, so no production code builds
 * one: this constructs the store's own input type directly, for the tests of reading, exporting and dismissing such rows.
 */
import type {
  SourceEvidencedFindingRecord,
  StoredSourceEvidenceWireWitness,
} from '../../src/server/storage/repos/source-evidenced-findings.ts'
import type { SourceEvidenceIntake } from '../../src/shared/brands.ts'

export function mintSourceEvidence(
  intake: SourceEvidenceIntake<StoredSourceEvidenceWireWitness>,
  vulnerabilityCase: string,
  over: Partial<Pick<SourceEvidencedFindingRecord, 'steelmanDefense' | 'citedSpans'>> = {},
): SourceEvidencedFindingRecord {
  const commitSha = 'c'.repeat(40)
  return Object.freeze({
    ...intake,
    tier: 'source_evidenced',
    wireProven: false,
    runtimeConfirmed: false,
    countsTowardConfirmed: false,
    ciExitPolicy: 0,
    label: 'SOURCE_EVIDENCED_DEFECT',
    vulnClass: 'authz',
    vulnerabilityCase,
    steelmanDefense: 'A gateway could verify the signature upstream.',
    guardCheckTrace: 'src/routes/webhooks.ts:42-68 (restriction)',
    missingRuntimeProofReason: 'No HTTP exchange was recorded for this claim.',
    intakeCommitSha: commitSha,
    packetSha256: 'b'.repeat(64),
    citedSpans: [
      {
        spanId: 'span-t3',
        path: 'src/routes/webhooks.ts',
        startLine: 42,
        endLine: 68,
        commitSha,
        fileSha256: 'f'.repeat(64),
        spanSha256: 'e'.repeat(64),
      },
    ],
    ...over,
  }) as SourceEvidencedFindingRecord
}
