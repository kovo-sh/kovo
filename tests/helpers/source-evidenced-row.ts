/**
 * A Tier 3 row as an older build stored it. The review that wrote `source_evidenced_findings` is retired and production only
 * reads and dismisses its rows, so the tests of those paths insert one with plain SQL, under the table's own constraints.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type {
  StoredSourceEvidencedFinding,
  StoredSourceEvidenceWireWitness,
  StoredSourceSpan,
} from '../../src/server/storage/repos/source-evidenced-findings.ts'
import type { Store } from '../../src/server/store.ts'

const COMMIT = 'c'.repeat(40)
const SPAN: StoredSourceSpan = {
  spanId: 'span-t3',
  path: 'src/routes/webhooks.ts',
  startLine: 42,
  endLine: 68,
  commitSha: COMMIT,
  fileSha256: 'f'.repeat(64),
  spanSha256: 'e'.repeat(64),
}

interface SourceEvidencedRowSeed {
  readonly sourceLeadRef: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly vulnerabilityCase: string
  /** `<METHOD> <pathTemplate>` unless the row names another. */
  readonly operationKey?: string
  readonly vulnClass?: string
  /** A row with a witness is a `kernel_reject_unreviewed` one; without, a `board_lead` unless `intakeSource` says. */
  readonly wireWitness?: Omit<StoredSourceEvidenceWireWitness, 'leadId'>
  readonly intakeSource?: StoredSourceEvidencedFinding['intakeSource']
}

/** Inserts one open row and returns it as the store reads it back. */
export function insertSourceEvidencedRow(
  store: Store,
  runId: string,
  seed: SourceEvidencedRowSeed,
): StoredSourceEvidencedFinding {
  const id = randomUUID()
  const witness = seed.wireWitness
  const now = Date.now()
  store.client
    .prepare(
      `INSERT INTO source_evidenced_findings (id, run_id, intake_source, source_lead_ref, kis_snapshot_id, admit_class,
         reject_code, origin, method, path_template, operation_key, vuln_class, label, vulnerability_case,
         steelman_defense, guard_check_trace, missing_runtime_proof_reason, cited_spans_json, intake_commit_sha,
         packet_sha256, reviewer_model, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SOURCE_EVIDENCED_DEFECT', ?,
         'A gateway could verify the signature upstream.', 'src/routes/webhooks.ts:42-68 (restriction)',
         'No HTTP exchange was recorded for this claim.', ?, ?, ?, 'test-model', ?, ?)`,
    )
    .run(
      id,
      runId,
      seed.intakeSource ?? (witness ? 'kernel_reject_unreviewed' : 'board_lead'),
      seed.sourceLeadRef,
      witness?.kisSnapshotId ?? null,
      witness?.admitClass ?? null,
      witness?.rejectCode ?? null,
      seed.origin,
      seed.method,
      seed.pathTemplate,
      seed.operationKey ?? `${seed.method} ${seed.pathTemplate}`,
      seed.vulnClass ?? 'authz',
      seed.vulnerabilityCase,
      JSON.stringify([SPAN]),
      COMMIT,
      'b'.repeat(64),
      now,
      now,
    )
  const row = store.listSourceEvidencedFindingsForRun(runId).find(f => f.id === id)
  assert.ok(row, 'the inserted row reads back')
  return row
}
