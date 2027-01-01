/**
 * One recorded Kernel-Input Snapshot (KIS) re-judged by THIS worktree's kernel: the closed answer every offline replay
 * reads ({@link KisCapsuleEvaluation}). `kis-replay-core.mts` streams whole corpora through it, and the Proof-GT cassette
 * replay (`proof-gt-cassette.mts`) one cassette at a time. Kept apart from the corpus reader so a forked cassette replay
 * loads the kernel and nothing else. Pure: no I/O.
 */
import {
  type KernelInputSnapshotV1,
  type KisReadFailure,
  type KisReadResult,
  type KisStorageFormat,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  kernelJudgmentOf,
  type NonCodecCustody,
} from '../../src/server/verify/replay/kis-host-gap-capsule.ts'
import { assertNever } from '../../src/shared/run-status.ts'

/** One recorded row; `runId` is `null` for a cassette or a line too malformed to name its run. */
export interface KisSnapshotRowId {
  readonly source: string
  readonly runId: string | null
  readonly id: string
}

export type KernelVerdictSummary =
  | { readonly kind: 'confirmed' }
  /** `reason`: the kernel's own text beside its code. */
  | { readonly kind: 'rejected'; readonly rejectCode: string; readonly reason: string }

export type KisIntegrityReason =
  | KisReadFailure
  /** The row's own columns, or its capsule's outcome and verdict, contradict each other. */
  | 'row_columns_mismatch'
  /** A JSONL record that is no `kovo.kis-replay-row/v1` row and no valid cassette. */
  | 'malformed_row'
  /** A second JSONL record of one row: counting it twice would inflate the clean-twin denominator. */
  | 'duplicate_row'

/** A row whose capsule read back whole. */
interface ReadRow {
  readonly rowId: KisSnapshotRowId
  readonly snapshot: KernelInputSnapshotV1
  readonly storage: KisStorageFormat
}

export type KisCapsuleEvaluation =
  | (ReadRow & {
      readonly kind: 'evaluated'
      readonly before: KernelVerdictSummary
      readonly after: KernelVerdictSummary
    })
  | (ReadRow & {
      /** No kernel input exists by design: the host refused the round, or a kernel without a capsule codec judged it. */
      readonly kind: 'non_kernel_custody'
      readonly custody: Exclude<NonCodecCustody, 'kernel_capsule_lost'>
    })
  /** A kernel judged the round, but the store kept no capsule of it. */
  | (ReadRow & { readonly kind: 'capsule_lost' })
  | (ReadRow & { readonly kind: 'unsupported_oracle' })
  | {
      readonly kind: 'integrity_rejected'
      readonly rowId: KisSnapshotRowId
      readonly reason: KisIntegrityReason
    }

/** The replayed tree's own kernel threw on a readable capsule: a verdict on that tree, not on the corpus. */
export class KisKernelThrew extends Error {
  override name = 'KisKernelThrew'
  readonly rowId: KisSnapshotRowId
  constructor(rowId: KisSnapshotRowId, cause: unknown) {
    super(`${rowId.source}: kernel threw replaying ${rowId.id}: ${errorText(cause)}`, { cause })
    this.rowId = rowId
  }
}

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const summaryOf = (
  v: {
    readonly confirmed: boolean
    readonly rejectedBy: string | null
    readonly reasonCode: string | null
    readonly reason: string
  },
  recordedCode: string | null,
): KernelVerdictSummary =>
  v.confirmed
    ? { kind: 'confirmed' }
    : {
        kind: 'rejected',
        rejectCode: v.rejectedBy ?? v.reasonCode ?? recordedCode ?? 'unknown',
        reason: v.reason,
      }

/** The `oracle` / `outcome` a row states beside its capsule; a cassette states none. */
export type RowColumns =
  | { readonly kind: 'recorded'; readonly oracle: unknown; readonly outcome: unknown }
  | { readonly kind: 'none' }

function columnsAgree(s: KernelInputSnapshotV1, columns: RowColumns): boolean {
  if (s.outcome !== (s.verdict.confirmed ? 'confirmed' : 'rejected')) return false
  return columns.kind === 'none' || (columns.oracle === s.oracle && columns.outcome === s.outcome)
}

/** Re-judge one read row against this worktree's kernel; throws only {@link KisKernelThrew}. */
export function evaluateRow(
  rowId: KisSnapshotRowId,
  read: KisReadResult,
  columns: RowColumns,
): KisCapsuleEvaluation {
  if (!read.ok) return { kind: 'integrity_rejected', rowId, reason: read.reason }
  const { snapshot, storage } = read
  const row: ReadRow = { rowId, snapshot, storage }
  if (!columnsAgree(snapshot, columns))
    return { kind: 'integrity_rejected', rowId, reason: 'row_columns_mismatch' }
  const judgment = kernelJudgmentOf(snapshot)
  switch (judgment) {
    case 'unjudged_host_gap':
      return { kind: 'non_kernel_custody', ...row, custody: 'host_gap' }
    case 'judged_direct':
      return { kind: 'non_kernel_custody', ...row, custody: 'kernel_direct' }
    case 'judged_capsule_lost':
      return { kind: 'capsule_lost', ...row }
    case 'judged_replayable':
      break
    default:
      return assertNever(judgment, 'KernelJudgment')
  }
  let after: ReturnType<typeof evaluateSnapshot>
  try {
    after = evaluateSnapshot(snapshot)
  } catch (err) {
    throw new KisKernelThrew(rowId, err)
  }
  if (after === null) return { kind: 'unsupported_oracle', ...row }
  return {
    kind: 'evaluated',
    ...row,
    before: summaryOf(snapshot.verdict, snapshot.reasonCode),
    after: summaryOf(after, null),
  }
}
