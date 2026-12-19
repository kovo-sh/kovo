/**
 * Merge-gate PASS suites receipt (C11). A green sharded merge gate records the exact fast suites it ran on its tip
 * tree as a `suites` TreeVerificationReceipt: the same row format, file and writer (`recordTreeAttestation`) as a
 * PRE_ENQUEUE_CHECK pass. A later gate of the identical (tip tree, base tree, gate fingerprint, toolchain) can then
 * reuse it through the exact-tree path, and a bisect / re-gate tip that merges it can reuse it through delta reuse,
 * instead of re-running every suite.
 *
 * Recorded ONLY for a verified PASS (`ok`) whose suites are provably known: the selection the sharded gate itself
 * ran (`TipPlans.shardedSuites`: a full or scoped lane, not a residual). A FAIL, an unavailable / aborted run, a
 * single-node gate (its own lane decision, its file list unknown here) or any write error records nothing.
 */
import type { ShardedSuites } from './merge-tip-plan.mts'
import { recordTreeAttestation, short, type TreeGit } from './pre-enqueue-tree-attestation.mts'

type Env = Record<string, string | undefined>
export type PassReceipt =
  | { readonly kind: 'recorded'; readonly file: string; readonly line: string }
  | { readonly kind: 'skipped'; readonly line: string }

/** Record the suites receipt of one merge gate outcome (never throws; `line` is its gate-log telemetry). */
export function recordMergeGatePassReceipt(
  input: {
    readonly git: TreeGit
    readonly repo: string
    readonly baseSha: string
    readonly tipSha: string
    readonly label: string
    readonly branches: readonly string[]
    readonly outcome: { readonly ok: boolean }
    readonly suites: ShardedSuites | null
  },
  env: Env,
  now: number = Date.now(),
): PassReceipt {
  const at = `tip=${short(input.tipSha)} base=${short(input.baseSha)}`
  const skip = (reason: string): PassReceipt => ({
    kind: 'skipped',
    line: `GATE_PASS_RECEIPT_SKIPPED ${at} reason=${reason}`,
  })
  if (!input.outcome.ok) return skip('not_a_pass')
  if (!input.suites) return skip('suites_not_provably_known')
  const { lane, files } = input.suites
  try {
    const r = recordTreeAttestation(
      {
        git: input.git,
        repoRoot: input.repo,
        baseSha: input.baseSha,
        mergedSha: input.tipSha,
        branch: input.branches.join('+') || input.label,
        headSha: input.tipSha,
        selection: `${lane}: merge gate PASS ${input.label}`,
        ran: files,
        checks: ['tsc', 'static'],
      },
      { env, now },
    )
    if (!r.recorded) return skip(r.reason)
    const tree = short(r.receipt.mergedTreeSha)
    return {
      kind: 'recorded',
      file: r.file,
      line: `GATE_PASS_RECEIPT ${at} tree=${tree} lane=${lane} ran=${files.length}`,
    }
  } catch (err) {
    return skip(
      `write_failed:${String((err as Error).message ?? err)
        .split('\n')[0]!
        .replace(/\s+/g, '_')}`,
    )
  }
}
