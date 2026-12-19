/**
 * Merge-gate PASS suites receipt (C11). A green merge gate (sharded, solo or unsharded) records the exact fast suites
 * it ran on its tip tree as a `suites` TreeVerificationReceipt: the same row format, file and writer (`recordTreeAttestation`) as a
 * PRE_ENQUEUE_CHECK pass. A later gate of the identical (tip tree, base tree, gate fingerprint, toolchain) can then
 * reuse it through the exact-tree path, and a bisect / re-gate tip that merges it can reuse it through delta reuse,
 * instead of re-running every suite.
 *
 * Recorded ONLY for a verified PASS (`ok`) whose suites are provably known: the tip plan's selection
 * (`TipPlans.shardedSuites`: a full or scoped lane, not a residual) the sharded gate shipped, or for a solo /
 * unsharded default gate only a `full`-lane plan (the whole runnable inventory its worker-gate.sh runs). A FAIL, an
 * unavailable / aborted run, a solo scoped lane, an unplanned selection or any write error records nothing.
 */
import type { ShardedSuites } from './merge-tip-plan.mts'
import { recordTreeAttestation, short, type TreeGit } from './pre-enqueue-tree-attestation.mts'

type Env = Record<string, string | undefined>
export type PassReceipt =
  | { readonly kind: 'recorded'; readonly file: string; readonly line: string }
  | { readonly kind: 'skipped'; readonly line: string }

/**
 * The suites a PASS receipt may name: the sharded gate's planned selection on any lane (it shipped exactly those
 * files), a single-node gate's only on the `full` lane (the whole inventory its own worker-gate.sh runs).
 */
export function receiptSuites(
  ran: 'sharded' | 'single_node',
  planned: ShardedSuites | null,
): ShardedSuites | null {
  switch (ran) {
    case 'sharded':
      return planned
    case 'single_node':
      return planned?.lane === 'full' ? planned : null
  }
}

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
