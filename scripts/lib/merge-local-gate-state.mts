/** Whether merge-batch may run a merge gate on this host at all (merge-batch-default-gate.mts, its red settlement, sizing). */
import { hostPackagesMissing } from './link-worktree-deps.mts'
import type { LocalGate } from './merge-batch-solo-fanout.mts'
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'

const LOCAL_NODE_DISABLED = 'local node disabled'

/**
 * Why no merge gate may run on this host, or null: post-job-remote-offload `isLocalNodeDisabled` (the one registry
 * reader) parks `local`, or `repo` has no node_modules (the worker gate could only fail there, and blame the branch; a
 * custom gate command needs none). An unreadable / malformed registry fails closed (reported on stderr).
 */
export function localGateRefusal(repo: string): string | null {
  try {
    if (isLocalNodeDisabled()) return LOCAL_NODE_DISABLED
    return !process.env.KOVO_MERGE_BATCH_GATE_CMD && hostPackagesMissing(repo)
      ? 'node_modules missing on this host'
      : null
  } catch (err) {
    const msg = String((err as Error)?.message ?? err).split('\n')[0]
    process.stderr.write(
      `merge-batch: compute-pool registry unreadable (${msg}); no local gate (fail closed)\n`,
    )
    return LOCAL_NODE_DISABLED
  }
}

/** Whether a merge gate of `repo` may run on this host (`localGateRefusal`). */
export const localGateState = (repo: string): LocalGate =>
  localGateRefusal(repo) === null ? 'enabled' : 'disabled'
