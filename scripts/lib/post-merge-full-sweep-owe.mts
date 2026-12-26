/**
 * The landing's half of the post-merge full sweep: ledger the sweep a marked tip owes. Apart from the runner
 * (post-merge-full-sweep.mts) so a landing, and every module that imports merge-batch-landing.mts for its git env,
 * loads neither the test selector nor the TypeScript compiler.
 */
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { appendSweepRow } from './post-merge-full-sweep-ledger.mts'
import { readSweepMark } from './post-merge-full-sweep-mark.mts'

/**
 * merge-batch-landing `fastForward` / merge-stream-sweep-mark `landed` hook: a FAST_IMPACT_P0- or SCOPED_GATE-marked
 * tip ledgers its owed full sweep (a `scheduled` row) and nothing else — no runner is spawned per landing. The next
 * completed GitHub Verify run on main whose sha contains the tip settles it (ci-heal-sweep-settle.mts), as does the
 * local hourly sweep while its timer is installed (scripts/install-merge-hourly-sweep-timer.sh). An unmarked (full-gate) tip
 * owes nothing. Never throws.
 */
export function scheduleFullSweepAfterLanding(repo: string, base: string, landedSha: string): void {
  const read = readSweepMark(repo, landedSha)
  switch (read.kind) {
    case 'none':
      return
    case 'invalid':
      process.stderr.write(
        `POST_MERGE_FULL_SWEEP_UNSCHEDULED sha=${landedSha} reason=${JSON.stringify(read.detail)}\n`,
      )
      return
    case 'error': {
      // The mark could not be read: fail closed, the sweep is owed, ledgered in the ONE merge-train state dir.
      const stateDir = resolveKovoStatePath('gate')
      appendSweepRow(stateDir, landedSha, { event: 'scheduled', base })
      process.stderr.write(
        `POST_MERGE_FULL_SWEEP_SCHEDULED sha=${landedSha} state=${stateDir} runner=github-verify ` +
          `reason=mark_read_fault detail=${JSON.stringify(read.detail)}\n`,
      )
      return
    }
    case 'mark':
      // Ledgered once the tip is published (never for a rejected push): the next covering run always settles it.
      appendSweepRow(read.mark.stateDir, landedSha, { event: 'scheduled', base })
      process.stderr.write(
        `POST_MERGE_FULL_SWEEP_SCHEDULED sha=${landedSha} state=${read.mark.stateDir} runner=github-verify\n`,
      )
      return
    default:
      return assertNever(read)
  }
}
