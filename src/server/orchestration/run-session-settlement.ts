/**
 * The end of a run as its session's close settles it: how the session stands to the run row, and, by that standing alone,
 * who sets the run's last status and who writes its final report.
 */
import type { RunCoverageSummary } from '../../domain.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { LiveRunSessionClose } from '../engine/live-adapters.ts'
import type {
  PostLoopResultsRecorder,
  SettlementFacts,
  StatusSettlement,
  WriteReport,
} from '../observability/post-loop-results.ts'
import { savedReportCounts } from '../storage/repos/reviewed-leads.ts'
import type { Run } from '../store.ts'
import { collectRunCoverageSummary } from './run-coverage-summary.ts'
import {
  sessionOwnsRun,
  stoppedFromSession,
  supersededRevisionDetail,
} from './run-revision-ownership.ts'
import type { RunSession } from './run-session.ts'

/**
 * How the session stands to the run row it closes (`null`: a resumable pause, another end, or a successor took the run).
 * Only a session standing here may settle the run's leads and write its final report. `stopped_early`, a stop before the
 * deadline, settles the leads (no later session will) but argues none (`postLoopReviewMandateOf`).
 */
export type CloseStanding = 'owns_run' | 'stopped_at_deadline' | 'stopped_early' | null

export function closeStandingOf(
  { run, deadlineMs, graph }: Pick<RunSession, 'run' | 'deadlineMs' | 'graph'>,
  fresh: Pick<Run, 'status' | 'sessionEpoch'>,
): CloseStanding {
  if (sessionOwnsRun(run, fresh)) return 'owns_run'
  if (!stoppedFromSession(run, fresh)) return null
  return graph.runtime.wallNow() >= deadlineMs ? 'stopped_at_deadline' : 'stopped_early'
}

/**
 * C39-W0-E plain host coverage summary for the closing report (same for both turn sources). A failure is recorded as a
 * structured run event and the report is written without a summary — never a fabricated one.
 */
function summarizeRunCoverage(
  session: RunSession,
  stopReason: string,
):
  | { readonly kind: 'built'; readonly summary: RunCoverageSummary }
  | { readonly kind: 'failed'; readonly error: unknown } {
  try {
    return { kind: 'built', summary: collectRunCoverageSummary(session, stopReason) }
  } catch (err) {
    const errorName = err instanceof Error ? err.name : typeof err
    try {
      session.graph.storage.event(
        session.run.id,
        'seam.coverage_summary.failed',
        'Run coverage summary could not be built; the report omits it.',
        { assignmentId: session.assignment.id, errorName },
      )
    } catch (eventErr) {
      process.emitWarning(
        `Run coverage summary failed (${errorName}); run event sink unavailable (${eventErr instanceof Error ? eventErr.name : typeof eventErr}).`,
        { code: 'KOVO_SESSION_CLOSE' },
      )
    }
    return { kind: 'failed', error: err }
  }
}

/**
 * The last write of a close: the run's status, where it is still the session's to set, and the final report, after all the
 * close settled. Returns the coverage summary of the report it wrote (`null`: no report, or one without a summary).
 */
export function settleRun(
  session: RunSession,
  input: LiveRunSessionClose,
  facts: SettlementFacts,
  results: PostLoopResultsRecorder,
): RunCoverageSummary | null {
  const { storage } = session.graph
  const runId = session.run.id
  const standing = closeStandingOf(session, storage.run(runId))
  // Nothing to set and no last report to write: an owned run ends elsewhere, and any other is not this session's.
  if (input.runStatus === null && (standing === null || standing === 'owns_run')) {
    results.noStatusRequested(facts)
    return null
  }
  const coverage =
    standing === null
      ? null
      : summarizeRunCoverage(
          session,
          facts.terminationReason ?? session.metrics.terminationReason,
        )
  const summary = coverage?.kind === 'built' ? coverage.summary : null
  const reportId = results.settling(
    facts,
    {
      coverageSummaryFault: coverage?.kind === 'failed' ? coverage : null,
      contentsOf: id => {
        const { candidates, approved } = storage.run(runId)
        const scope = new Set(candidates.filter(c => approved.includes(c.id)).map(c => c.origin))
        return savedReportCounts(storage, runId, id, origin => scope.has(origin))
      },
    },
    writeReport => settleRunRow(session, input, summary, writeReport),
  )
  return reportId === null ? null : summary
}

/**
 * Settle the run row and write the final report (through `writeReport`), as the session stands to the run right now:
 *   - it owns the run: set the status, then write the report;
 *   - the run was stopped from it: the row stays as it is. The report of the stop was written before the leads, the review and
 *     its cost were settled, so a later version follows it, still partial;
 *   - no standing: write nothing. While the run is `running` again (pause -> resume, revise, scope edit) the successor task
 *     owns it, which a structured `run.session.superseded` event records.
 */
function settleRunRow(
  session: RunSession,
  { runStatus, partialReport }: LiveRunSessionClose,
  coverageSummary: RunCoverageSummary | null,
  writeReport: WriteReport,
): StatusSettlement {
  const { storage } = session.graph
  const runId = session.run.id
  const saveAs = (settled: StatusSettlement, partial: boolean): StatusSettlement => {
    writeReport(settled, partial, () =>
      storage.writeReport(storage.run(runId), partial, { coverageSummary }),
    )
    return settled
  }
  return storage.transaction(() => {
    const fresh = storage.run(runId)
    const leftAs: StatusSettlement =
      runStatus === null
        ? { kind: 'none_requested' }
        : { kind: 'already_left_running', status: fresh.status }
    const standing = closeStandingOf(session, fresh)
    switch (standing) {
      case 'owns_run':
        if (runStatus === null) return leftAs
        storage.setStatus(fresh, runStatus)
        return saveAs(
          { kind: 'settled', status: runStatus },
          runStatus !== 'complete' || partialReport,
        )
      case 'stopped_at_deadline':
      case 'stopped_early':
        return saveAs(leftAs, true)
      case null:
        // A non-running run (paused, stopped, settled) has nothing for this session to settle and no successor yet.
        if (runStatus === null || fresh.status !== 'running') return leftAs
        storage.event(
          runId,
          'run.session.superseded',
          'Superseded run session closed without settling the run; the successor task owns it.',
          {
            assignmentId: session.assignment.id,
            requestedStatus: runStatus,
            pinnedSessionEpoch: session.run.sessionEpoch,
            runSessionEpoch: fresh.sessionEpoch,
            ...supersededRevisionDetail(session.run, fresh),
          },
        )
        return { kind: 'superseded', status: fresh.status }
      default:
        return assertNever(standing, 'standing of a closing session')
    }
  })
}
