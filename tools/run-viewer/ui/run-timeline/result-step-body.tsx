/** What one step of "Write the results" shows below its times. */
import type { TimelineStepPage } from '../../../../src/actions/run-timeline.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { fmtN, plural } from '../../../../src/components/run/format.ts'
import { Facts, NOTE, type FactRow } from './detail-parts.tsx'
import { words } from './post-loop-rows.ts'

type Page = Extract<TimelineStepPage, { phase: 'post_loop_review' }>
type Detail = Extract<
  NonNullable<Page['detail']>,
  { kind: 'status_set' | 'report_written' | 'file_exported' }
>
type DetailOf<K extends Detail['kind']> = Extract<Detail, { kind: K }>

export function ResultStepBody({ detail }: { detail: Detail }) {
  switch (detail.kind) {
    case 'status_set': {
      const { reason, terminationReason, stepsFailed } = detail
      return (
        <Facts
          rows={[
            ['Run status', statusText(detail.outcome)],
            ['Why', words(reason)],
            ['Turns stopped because', terminationReason === null ? 'not said' : words(terminationReason)],
            ['Closing steps that failed', stepsFailed.map(words).join(', ') || 'none'],
          ]}
        />
      )
    }
    case 'report_written':
      return <Report detail={detail} />
    case 'file_exported': {
      const { outcome } = detail
      const file = outcome.kind === 'no_report' ? null : outcome.file
      return file ? (
        <Facts
          rows={[
            ['File', file.filename],
            ['Size', plural(file.bytes, 'byte')],
          ]}
        />
      ) : (
        <p className={NOTE}>No file was written.</p>
      )
    }
    default:
      return assertNever(detail)
  }
}

function statusText(outcome: DetailOf<'status_set'>['outcome']): string {
  switch (outcome.kind) {
    case 'settled':
      return outcome.status
    case 'superseded':
      return `${outcome.status}, set by a newer session`
    case 'already_left_running':
      return `${outcome.status}, from before this step`
    case 'none_requested':
      return 'left as it was'
    case 'failed':
      return 'not set'
    case 'rolled_back':
      return 'set, then undone because the report could not be saved'
    default:
      return assertNever(outcome)
  }
}

function Report({
  detail: { partial, coverageSummaryError, outcome },
}: {
  detail: DetailOf<'report_written'>
}) {
  const contents = outcome.kind === 'written' ? outcome.contents : null
  const rows: FactRow[] = [
    ['Partial report', partial ? 'yes' : 'no'],
    ...(contents?.kind === 'counted'
      ? ([
          ['Findings proved in the loop', fmtN(contents.findingCount)],
          ['Reviewed leads (advisory)', fmtN(contents.reviewedLeadCount)],
        ] as const)
      : []),
    ...(coverageSummaryError
      ? ([['Coverage summary', `left out: ${coverageSummaryError.message}`]] as const)
      : []),
  ]
  return (
    <>
      <Facts rows={rows} />
      {contents?.kind === 'not_counted' && (
        <p className={NOTE}>The report was saved, but what it holds could not be counted.</p>
      )}
    </>
  )
}
