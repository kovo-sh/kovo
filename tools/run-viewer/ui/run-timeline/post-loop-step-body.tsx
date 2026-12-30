/** What one atomic step of the post-loop review shows below its times. */
import type { ReactNode } from 'react'
import type { TimelineStepPage } from './shown-answers.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { fmtN, plural } from '../../../../src/components/run/format.ts'
import { AttemptsBody } from './attempts-body.tsx'
import { Block, Facts, NOTE, PRE, Table } from './detail-parts.tsx'
import { LongTextView } from './long-text.tsx'
import { PassStepBody } from './pass-step-body.tsx'
import { ResultStepBody } from './result-step-body.tsx'

type PostLoopPage = Extract<TimelineStepPage, { phase: 'post_loop_review' }>
type Detail = NonNullable<PostLoopPage['detail']>
type DetailOf<K extends Detail['kind']> = Extract<Detail, { kind: K }>
type SaveResult = DetailOf<'leads_saved'>['result']
type Lead = Extract<
  Extract<SaveResult, { kind: 'saved' }>['changes'],
  { kind: 'compared' }
>['added'][number]

const NOT_RECORDED = 'not recorded'

export function PostLoopStepBody({ page }: { page: PostLoopPage }) {
  const { detail, runId, row } = page
  if (detail === null) return null
  switch (detail.kind) {
    case 'coverage_recorded':
      return <Coverage detail={detail} />
    case 'attempts_checked':
      return (
        <AttemptsBody
          detail={detail}
          runId={runId}
          stepId={row.stepId}
          about={'about' in page ? page.about : { agents: {}, rejectClasses: {} }}
        />
      )
    case 'leads_saved':
      return <SavedLeads result={detail.result} />
    case 'board_leads_collected':
      return <BoardLeads leads={detail.leads} />
    case 'disconnect_step':
    case 'source_pinned':
    case 'reviewers_ready':
    case 'code_graph':
    case 'leads_planned':
    case 'case_files_written':
      return <PassStepBody detail={detail} />
    case 'status_set':
    case 'report_written':
    case 'file_exported':
      return <ResultStepBody detail={detail} />
    default:
      return assertNever(detail)
  }
}

function Coverage({ detail: { saved, targets } }: { detail: DetailOf<'coverage_recorded'> }) {
  return (
    <>
      <Facts rows={[['Coverage saved', saved ? 'yes' : 'no']]} />
      <Block title="Targets">
        {targets.length ? (
          <Table
            head={[
              ...['Target', 'Responses', 'Timeouts', 'Throttled', 'Slow but allowed'],
              ...['Recoveries', 'Quarantined'],
            ]}
            rows={targets.map(target => [
              target.origin,
              fmtN(target.responses),
              fmtN(target.timeouts),
              fmtN(target.throttled),
              fmtN(target.tarpitExempt),
              fmtN(target.recoveries),
              target.quarantined ? 'yes' : 'no',
            ])}
          />
        ) : (
          <p className={NOTE}>The run sent no request.</p>
        )}
        <p className={NOTE}>
          Coverage is saved for approved targets that answered or were quarantined.
        </p>
      </Block>
    </>
  )
}

function SavedLeads({ result }: { result: SaveResult }) {
  switch (result.kind) {
    case 'saved': {
      const { openCount, changes } = result
      return (
        <>
          <Facts rows={[['Open leads after saving', fmtN(openCount)]]} />
          {changes.kind === 'compared' ? (
            <>
              <Leads title="Added" leads={changes.added} />
              <Leads
                title="Withdrawn: newer evidence no longer supports them"
                leads={changes.withdrawn}
              />
            </>
          ) : (
            <p className={NOTE}>
              The leads saved before could not be read, so what changed was not recorded.
            </p>
          )}
        </>
      )
    }
    case 'selection_unreadable':
      return (
        <Fault name={result.kind}>
          {plural(result.unreadableSnapshots, 'saved attempt')} could not be read. The stored leads
          were left as they were.
        </Fault>
      )
    case 'persist_failed':
      return (
        <Fault name={result.kind}>
          The store refused the save of {plural(result.admitted, 'lead')}.
        </Fault>
      )
    case 'settle_faulted':
      return <Fault name={result.kind}>Choosing the leads failed before any was saved.</Fault>
    default:
      return assertNever(result)
  }
}

function Fault({ name, children }: { name: string; children: ReactNode }) {
  return (
    <>
      <Facts rows={[['Fault', name]]} />
      <p className={NOTE}>{children}</p>
    </>
  )
}

function Leads({ title, leads }: { title: string; leads: readonly Lead[] }) {
  return (
    <Block title={`${title}, ${fmtN(leads.length)}`}>
      {leads.length ? (
        <Table
          head={['Operation', 'Target', 'Oracle', 'Kept as', 'Reject code', 'Snapshot']}
          rows={leads.map(lead => [
            lead.operationKey,
            lead.origin,
            lead.oracle,
            lead.admitClass ?? NOT_RECORDED,
            lead.rejectCode ?? NOT_RECORDED,
            lead.kisSnapshotId ?? 'none',
          ])}
        />
      ) : (
        <p className={NOTE}>None.</p>
      )}
    </Block>
  )
}

function BoardLeads({ leads }: { leads: DetailOf<'board_leads_collected'>['leads'] }) {
  if (!leads.length) return <p className={NOTE}>No agent posted a lead.</p>
  return leads.map((lead, index) => (
    <Block key={index} title={`Lead ${index + 1} of ${leads.length}`}>
      <Facts
        rows={[
          ['Posted by', lead.postedBy ?? NOT_RECORDED],
          ['Area', lead.area],
          ['Target', lead.origin ?? 'not named'],
          ['Route', lead.route ?? 'not named'],
          ['Oracle', lead.oracle ?? 'not named'],
        ]}
      />
      <LongTextView as="pre" text={lead.text} className={PRE} />
    </Block>
  ))
}
