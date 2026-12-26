/** What one atomic step of the post-loop review shows below its times. */
import { Fragment } from 'react'
import type { ReactNode } from 'react'
import type { TimelineStepPage } from '../../../../src/actions/run-timeline.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { fmtN, plural } from '../../../../src/components/run/format.ts'
import { Block, Facts, NOTE, PRE, Table } from './detail-parts.tsx'

type PostLoopPage = Extract<TimelineStepPage, { phase: 'post_loop_review' }>
type Detail = NonNullable<PostLoopPage['detail']>
type DetailOf<K extends Detail['kind']> = Extract<Detail, { kind: K }>
type Attempt = Extract<
  DetailOf<'attempts_checked'>['decisions'],
  { kind: 'decided' }
>['attempts'][number]
type SaveResult = DetailOf<'leads_saved'>['result']
type Lead = Extract<
  Extract<SaveResult, { kind: 'saved' }>['changes'],
  { kind: 'compared' }
>['added'][number]

const NOT_RECORDED = 'not recorded'

export function PostLoopStepBody({ page: { detail, runId } }: { page: PostLoopPage }) {
  if (detail === null) return null
  switch (detail.kind) {
    case 'coverage_recorded':
      return <Coverage detail={detail} />
    case 'attempts_checked':
      return <Attempts detail={detail} runId={runId} />
    case 'leads_saved':
      return <SavedLeads result={detail.result} />
    case 'board_leads_collected':
      return <BoardLeads leads={detail.leads} />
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

const DISPOSITIONS: Record<Attempt['disposition'], string> = {
  kept: 'kept',
  alternate: 'alternate (backs a kept lead)',
  dropped: 'dropped',
}

function Attempts({
  detail: { evaluated, decisions },
  runId,
}: {
  detail: DetailOf<'attempts_checked'>
  runId: string
}) {
  if (decisions.kind === 'unreadable')
    return (
      <>
        <Facts
          rows={[
            ['Rejected attempts read', fmtN(evaluated)],
            ['Attempts that could not be read', fmtN(decisions.unreadableSnapshots)],
          ]}
        />
        <p className={NOTE}>
          An unreadable attempt may hide proof that a target is safe, so no attempt was kept.
        </p>
      </>
    )
  const { attempts } = decisions
  const countOf = (disposition: Attempt['disposition']) =>
    fmtN(attempts.filter(attempt => attempt.disposition === disposition).length)
  return (
    <>
      <Facts
        rows={[
          ['Rejected attempts', fmtN(evaluated)],
          ['Kept', countOf('kept')],
          ['Alternates', countOf('alternate')],
          ['Dropped', countOf('dropped')],
        ]}
      />
      <Block title="Every attempt">
        {attempts.length ? (
          <Table
            head={[
              ...['Decision', 'Drop reason', 'Reject code', 'Operation', 'Oracle'],
              ...['Snapshot', 'Loop request'],
            ]}
            rows={attempts.map(attempt => [
              DISPOSITIONS[attempt.disposition],
              <Code key="drop" text={dropReasonOf(attempt)} />,
              <Code key="code" text={attempt.reasonCode || 'none given'} />,
              attempt.operationKey === null
                ? NOT_RECORDED
                : `${attempt.operationKey} at ${attempt.origin ?? NOT_RECORDED}`,
              <Code key="oracle" text={attempt.oracle} />,
              attempt.kisSnapshotId,
              <RequestLink key="request" runId={runId} exchangeId={attempt.probeExchangeId} />,
            ])}
          />
        ) : (
          <p className={NOTE}>The run had no rejected proof attempt.</p>
        )}
      </Block>
    </>
  )
}

function dropReasonOf(attempt: Attempt): string {
  if (attempt.disposition !== 'dropped') return '—'
  const { dropReason, unregisteredCode } = attempt
  return unregisteredCode === null ? dropReason : `${dropReason}: ${unregisteredCode}`
}

/** A snake_case token, wrapped only after an underscore. */
const Code = ({ text }: { text: string }) => (
  <span className="[overflow-wrap:normal]">
    {text.split('_').map((part, index) => (
      <Fragment key={index}>
        {index > 0 && (
          <>
            _<wbr />
          </>
        )}
        {part}
      </Fragment>
    ))}
  </span>
)

/** The attempt's recorded request on the run page. */
function RequestLink({ runId, exchangeId }: { runId: string; exchangeId: string | null }) {
  if (exchangeId === null) return NOT_RECORDED
  const query = new URLSearchParams({ view: 'exchanges', sel: `exchange:${exchangeId}` })
  return (
    <a
      href={`/runs/${encodeURIComponent(runId)}?${query}`}
      title={exchangeId}
      className="text-accent-text no-underline hover:underline"
    >
      open
    </a>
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
      <pre className={PRE}>{lead.text}</pre>
    </Block>
  ))
}
