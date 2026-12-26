/** The page of "check every rejected proof attempt": each attempt, kept or dropped, and why in plain words. */
import { Fragment, useState } from 'react'
import type { TimelineStepPage } from '../../../../src/actions/run-timeline.ts'
import { fmtN } from '../../../../src/components/run/format.ts'
import {
  attemptGroups,
  dropSentence,
  EVERY,
  groupOf,
  rejectSentence,
  type Attempt,
} from './attempt-reasons.ts'
import { Block, Facts, NOTE, Table } from './detail-parts.tsx'
import { AgentLink } from './panel-links.tsx'

type AttemptContext = Extract<TimelineStepPage, { about: unknown }>['about']
type Detail = Extract<
  NonNullable<Extract<TimelineStepPage, { about: unknown }>['detail']>,
  { kind: 'attempts_checked' }
>

const NOT_RECORDED = 'not recorded'

const DISPOSITIONS: Record<Attempt['disposition'], string> = {
  kept: 'kept',
  alternate: 'alternate (backs a kept lead)',
  dropped: 'dropped',
}

export function AttemptsBody({
  detail: { evaluated, decisions },
  runId,
  about,
}: {
  detail: Detail
  runId: string
  about: AttemptContext
}) {
  const [shown, setShown] = useState(EVERY)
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
          <>
            <label className="flex w-fit max-w-full items-center gap-2 text-[12.5px] text-fg-muted">
              Show
              <select
                value={shown}
                className="h-7 min-w-0 max-w-full rounded-control border border-line-2 bg-panel px-2 text-[12.5px] text-fg"
                onChange={event => setShown(event.target.value)}
              >
                {attemptGroups(attempts).map(({ key, label, count }) => (
                  <option key={key} value={key}>
                    {label} ({fmtN(count)})
                  </option>
                ))}
              </select>
            </label>
            <Table
              head={[
                ...['Decision', 'Drop reason', 'Reject code', 'Agent', 'Operation', 'Oracle'],
                ...['Loop request', 'Snapshot'],
              ]}
              rows={attempts
                .filter(attempt => shown === EVERY || groupOf(attempt) === shown)
                .map(attempt => [
                  DISPOSITIONS[attempt.disposition],
                  <DropReasonCell key="drop" attempt={attempt} />,
                  <Explained
                    key="code"
                    text={rejectSentence(about.rejectClasses[attempt.reasonCode])}
                    code={attempt.reasonCode || 'none given'}
                  />,
                  <span key="agent" className="[overflow-wrap:normal]">
                    <AgentName
                      agent={
                        attempt.probeExchangeId === null
                          ? undefined
                          : about.agents[attempt.probeExchangeId]
                      }
                    />
                  </span>,
                  attempt.operationKey === null
                    ? NOT_RECORDED
                    : `${attempt.operationKey} at ${attempt.origin ?? NOT_RECORDED}`,
                  <Code key="oracle" text={attempt.oracle} />,
                  <RequestLink key="request" runId={runId} exchangeId={attempt.probeExchangeId} />,
                  attempt.kisSnapshotId,
                ])}
            />
          </>
        ) : (
          <p className={NOTE}>The run had no rejected proof attempt.</p>
        )}
      </Block>
    </>
  )
}

function DropReasonCell({ attempt }: { attempt: Attempt }) {
  if (attempt.disposition !== 'dropped') return '—'
  const { dropReason, unregisteredCode } = attempt
  const code = unregisteredCode === null ? dropReason : `${dropReason}: ${unregisteredCode}`
  return <Explained text={dropSentence(dropReason)} code={code} />
}

/** A plain sentence with Kovo's own code beside it, or the bare code when no sentence is known. */
function Explained({ text, code }: { text: string | null; code: string }) {
  if (text === null) return <Code text={code} />
  return (
    <>
      {text}{' '}
      <small data-code="" className="text-[11px] text-fg-subtle">
        <Code text={code} />
      </small>
    </>
  )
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

/** Who sent the attempt's request, linked to its chat. */
function AgentName({ agent }: { agent: AttemptContext['agents'][string] | undefined }) {
  if (!agent) return NOT_RECORDED
  return <AgentLink agentId={agent.id}>{agent.name}</AgentLink>
}

/** The attempt's recorded request on the run page, in its own tab so that the panel stays. */
function RequestLink({ runId, exchangeId }: { runId: string; exchangeId: string | null }) {
  if (exchangeId === null) return NOT_RECORDED
  const query = new URLSearchParams({ view: 'exchanges', sel: `exchange:${exchangeId}` })
  return (
    <a
      href={`/runs/${encodeURIComponent(runId)}?${query}`}
      target="_blank"
      rel="noreferrer"
      title={exchangeId}
      className="text-accent-text no-underline hover:underline"
    >
      open
    </a>
  )
}
