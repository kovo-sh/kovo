/** What the page of one tool call shows below its times, by what the call was. */
import { Link } from '@tanstack/react-router'
import type { ReactNode } from 'react'
import type { LoopStepPage } from '../../../../src/actions/run-timeline.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { fmtN, plural } from '../../../../src/components/run/format.ts'
import { leadsText } from './agent-life.ts'
import { Block, Facts, NOTE, Table, Text, type FactRow } from './detail-parts.tsx'
import {
  atomStatus,
  fmtClock,
  fmtSpan,
  relayedCommand,
  resultLabel,
  stepTimeTexts,
} from './model.ts'
import { StatusLabel } from './timeline-table.tsx'

type Detail = Extract<LoopStepPage['detail'], { kind: 'tool_called' | 'relayed_tool_called' }>
type CallDetail = NonNullable<Detail['facts']>
type Request = Extract<CallDetail, { kind: 'probe' }>['requests'][number]
type SavedFile = NonNullable<Extract<CallDetail, { kind: 'probe' }>['script']>
type Lead = Detail['leads'][number]
type RelayedRow = Extract<Detail, { kind: 'tool_called' }>['relayed'][number]
type Rejected = Extract<LoopStepPage['row']['result'], { kind: 'rejected' }>
type RenderFile = (path: string) => ReactNode

export function CallBody({
  page,
  detail,
  renderFile,
}: {
  page: LoopStepPage
  detail: Detail
  renderFile: RenderFile
}) {
  const { facts, leads } = detail
  return (
    <>
      <Facts rows={[...callRows(detail), ...(facts ? factRows(facts, page.row.result) : [])]} />
      {facts && <CallSections facts={facts} requestMs={page.requestMs} renderFile={renderFile} />}
      {(facts?.kind === 'leads_board' || leads.length > 0) && <Leads leads={leads} />}
      {detail.kind === 'tool_called' ? (
        <>
          {facts?.kind === 'shell' && <Relayed rows={detail.relayed} />}
          <SavedTexts detail={detail} />
        </>
      ) : (
        <>
          {detail.stdin && <Kept title="Input" file={detail.stdin} renderFile={renderFile} />}
          <Kept title={outputTitle(facts)} file={detail.output} renderFile={renderFile} />
        </>
      )}
    </>
  )
}

function callRows(detail: Detail): readonly FactRow[] {
  if (detail.kind === 'tool_called')
    return [
      ['Call ID', detail.toolCallId],
      ...(detail.startedAgent ? [['Started', detail.startedAgent.name] as const] : []),
    ]
  const { toolName, argv, parent } = detail
  return [
    ['Command', <code key="command">{relayedCommand(toolName, argv)}</code>],
    [
      'Called by',
      parent ? (
        <StepLink key="parent" stepId={parent.stepId}>
          {parent.name}
        </StepLink>
      ) : (
        'a shell command; nothing recorded says which one'
      ),
    ],
  ]
}

function factRows(facts: CallDetail, result: LoopStepPage['row']['result']): readonly FactRow[] {
  switch (facts.kind) {
    case 'probe':
      return [
        ['Round', facts.roundId],
        ['Console lines', fmtN(facts.consoleLines)],
      ]
    case 'proof':
      return [
        ['Proof', facts.proofId],
        ['Checked for', facts.mode === null ? facts.oracle : `${facts.oracle}, mode ${facts.mode}`],
        ['Target', facts.target ?? 'none named'],
        ...(result?.kind === 'rejected'
          ? [
              ['Rejected by', <code key="code">{result.reasonCode}</code>] as const,
              ['Rejected in', rejectedIn(result.witness)] as const,
              ['Host witness', result.witness.kind] as const,
            ]
          : []),
        ...(result?.kind === 'confirmed'
          ? [['Finding', `${facts.oracle} (receipt ${result.receiptId})`] as const]
          : []),
      ]
    case 'shell':
    case 'role_facts':
    case 'leads_board':
    case 'code_graph':
      return []
    default:
      return assertNever(facts)
  }
}

const rejectedIn = ({ round, stage }: Rejected['witness']): string =>
  stage === null ? `round ${round}` : `round ${round}, stage ${stage}`

function CallSections({
  facts,
  requestMs,
  renderFile,
}: {
  facts: CallDetail
  requestMs: LoopStepPage['requestMs']
  renderFile: RenderFile
}) {
  switch (facts.kind) {
    case 'probe':
      return (
        <>
          <Kept title="Script" file={facts.script} renderFile={renderFile} />
          <Requests title="Requests" requests={facts.requests} requestMs={requestMs} />
        </>
      )
    case 'proof': {
      const { script, requests } = facts
      return (
        <>
          <Kept title="Script" file={script} renderFile={renderFile} />
          {requests.kind === 'recorded' ? (
            <>
              <Requests title="Round 1" requests={requests.round1} requestMs={requestMs} />
              <Requests title="Round 2" requests={requests.round2} requestMs={requestMs} />
            </>
          ) : (
            <Block title="Requests">
              <p className={NOTE}>
                Not recorded: the agent ran several proofs at once, and nothing says which one sent
                a request.
              </p>
            </Block>
          )}
        </>
      )
    }
    case 'shell':
    case 'role_facts':
    case 'leads_board':
    case 'code_graph':
      return null
    default:
      return assertNever(facts)
  }
}

/** What the call was given and what it answered, by what it was. */
function textTitles(facts: CallDetail | null): readonly [given: string, answered: string] {
  switch (facts?.kind) {
    case 'shell':
      return ['Command', outputTitle(facts)]
    case 'role_facts':
      return ['Question', 'Answer']
    case 'code_graph':
      return ['Query', 'Answer']
    case 'probe':
    case 'proof':
    case 'leads_board':
    case undefined:
      return ['Arguments', outputTitle(facts)]
    default:
      return assertNever(facts)
  }
}

const outputTitle = (facts: CallDetail | null): string =>
  facts?.kind === 'probe' || facts?.kind === 'proof' ? 'Output, with the console lines' : 'Output'

function SavedTexts({
  detail: { saved, facts },
}: {
  detail: Extract<Detail, { kind: 'tool_called' }>
}) {
  if (saved.kind !== 'saved') return <p className={NOTE}>{saved.reason}</p>
  const [given, answered] = textTitles(facts)
  return (
    <>
      <Text title={given} text={saved.value.arguments} />
      {saved.value.output === null ? (
        <p className={NOTE}>The transcript holds no result for this call.</p>
      ) : (
        <Text title={answered} text={saved.value.output} />
      )}
    </>
  )
}

/** A text kept as a file of the run. */
function Kept({
  title,
  file,
  renderFile,
}: {
  title: string
  file: SavedFile | null
  renderFile: RenderFile
}) {
  return (
    <Block title={file ? `${title}, ${plural(file.bytes, 'byte')}` : title}>
      {file ? renderFile(file.path) : <p className={NOTE}>None was kept.</p>}
    </Block>
  )
}

function Requests({
  title,
  requests,
  requestMs,
}: {
  title: string
  requests: readonly Request[]
  requestMs: LoopStepPage['requestMs']
}) {
  return (
    <Block title={`${title}, ${plural(requests.length, 'request')}`}>
      {requests.length ? (
        <Table
          head={['User', 'Method', 'Path', 'Status', 'Time']}
          rows={requests.map(({ exchangeId, persona, method, path, status }) => {
            const ms = requestMs[exchangeId]
            return [persona, method, path, String(status), ms === undefined ? '—' : fmtSpan(ms)]
          })}
        />
      ) : (
        <p className={NOTE}>No request was recorded.</p>
      )}
    </Block>
  )
}

const LEAD_EVENTS: Record<Lead['later'][number]['kind'], string> = {
  posted: 'posted',
  claimed: 'claimed',
  reopened: 'opened again',
  acquitted: 'ruled out',
  routed: 'given its request',
  confirmed: 'confirmed',
  prover_started: 'given a prover',
  left_unsettled: 'left unsettled',
}

function Leads({ leads }: { leads: readonly Lead[] }) {
  return (
    <Block title="Leads">
      {leads.length ? (
        <Table
          head={['Lead', 'This call', 'What happened later']}
          rows={leads.map(({ seq, route, kind, later }) => [
            leadsText([{ seq, route }]),
            LEAD_EVENTS[kind],
            later.length ? (
              <ul key="later" className="m-0 flex list-none flex-col gap-1 p-0">
                {later.map((event, index) => (
                  <li key={index}>
                    {fmtClock(event.at)}{' '}
                    <StepLink stepId={event.stepId}>{LEAD_EVENTS[event.kind]}</StepLink>,{' '}
                    {event.agent.name}
                  </li>
                ))}
              </ul>
            ) : (
              'nothing recorded'
            ),
          ])}
        />
      ) : (
        <p className={NOTE}>This call changed no lead.</p>
      )}
    </Block>
  )
}

function Relayed({ rows }: { rows: readonly RelayedRow[] }) {
  if (!rows.length) return null
  return (
    <Block title="Kovo tools this command called">
      <Table
        head={['Name', 'Status', 'Result', 'Started', 'Time']}
        rows={rows.map(row => [
          <StepLink key="name" stepId={row.stepId}>
            {row.name}
          </StepLink>,
          <StatusLabel key="status" status={atomStatus(row)} />,
          row.result?.kind === 'exit' && row.result.code !== 0 ? (
            <span key="result" className="text-warn-text">
              {resultLabel(row.result)}
            </span>
          ) : row.result ? (
            resultLabel(row.result)
          ) : (
            '—'
          ),
          // Only a running row reads the clock, and it shows no duration here.
          ...stepTimeTexts(row, row.startedAt),
        ])}
      />
    </Block>
  )
}

/**
 * Another step's page, with the timeline's own search kept so that Back still finds the chat. Relative, and its params
 * untyped, because the typed links know the addresses of Kovo's own web app only.
 */
function StepLink({ stepId, children }: { stepId: string; children: ReactNode }) {
  return (
    <Link
      to="."
      params={(previous: object): object => ({ ...previous, stepId })}
      search={(previous: object) => previous}
      className="text-accent-text no-underline hover:underline"
    >
      {children}
    </Link>
  )
}
