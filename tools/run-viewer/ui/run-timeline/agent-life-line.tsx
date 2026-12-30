/** A system line of a sub-agent's chat: how it was started, its workspace, and why it stopped. */
import type { MouseEvent, ReactNode } from 'react'
import type { AgentLifeStep, ChatStep } from './shown-answers.ts'
import type { LongText } from '../../shared.ts'
import { CopyPromptButton } from '../copy-prompt-button.tsx'
import { LongTextView } from './long-text.tsx'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { cn } from '../../../../src/components/run/tw.ts'
import { Disclosure, DisclosureContent, DisclosureTrigger } from '../../../../src/components/ui/disclosure.tsx'
import { deathOf, leadsText, posterText, receiptsText, RESTARTS, startText } from './agent-life.ts'
import { atomStatus, stepTimeTexts } from './model.ts'
import { agentDiedSubject } from './prompt-subjects.ts'
import { StatusLabel } from './timeline-table.tsx'

const TEXT = 'm-0 whitespace-pre-wrap [overflow-wrap:anywhere]'

export interface AgentLinks {
  readonly agentHref: (agentId: string) => string
  readonly onOpenAgent: (agentId: string) => void
}

/** A link the page follows itself; with a modifier key the browser opens it in a new tab. */
export function PageLink({
  href,
  onOpen,
  children,
  stepId,
}: {
  href: string
  onOpen: () => void
  children: ReactNode
  /** Set on the link Back from that step's page returns to. */
  stepId?: string
}) {
  const onClick = (event: MouseEvent) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey) return
    event.preventDefault()
    onOpen()
  }
  return (
    <a
      href={href}
      data-step={stepId}
      className="rounded-[3px] text-accent-text no-underline outline-none hover:underline focus:shadow-[0_0_0_1px_var(--sel-line)]"
      onClick={onClick}
    >
      {children}
    </a>
  )
}

export function AgentLifeLine({
  step: { row, detail },
  agentId,
  now,
  href,
  onOpen,
  ...links
}: {
  step: AgentLifeStep
  /** Whose chat it is. */
  agentId: string
  now: number
  /** The step's own page. */
  href: string
  onOpen: () => void
} & AgentLinks) {
  const own = (children: ReactNode) => (
    <PageLink href={href} onOpen={onOpen}>
      {children}
    </PageLink>
  )
  return (
    <SystemLine
      kind={detail.kind}
      {...{ row, agentId, now, href, onOpen }}
      turn={null}
      report={detail.kind === 'agent_stopped' ? detail.report : null}
    >
      <Facts detail={detail} death={deathOf(row)} ownPage={own} {...links} />
    </SystemLine>
  )
}

type Restarted = Extract<ChatStep['detail'], { kind: 'context_restarted' }>

/** Where the agent went on in a fresh conversation. */
export function RestartLine({
  row,
  detail: { kind, reason, carriedOver },
  ...step
}: { detail: Restarted; turn: number } & StepLink) {
  const failure = deathOf(row)
  return (
    <SystemLine kind={kind} row={row} report={null} {...step}>
      <p className={TEXT}>{RESTARTS[reason]}</p>
      {failure !== null && <p className={TEXT}>{failure}</p>}
      {carriedOver !== null && <Folded title="Carried over" text={carriedOver} />}
    </SystemLine>
  )
}

interface StepLink {
  readonly row: ChatStep['row']
  /** Whose chat it is. */
  readonly agentId: string
  readonly now: number
  /** The step's own page. */
  readonly href: string
  readonly onOpen: () => void
}

function SystemLine({
  kind,
  row,
  agentId,
  turn,
  report,
  now,
  href,
  onOpen,
  children,
}: {
  kind: string
  /** The turn it is in; null outside the turns. */
  turn: number | null
  /** What a stopped agent left behind: of a dead one, the full error. */
  report: LongText | null
  children: ReactNode
} & StepLink) {
  const { state } = row
  const status = atomStatus(row)
  return (
    <div
      data-system={kind}
      data-failed={status.tone === 'failed' || undefined}
      className={cn(
        'my-2 flex min-w-0 flex-col gap-1 border-l-2 py-0.5 pl-2.5 text-[12px] leading-[18px]',
        status.tone === 'failed' ? 'border-danger text-danger' : 'border-line-2 text-fg-muted',
      )}
    >
      <span className="flex min-w-0 flex-wrap items-center gap-x-2">
        <PageLink href={href} onOpen={onOpen} stepId={row.stepId}>
          {row.name}
        </PageLink>
        <StatusLabel status={status} />
        <span className="tabular-nums text-fg-subtle">{stepTimeTexts(row, now).join(' · ')}</span>
      </span>
      {children}
      {state.kind === 'failed' && (
        <CopyPromptButton
          about={`${agentId} failed to ${row.name}`}
          subject={(page, signal) =>
            agentDiedSubject(page, { agentId, turn, error: state.error, report }, signal)
          }
        />
      )}
    </div>
  )
}

function Facts({
  detail,
  death,
  ownPage,
  agentHref,
  onOpenAgent,
}: {
  detail: AgentLifeStep['detail']
  death: string | null
  ownPage: (children: ReactNode) => ReactNode
} & AgentLinks) {
  switch (detail.kind) {
    case 'agent_started': {
      const { lead, brief } = detail
      const poster = lead?.postedBy.agent
      return (
        <>
          <p className={TEXT}>Started by: {startText(detail)}</p>
          {lead && (
            <p className={TEXT}>
              {/* The brief on that page quotes the lead in full. */}
              Follows {ownPage(leadsText([lead]))}, posted by{' '}
              {poster ? (
                <PageLink href={agentHref(poster.id)} onOpen={() => onOpenAgent(poster.id)}>
                  {posterText(lead)}
                </PageLink>
              ) : (
                posterText(lead)
              )}
            </p>
          )}
          <Folded title="Brief" text={brief} />
        </>
      )
    }
    case 'workspace_opened':
      return (death ?? detail.folder) && <p className={TEXT}>{death ?? detail.folder}</p>
    case 'agent_stopped':
      return (
        <>
          {death !== null && <p className={TEXT}>{death}</p>}
          <p className={TEXT}>Confirmed: {receiptsText(detail.confirmed)}</p>
          <p className={TEXT}>Leads left unsettled: {leadsText(detail.unsettled)}</p>
          {detail.report ? (
            <Folded
              title={death === null ? 'Final report' : 'What went wrong'}
              text={detail.report}
            />
          ) : (
            <p className={TEXT}>It left no report.</p>
          )}
        </>
      )
    default:
      return assertNever(detail)
  }
}

function Folded({ title, text }: { title: string; text: LongText }) {
  return (
    <Disclosure>
      <DisclosureTrigger className="-ml-1.5 w-fit px-1.5 py-1 text-[12px] text-fg-muted">
        {title}
      </DisclosureTrigger>
      <DisclosureContent>
        <LongTextView text={text} className={cn(TEXT, 'text-fg')} />
      </DisclosureContent>
    </Disclosure>
  )
}
