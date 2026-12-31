/** A run's records beside the flaws its app is known to have. Every sentence comes from `known-vulns-wording.ts`. */
import { Link } from '@tanstack/react-router'
import { type ReactNode, useCallback, useMemo, useState } from 'react'
import { Icon } from '../../../src/components/run/icons.tsx'
import { cn, runBtn, runIconBtn } from '../../../src/components/run/tw.ts'
import { CopyPromptButton } from './copy-prompt-button.tsx'
import { missedFlawSubject } from './copy-prompt.ts'
import { say, sayCount } from './known-vulns-wording.ts'
import { indentedJson } from './indented-json.ts'
import type {
  CodeLabel,
  KnownVuln,
  KnownVulnAnswer,
  KnownVulnExchange,
  KnownVulnFacts,
  KnownVulnRequestGroup,
  KnownVulns,
  ReasonText,
  SavedBody,
} from '../shared.ts'
import { Block, Explained, Facts, NOTE, PRE } from './run-timeline/detail-parts.tsx'
import { fmtClock } from './run-timeline/model.ts'
import { Notice } from './run-timeline/page-frame.tsx'
import { SidePanel } from './run-timeline/side-panel.tsx'
import { useJson } from './use-json.ts'

const pathOf = (runId: string, ...rest: readonly string[]): string =>
  `/api/runs/${[runId, 'known-vulnerabilities', ...rest].map(encodeURIComponent).join('/')}`

/** What the side panel shows of a flaw: one request, or its answer. */
type Shown =
  | { readonly kind: 'request'; readonly caseId: string; readonly id: string }
  | { readonly kind: 'answer'; readonly caseId: string }

/** Marks what the side panel shows now, and opens another request in it. */
interface RequestPicker {
  /** The request the panel shows, if any. */
  readonly openId: string | null
  readonly onShow: (id: string) => void
}

export function KnownVulnsView({
  runId,
  flaw,
  onOpen,
}: {
  runId: string
  /** The open flaw. */
  flaw: string | null
  onOpen: (caseId: string | undefined) => void
}) {
  const state = useJson<KnownVulns>(pathOf(runId))
  const [shown, setShown] = useState<Shown | null>(null)
  const close = useCallback(() => setShown(null), [])
  if (state.kind === 'loading') return <p className={cn(NOTE, 'p-[18px]')}>{say('loading')}</p>
  if (state.kind === 'failed') return <p className={cn(NOTE, 'p-[18px]')}>{state.message}</p>
  const { summary, notices, cases } = state.data
  return (
    <>
      {notices.map(notice => (
        <Notice key={notice}>{notice}</Notice>
      ))}
      <div className="flex min-h-0 min-w-0 flex-1">
        <section
          aria-label={say('tab')}
          tabIndex={0}
          className="min-w-0 flex-1 overflow-auto outline-none"
        >
          <h1 className="m-0 border-b border-line px-[18px] py-3 text-[13px] font-medium text-fg">
            {summary.join(' · ')}
          </h1>
          <ul className="m-0 list-none p-0">
            {cases.map(known => (
              <FlawRow
                key={known.id}
                runId={runId}
                known={known}
                isOpen={known.id === flaw}
                onToggle={() => {
                  close()
                  onOpen(known.id === flaw ? undefined : known.id)
                }}
                shown={shown?.caseId === known.id ? shown : null}
                onShow={setShown}
              />
            ))}
          </ul>
        </section>
        {shown !== null && (
          <SidePanel onClose={close}>
            <ShownPanel key={JSON.stringify(shown)} runId={runId} shown={shown} onClose={close} />
          </SidePanel>
        )}
      </div>
    </>
  )
}

const SCORE_COLOR: Readonly<Record<KnownVuln['score']['kind'], string>> = {
  ...{ found: 'text-ok-text', missed: 'text-danger' },
  ...{ not_counted: 'text-fg-subtle', not_scored: 'text-fg-subtle' },
}

function FlawRow({
  runId,
  known,
  isOpen,
  onToggle,
  shown,
  onShow,
}: {
  runId: string
  known: KnownVuln
  isOpen: boolean
  onToggle: () => void
  /** What the side panel shows of this flaw. */
  shown: Shown | null
  onShow: (shown: Shown) => void
}) {
  const { score, title, headline, counts, notices } = known
  const missed = missedFlawSubject(known)
  return (
    <li className="border-b border-line text-[12.5px]" data-flaw={known.id}>
      <div className="flex items-start hover:bg-hover">
        <button
          type="button"
          aria-expanded={isOpen}
          onClick={onToggle}
          className={cn(
            'flex h-auto min-w-0 flex-1 items-baseline gap-3 whitespace-normal rounded-none border-0',
            'bg-transparent px-[18px] py-2 text-left font-normal text-fg shadow-none hover:bg-transparent',
          )}
        >
          <Chevron className={cn(isOpen && 'rotate-90')} />
          <span className={cn('w-[190px] flex-none', SCORE_COLOR[score.kind])}>{score.text}</span>
          <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">
            <span className="block font-medium">{title}</span>
            <span className="block text-fg-muted">{headline}</span>
            {counts !== null && <span className="block text-fg-subtle">{counts}</span>}
            {notices.map(notice => (
              <span key={notice} className="block text-warn-text">
                {notice}
              </span>
            ))}
          </span>
        </button>
        {missed !== null && (
          <div className="flex-none py-1.5 pr-[18px]">
            <CopyPromptButton about={title} subject={() => missed} />
          </div>
        )}
      </div>
      {isOpen && <FlawDetail runId={runId} known={known} shown={shown} onShow={onShow} />}
    </li>
  )
}

/** The same arrow for a flaw and for a group of requests; the caller turns it. */
const Chevron = ({ className }: { className: string }) => (
  <Icon
    name="chevR"
    size={16}
    className={cn('mt-px self-start text-fg-subtle transition-transform', className)}
  />
)

const Label = ({ label: { text, code } }: { label: CodeLabel }) => (
  <Explained text={text} code={code} />
)

function FlawDetail({
  runId,
  known,
  shown,
  onShow,
}: {
  runId: string
  known: KnownVuln
  shown: Shown | null
  onShow: (shown: Shown) => void
}) {
  const {
    id: caseId,
    description,
    severity,
    vulnClass,
    expectedCheck,
    routes,
    records,
    parameter,
  } = known
  const picker: RequestPicker = {
    openId: shown?.kind === 'request' ? shown.id : null,
    onShow: id => onShow({ kind: 'request', caseId, id }),
  }
  return (
    <div className="flex flex-col gap-4 px-[18px] pb-4 pl-[46px] pt-2">
      <p className="m-0 max-w-[900px] whitespace-pre-wrap">{description}</p>
      <Facts
        rows={[
          [say('severity'), severity],
          [say('vulnClass'), <Label key="class" label={vulnClass} />],
          ...(expectedCheck === null
            ? []
            : [[say('expectedCheck'), <Label key="check" label={expectedCheck} />] as const]),
          [say('routes'), routes.map(route => <Route key={route} text={route} />)],
          ...(parameter === null
            ? []
            : [[say('parameter'), <Route key="parameter" text={parameter} />] as const]),
        ]}
      />
      <div>
        <PanelButton
          isOpen={shown?.kind === 'answer'}
          onClick={() => onShow({ kind: 'answer', caseId })}
        >
          {say('showAnswer')}
        </PanelButton>
      </div>
      {records !== null && (
        <>
          <Block title={records.requests}>
            {records.groups.map(group => (
              <RequestGroup
                key={JSON.stringify([group.persona, group.route, group.status])}
                runId={runId}
                group={group}
                picker={picker}
              />
            ))}
          </Block>
          {[records.proofs, records.kernel, records.leads, records.review].map((facts, index) => (
            <FactList key={index} runId={runId} facts={facts} picker={picker} />
          ))}
        </>
      )}
      {known.similarRoutes.length > 0 && (
        <Block title={say('similarRoutes')}>
          <ul className="m-0 list-none p-0">
            {known.similarRoutes.map(route => (
              <li key={route}>
                <Route text={route} />
              </li>
            ))}
          </ul>
        </Block>
      )}
    </div>
  )
}

const Route = ({ text }: { text: string }) => (
  <span className="block font-mono text-[12px] [overflow-wrap:anywhere]">{text}</span>
)

/** An agent's chat or a review's, on the timeline. */
const ChatLink = ({ runId, id, children }: { runId: string; id: string; children: ReactNode }) => (
  <Link
    to="/runs/$runId"
    params={{ runId }}
    search={{ agent: id }}
    className="text-accent-text no-underline hover:underline"
  >
    {children}
  </Link>
)

function RequestGroup({
  runId,
  group: { persona, route, status, requests },
  picker,
}: {
  runId: string
  group: KnownVulnRequestGroup
  picker: RequestPicker
}) {
  return (
    <details className="group/requests max-w-[900px] rounded-control border border-line">
      <summary
        className={cn(
          'flex cursor-pointer list-none items-baseline gap-2 px-2.5 py-1.5',
          '[&::-webkit-details-marker]:hidden',
        )}
      >
        <Chevron className="group-open/requests:rotate-90" />
        <span className="min-w-0 [overflow-wrap:anywhere]">
          <span className="font-mono text-[12px]">{route}</span> · {persona} · {status} ·{' '}
          {sayCount('Request', requests.length)}
        </span>
      </summary>
      <ul className="m-0 list-none border-t border-line p-0">
        {requests.map(({ id, at, agent, kernel }) => (
          <RequestRow key={id} requestId={id} picker={picker}>
            <span className="tabular-nums text-fg-subtle">{fmtClock(at)}</span>
            <span>
              {agent.id === null ? (
                agent.name
              ) : (
                <ChatLink runId={runId} id={agent.id}>
                  {agent.name}
                </ChatLink>
              )}
            </span>
            {kernel.map(text => (
              <span key={text} className="rounded-control border border-line px-1.5 text-fg-muted">
                {text}
              </span>
            ))}
          </RequestRow>
        ))}
      </ul>
    </details>
  )
}

/** A button that opens something in the side panel, and stays marked while the panel shows it. */
const PanelButton = ({
  isOpen,
  onClick,
  children,
}: {
  isOpen: boolean
  onClick: () => void
  children: ReactNode
}) => (
  <button
    type="button"
    aria-current={isOpen ? 'true' : undefined}
    className={runBtn({ size: 'xs', variant: isOpen ? 'primary' : 'default' })}
    onClick={onClick}
  >
    {children}
  </button>
)

/** A line about a request, with its button in the same place at the right of every line. */
const RequestRow = ({
  requestId,
  picker: { openId, onShow },
  children,
}: {
  /** Null: there is no request to show. */
  requestId: string | null
  picker: RequestPicker
  children: ReactNode
}) => {
  const isOpen = requestId !== null && requestId === openId
  return (
    <li className={cn('flex items-baseline gap-3 px-2.5 py-1', isOpen && 'bg-press')}>
      <div className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-3 [overflow-wrap:anywhere]">
        {children}
      </div>
      {requestId !== null && (
        <PanelButton isOpen={isOpen} onClick={() => onShow(requestId)}>
          {say('showRequest')}
        </PanelButton>
      )}
    </li>
  )
}

const Reason = ({ reason: { text, code } }: { reason: ReasonText }) => (
  <span>
    <Explained text={text} code={code} />
  </span>
)

function FactList({
  runId,
  facts: { text, items },
  picker,
}: {
  runId: string
  facts: KnownVulnFacts
  picker: RequestPicker
}) {
  return (
    <Block title={text}>
      {/* As wide as a group of requests with its border, whose lines have the same space at each end. */}
      {items.length > 0 && (
        <ul className="m-0 -ml-2.5 flex max-w-[910px] list-none flex-col p-0 pr-px">
          {items.map(({ text: fact, reason, note, requestId, reviewId }, index) => (
            <RequestRow key={index} requestId={requestId} picker={picker}>
              <span>{fact}</span>
              {reason !== null && <Reason reason={reason} />}
              {note !== null && <span className="text-fg-muted">{note}</span>}
              {reviewId !== null && (
                <ChatLink runId={runId} id={reviewId}>
                  {say('openReview')}
                </ChatLink>
              )}
            </RequestRow>
          ))}
        </ul>
      )}
    </Block>
  )
}

function ShownPanel({
  runId,
  shown,
  onClose,
}: {
  runId: string
  shown: Shown
  onClose: () => void
}) {
  const title = shown.kind === 'answer' ? say('answer') : say('exchange')
  return (
    <div className="absolute inset-0 z-[3] flex flex-col bg-panel">
      <header className="flex h-9 flex-none items-center gap-2 border-b border-line-2 bg-sunk pl-3.5 pr-1.5 text-[12.5px]">
        <span className="min-w-0 flex-1 truncate font-medium text-fg">{title}</span>
        <button
          type="button"
          aria-label="Close"
          className={runIconBtn({ size: 'sm' })}
          onClick={onClose}
        >
          <Icon name="x" size={13} />
        </button>
      </header>
      <div
        role="region"
        aria-label={title}
        tabIndex={0}
        className="flex min-h-0 flex-1 flex-col gap-4 overflow-auto p-3.5 outline-none"
      >
        {shown.kind === 'answer' ? (
          <Answer path={pathOf(runId, shown.caseId, 'answer')} />
        ) : (
          <Exchange path={pathOf(runId, shown.caseId, 'requests', shown.id)} />
        )}
      </div>
    </div>
  )
}

function Answer({ path }: { path: string }) {
  const state = useJson<KnownVulnAnswer>(path)
  if (state.kind !== 'ready') return <Waiting state={state} />
  const { note, ref, text } = state.data
  return (
    <>
      {ref !== null && <Route text={ref} />}
      {note !== null && <p className={NOTE}>{note}</p>}
      {text !== null && <pre className={PRE}>{text}</pre>}
    </>
  )
}

function Exchange({ path }: { path: string }) {
  const state = useJson<KnownVulnExchange>(path)
  if (state.kind !== 'ready') return <Waiting state={state} />
  const { route, status, request, response } = state.data
  return (
    <>
      <p className="m-0 text-[12.5px]">
        <span className="font-mono text-[12px] [overflow-wrap:anywhere]">{route}</span> · {status}
      </p>
      <Body title={say('requestBody')} body={request} />
      <Body title={say('responseBody')} body={response} />
    </>
  )
}

const Waiting = ({
  state,
}: {
  state: { readonly kind: 'loading' } | { readonly kind: 'failed'; readonly message: string }
}) => <p className={NOTE}>{state.kind === 'loading' ? say('loading') : state.message}</p>

function Body({ title, body }: { title: string; body: SavedBody }) {
  const text = useMemo(() => (body.kind === 'text' ? indentedJson(body.text) : ''), [body])
  return (
    <Block title={title}>
      {body.kind === 'none' ? (
        <p className={NOTE}>{body.reason}</p>
      ) : (
        <>
          {body.note !== null && <p className={NOTE}>{body.note}</p>}
          <pre className={PRE}>{text}</pre>
        </>
      )}
    </Block>
  )
}
