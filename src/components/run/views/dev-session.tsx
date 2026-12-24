// Developer session inspector for `kovo inspect serve` (`?sel=session:<workerId>`, optionally `/<toolCallId>` to focus
// one tool call). Registered as an inspector kind only (no rail view), so any view can open it; it renders the generic
// `FallbackInspector` unless inspect dev mode is on (normal `kovo serve` shows zero dev chrome).
//
// Everything is read through the unclipped `inspectApi` fetchers in `../dev-mode.tsx` (the one UI path to the inspect API):
//   - every turn of the worker's session (thinking / text / tool calls paired with their results), with usage, tokens,
//     cost, latency and per-session totals, plus a stop-reason banner when the run / worker / last turn ended early;
//   - tool call -> explore round -> exchange (`?sel=exchange:<id>`) and finding / lead (`?sel=finding:<id>`) links;
//   - the cross-worker run timeline with kind + worker filters and per-event deep links;
//   - inline counterfactual `kovo-why` diagnostics over the run's kernel-input snapshots.
import { useEffect, useRef, useState } from 'react'
import type { RunStatus, WorkerStatus } from '../../../domain.ts'
import { assertNever, isCanonicalRunStatus, WORKER_STATUSES } from '../../../shared/run-status.ts'
import { useRunModel, useVerdict } from '../data.tsx'
import { EmptyState, LinkRow, Props, Section, Skeleton, Tag } from '../display.tsx'
import {
  inspectApi,
  readRunSummaryCached,
  useInspectDevMode,
  useInspectQuery,
  type InspectQuery,
  type InspectTimelineEvent,
  type InspectToolCall,
  type InspectTurn,
  type InspectWhy,
} from '../dev-mode.tsx'
import { fmtEventKind, fmtFullDateTime, fmtN, fmtRel, plural } from '../format.ts'
import { Icon } from '../icons.tsx'
import { normFStatus, stLabel } from '../meta.ts'
import { useLinks } from '../nav.tsx'
import { FallbackInspector, PaneBody, PaneHeader } from '../pane.tsx'
import type { InspectorMap, InspectorProps } from '../pane.tsx'
import { cn, runBtn, RW } from '../tw.ts'
import { DevOverlaySummary, useOpenSession } from './dev-overlay.tsx'

const usd = (n: number) => `$${n.toFixed(4)}`
const BANNER =
  'mb-3 flex items-start gap-2 rounded-[7px] bg-warn-soft px-2.5 py-2 text-[12.5px] text-warn ' +
  'shadow-[inset_0_0_0_1px_var(--warn-line)]'
const PRE = cn(RW.pre, 'whitespace-pre-wrap break-words text-[11.5px] leading-[17px]')
const json = (v: unknown) => (typeof v === 'string' ? v : JSON.stringify(v, null, 2))
const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const text = (v: unknown) => (typeof v === 'string' && v.length > 0 ? v : null)

function QueryState({ q, what }: { q: InspectQuery<unknown>; what: string }) {
  if (q.kind === 'loading') return <Skeleton rows={3} />
  if (q.kind === 'error') return <p className="text-danger!">{q.detail}</p>
  if (q.kind === 'missing')
    return (
      <p className="text-fg-subtle!">
        No {what} recorded ({q.status}).
      </p>
    )
  return null
}

// ---------------------------------------------------------------- stop-reason banner

type ProviderStopReason =
  | 'pending'
  | 'stop'
  | 'length'
  | 'toolUse'
  | 'error'
  | 'aborted'
  | 'deferred'
const PROVIDER_STOP_REASONS: readonly ProviderStopReason[] = [
  'pending',
  'stop',
  'length',
  'toolUse',
  'error',
  'aborted',
  'deferred',
]
const isProviderStop = (v: string): v is ProviderStopReason =>
  PROVIDER_STOP_REASONS.some(r => r === v)
const isWorkerStatus = (v: string): v is WorkerStatus => WORKER_STATUSES.some(s => s === v)

function runStop(status: RunStatus): string | null {
  switch (status) {
    case 'stopped':
      return 'The run was stopped.'
    case 'failed':
      return 'The run failed.'
    case 'budget_paused':
      return 'The run paused on its budget.'
    case 'waiting':
    case 'running':
    case 'paused':
    case 'complete':
      return null
    default:
      return assertNever(status, 'Unhandled RunStatus')
  }
}
function workerStop(status: WorkerStatus): string | null {
  switch (status) {
    case 'canceled':
      return 'This worker was canceled.'
    case 'failed':
      return 'This worker failed.'
    case 'queued':
    case 'running':
    case 'paused':
    case 'waiting_approval':
    case 'complete':
      return null
    default:
      return assertNever(status, 'Unhandled WorkerStatus')
  }
}
function turnStop(reason: ProviderStopReason, turn: number): string | null {
  switch (reason) {
    case 'length':
      return `Turn ${turn} hit the model output limit (stopReason length).`
    case 'error':
      return `Turn ${turn} ended with a provider error (stopReason error).`
    case 'aborted':
      return `Turn ${turn} was aborted (stopReason aborted).`
    case 'stop':
    case 'toolUse':
    case 'pending':
    case 'deferred':
      return null
    default:
      return assertNever(reason, 'Unhandled stop reason')
  }
}

/** Every recorded reason the run / worker / last turn ended early; an unrecognized value is shown, never dropped. */
function stopCauses(
  runStatus: string,
  workerStatus: string,
  last: InspectTurn | undefined,
): string[] {
  const out = [
    isCanonicalRunStatus(runStatus) ? runStop(runStatus) : `Unrecognized run status ${runStatus}.`,
    isWorkerStatus(workerStatus)
      ? workerStop(workerStatus)
      : `Unrecognized worker status ${workerStatus}.`,
  ]
  const r = last?.stopReason
  if (last && r != null)
    out.push(isProviderStop(r) ? turnStop(r, last.turn) : `Turn ${last.turn} stopReason ${r}.`)
  return out.filter((c): c is string => c !== null)
}

// ---------------------------------------------------------------- turns

function ToolCallCard({
  c,
  sessionId,
  focused,
}: {
  c: InspectToolCall
  sessionId: string
  focused: boolean
}) {
  const links = useLinks()
  const ref = useRef<HTMLDivElement>(null)
  const [open, setOpen] = useState(focused)
  const join = useInspectQuery(open ? `${sessionId}/${c.id}` : null, () =>
    inspectApi.toolCall(sessionId, c.id),
  )
  useEffect(() => {
    if (focused) ref.current?.scrollIntoView({ block: 'center' })
  }, [focused])
  const r = c.result
  return (
    <div
      ref={ref}
      data-testid="dev-tool-call"
      data-tool-call-id={c.id}
      className={cn(
        'mb-2 rounded-[7px] p-2 shadow-[inset_0_0_0_1px_var(--line)]',
        focused && 'shadow-[inset_0_0_0_1px_var(--accent-line)]',
      )}
    >
      <div className="mb-1 flex min-w-0 flex-wrap items-center gap-1.5 text-[12px]">
        <Tag mono>{c.name}</Tag>
        <span className="min-w-0 truncate font-mono text-[11.5px] text-fg-subtle" title={c.id}>
          {c.id}
        </span>
        <span className="ml-auto flex flex-none items-center gap-1.5">
          {r.kind === 'pending' ? (
            <Tag>no result</Tag>
          ) : (
            <>
              {r.isError && <Tag tone="warn">error</Tag>}
              {r.durationMs !== null && <Tag className="tabular-nums">{fmtN(r.durationMs)} ms</Tag>}
            </>
          )}
          <button
            type="button"
            className={runBtn({ variant: open ? 'default' : 'ghost', size: 'xs' })}
            onClick={() => setOpen(o => !o)}
          >
            Rounds
          </button>
        </span>
      </div>
      <pre className={PRE} data-raw-text>
        {json(c.arguments)}
      </pre>
      {r.kind === 'returned' && (
        <pre className={cn(PRE, 'mt-1')} data-raw-text data-testid="dev-tool-result">
          {r.text || json(r.content)}
        </pre>
      )}
      {open && (
        <div className="mt-1.5">
          <QueryState q={join} what="tool call join" />
          {join.kind === 'ok' &&
            join.result.rounds.length === 0 &&
            join.result.visits.length === 0 && (
              <p className="text-fg-subtle!">
                No explore round or browser visit cites this tool call.
              </p>
            )}
          {join.kind === 'ok' &&
            join.result.rounds.map(rd => (
              <div key={`${rd.scratchRoot}#${rd.round}`} data-testid="dev-tool-round">
                <div className="text-[12px] text-fg-muted" title={rd.scratchRoot}>
                  Round {rd.round} · {rd.kind.replaceAll('_', ' ')}
                </div>
                {rd.exchangeIds.map(id => (
                  <LinkRow
                    key={id}
                    icon="exchanges"
                    trailing="chevR"
                    onClick={() => links.exchange(id)}
                  >
                    <span className="font-mono text-[12px]" data-testid="dev-exchange-link">
                      {id}
                    </span>
                  </LinkRow>
                ))}
              </div>
            ))}
          {join.kind === 'ok' &&
            join.result.visits.map(v => (
              <div
                key={`${v.scratchRoot}#${v.visitId}`}
                className="text-[12px] text-fg-muted"
                title={v.scratchRoot}
              >
                Browser visit {v.visitId} · {plural(v.frames, 'frame')} ·{' '}
                {v.kind.replaceAll('_', ' ')}
              </div>
            ))}
        </div>
      )}
    </div>
  )
}

function TurnCard({
  t,
  sessionId,
  focus,
}: {
  t: InspectTurn
  sessionId: string
  focus: string | null
}) {
  const u = t.usage
  const facts = [
    t.model,
    t.stopReason && `stop ${t.stopReason}`,
    t.durationMs !== null && `${fmtN(t.durationMs)} ms`,
    u &&
      `${fmtN(u.inputTokens)} in · ${fmtN(u.outputTokens)} out · ${fmtN(u.cacheReadTokens)} cached`,
    u && u.reasoningTokens !== null && `${fmtN(u.reasoningTokens)} reasoning`,
    u && usd(u.costUsd),
  ].filter((f): f is string => typeof f === 'string')
  return (
    <div
      className="mb-3 border-b border-line pb-2"
      data-testid="dev-session-turn"
      data-turn={t.turn}
    >
      <div className="mb-1.5 flex min-w-0 flex-wrap items-center gap-1.5">
        <b className="text-[12.5px] font-medium text-fg">Turn {t.turn}</b>
        {facts.map(f => (
          <Tag key={f} className="tabular-nums">
            {f}
          </Tag>
        ))}
      </div>
      {t.thinking.map((th, i) => (
        <details key={`th${i}`} className="mb-1.5 text-[12px] text-fg-muted">
          <summary className="cursor-pointer">Thinking · {fmtN(th.length)} chars</summary>
          <pre className={PRE} data-raw-text>
            {th}
          </pre>
        </details>
      ))}
      {t.text.map((tx, i) => (
        <pre key={`tx${i}`} className={cn(PRE, 'mb-1.5')} data-raw-text>
          {tx}
        </pre>
      ))}
      {t.toolCalls.map(c => (
        <ToolCallCard key={c.id} c={c} sessionId={sessionId} focused={focus === c.id} />
      ))}
    </div>
  )
}

// ---------------------------------------------------------------- timeline

function eventLinks(e: InspectTimelineEvent) {
  const d = e.detail.kind === 'json' && isObject(e.detail.value) ? e.detail.value : {}
  return {
    workerId: text(d.assignmentId) ?? text(d.workerId),
    exchangeId: text(d.exchangeId),
    findingId: text(d.findingId),
  }
}

function TimelineSection({ runId, workerId }: { runId: string; workerId: string }) {
  const links = useLinks()
  const openSession = useOpenSession()
  const base = useRunModel().base
  const [kind, setKind] = useState('')
  const [mine, setMine] = useState(false)
  const all = useInspectQuery(`${runId}|*`, () =>
    inspectApi.timeline(runId, { kind: '', after: '' }),
  )
  const one = useInspectQuery(kind ? `${runId}|${kind}` : null, () =>
    inspectApi.timeline(runId, { kind, after: '' }),
  )
  const q = kind ? one : all
  const kinds = all.kind === 'ok' ? [...new Set(all.result.map(e => e.kind))].sort() : []
  const events =
    q.kind === 'ok' ? q.result.filter(e => !mine || eventLinks(e).workerId === workerId) : []
  return (
    <Section
      title="Run timeline"
      right={q.kind === 'ok' ? plural(events.length, 'event') : undefined}
    >
      <div data-testid="dev-timeline">
        <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
          <select
            className={cn(RW.fieldInput, 'h-6 w-auto text-[12px]')}
            aria-label="Event kind"
            value={kind}
            onChange={e => setKind(e.target.value)}
          >
            <option value="">All kinds</option>
            {kinds.map(k => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>
          <button
            type="button"
            className={runBtn({ variant: mine ? 'default' : 'ghost', size: 'xs' })}
            onClick={() => setMine(m => !m)}
          >
            This worker
          </button>
        </div>
        <QueryState q={q} what="events" />
        {events.map(e => {
          const l = eventLinks(e)
          return (
            <div
              key={e.id}
              className="flex min-h-[26px] min-w-0 items-center gap-2 text-[12px]"
              data-testid="dev-timeline-event"
              data-kind={e.kind}
            >
              <span
                className="w-[64px] flex-none font-mono tabular-nums text-fg-subtle"
                title={fmtFullDateTime(e.createdAt)}
                suppressHydrationWarning
              >
                {fmtRel(e.createdAt, base)}
              </span>
              <button
                type="button"
                className={cn(
                  runBtn({ variant: 'link', size: 'none' }),
                  'flex-none font-mono text-[11.5px]',
                )}
                title={`Open event #${e.id} in Activity`}
                onClick={() => links.event(e.id)}
              >
                {fmtEventKind(e.kind)}
              </button>
              <span className="min-w-0 flex-1 truncate text-fg-muted" title={e.message}>
                {e.message}
              </span>
              {l.workerId && l.workerId !== workerId && (
                <button
                  type="button"
                  className={runBtn({ variant: 'ghost', size: 'xs' })}
                  onClick={() => openSession(l.workerId!)}
                >
                  Session
                </button>
              )}
              {l.exchangeId && (
                <button
                  type="button"
                  className={runBtn({ variant: 'ghost', size: 'xs' })}
                  onClick={() => links.exchange(l.exchangeId!)}
                >
                  Exchange
                </button>
              )}
              {l.findingId && (
                <button
                  type="button"
                  className={runBtn({ variant: 'ghost', size: 'xs' })}
                  onClick={() => links.finding(l.findingId!)}
                >
                  Finding
                </button>
              )}
            </div>
          )
        })}
      </div>
    </Section>
  )
}

// ---------------------------------------------------------------- counterfactual why

function WhyReport({ w }: { w: InspectWhy }) {
  const a = w.analysis
  const clipped = w.matchedRows > w.snapshots + w.invalidSnapshots
  return (
    <div data-testid="dev-why-report">
      <Props
        rows={[
          [
            'Snapshots',
            `${fmtN(w.snapshots)} read · ${fmtN(w.invalidSnapshots)} invalid · ` +
              `${fmtN(w.matchedRows)} matched${clipped ? ' (limit clipped)' : ''}`,
          ],
          [
            'Rejected',
            `${fmtN(a.totalRejected)} · ${fmtN(a.unexplained)} unexplained · ${fmtN(a.unsupported)} unsupported`,
          ],
          [
            'Kernel drift',
            `${fmtN(a.replayDrift)} replay drift · ${fmtN(a.nowConfirmed)} now confirm`,
          ],
          [
            'Evaluations',
            `${fmtN(a.kernelEvaluations)} in ${fmtN(a.elapsedMs)} ms` +
              (a.skippedOverBudget ? ` · ${fmtN(a.skippedOverBudget)} skipped over budget` : ''),
          ],
        ]}
      />
      {w.unlocks.map(u => (
        <div
          key={u.editSet.join('+')}
          className="mb-1 text-[12px] text-fg-muted"
          data-testid="dev-why-unlock"
        >
          <span className="font-mono text-fg">{u.editSet.join(' + ')}</span> unlocks{' '}
          {fmtN(u.unlockedCount)} of {fmtN(u.totalRejected)}
          {u.sampleOpIds.length > 0 && (
            <span className="text-fg-subtle"> · {u.sampleOpIds.join(', ')}</span>
          )}
        </div>
      ))}
      {w.rejectTuples.map(r => (
        <div
          key={`${r.oracle}|${r.opId}|${r.failedStage}|${r.reasonCode}`}
          className="flex min-w-0 gap-2 font-mono text-[11.5px] text-fg-muted"
          data-testid="dev-why-reject"
        >
          <span className="flex-none text-fg">{r.oracle}</span>
          <span className="min-w-0 flex-1 truncate" title={r.opId}>
            {r.opId}
          </span>
          <span className="flex-none">
            {r.failedStage}/{r.reasonCode}
          </span>
          <span className="flex-none tabular-nums">×{fmtN(r.count)}</span>
        </div>
      ))}
    </div>
  )
}

/** `presetOp` (an overlay target's rejected operation) runs the query on mount and scrolls to it. */
function WhySection({ runId, presetOp }: { runId: string; presetOp: string | null }) {
  const ref = useRef<HTMLDivElement>(null)
  const [oracle, setOracle] = useState('')
  const [op, setOp] = useState(presetOp ?? '')
  const [key, setKey] = useState<string | null>(presetOp === null ? null : `${runId}||${presetOp}`)
  useEffect(() => {
    if (presetOp !== null) ref.current?.scrollIntoView({ block: 'start' })
  }, [presetOp])
  const q = useInspectQuery(key, () =>
    inspectApi.why(runId, { oracle: oracle.trim(), op: op.trim() }),
  )
  return (
    <Section title="Counterfactual why">
      <div ref={ref} data-testid="dev-why">
        <form
          className="mb-1.5 flex flex-wrap items-center gap-1.5"
          onSubmit={e => {
            e.preventDefault()
            setKey(`${runId}|${oracle.trim()}|${op.trim()}`)
          }}
        >
          <input
            className={cn(RW.fieldInput, 'h-6 w-[120px] text-[12px]')}
            placeholder="oracle"
            aria-label="Why oracle filter"
            value={oracle}
            onChange={e => setOracle(e.target.value)}
          />
          <input
            className={cn(RW.fieldInput, 'h-6 min-w-0 flex-1 text-[12px]')}
            placeholder="operation contains"
            aria-label="Why operation filter"
            value={op}
            onChange={e => setOp(e.target.value)}
          />
          <button type="submit" className={runBtn({ variant: 'ghost', size: 'xs' })}>
            Run why
          </button>
        </form>
        {key === null ? (
          <p className="text-fg-subtle!">
            Replays the run’s rejected kernel-input snapshots under counterfactual edits.
          </p>
        ) : q.kind === 'ok' ? (
          <WhyReport w={q.result} />
        ) : (
          <QueryState q={q} what="kernel-input snapshots" />
        )}
      </div>
    </Section>
  )
}

// ---------------------------------------------------------------- inspector

function SessionInspectorBody({ workerId, focus }: { workerId: string; focus: string | null }) {
  const model = useRunModel()
  const links = useLinks()
  const runId = model.detail.run.id
  // Each overlay click remounts the why section with its operation, even when the same one is clicked twice.
  const [why, setWhy] = useState<{ op: string; n: number } | null>(null)
  const summary = useInspectQuery(`summary:${runId}`, () => readRunSummaryCached(runId))
  const run = summary.kind === 'ok' && summary.result.kind === 'found' ? summary.result.value : null
  const worker = run?.workers.find(w => w.workerId === workerId)
  const session = useInspectQuery(worker ? worker.sessionId : null, () =>
    inspectApi.session(worker!.sessionId),
  )
  const turns = session.kind === 'ok' && session.result.kind === 'read' ? session.result.turns : []
  const sum = (f: (t: InspectTurn) => number) => turns.reduce((n, t) => n + f(t), 0)
  const causes = worker && run ? stopCauses(run.status, worker.status, turns.at(-1)) : []
  const found = [...model.findingWorkers]
    .filter(([, ws]) => ws.includes(workerId))
    .map(([id]) => model.findingById.get(id))
    .filter(f => f !== undefined)
  const leads = useVerdict().leads.filter(
    l =>
      (l.findingId !== null && found.some(f => f.id === l.findingId)) ||
      l.trace.some(t => model.exchangeById.get(t.exchangeId)?.assignmentId === workerId),
  )
  return (
    <>
      <PaneHeader title="Session" sub={worker?.title ?? workerId} />
      <PaneBody>
        <div
          className={cn(RW.detail, 'pb-6 [overflow-wrap:anywhere]')}
          data-testid="dev-session-inspector"
        >
          {causes.length > 0 && (
            <div role="alert" data-testid="dev-stop-banner" className={BANNER}>
              <Icon name="alert" />
              <span className="min-w-0">{causes.join(' ')}</span>
            </div>
          )}
          <QueryState q={summary} what="run summary" />
          {summary.kind === 'ok' && !worker && (
            <EmptyState icon="workflow" title="Worker not found">
              No worker {workerId} in this run.
            </EmptyState>
          )}
          {worker && (
            <Props
              rows={[
                ['Worker', worker.title, () => links.worker(worker.workerId)],
                ['Status', `${worker.status} · ${worker.phase}`],
                ['Session', <span className="font-mono text-[12px]">{worker.sessionId}</span>],
                [
                  'Budget used',
                  `${plural(worker.turnsUsed, 'turn')} · ${plural(worker.requestsUsed, 'request')}`,
                ],
                ...(turns.length > 0
                  ? ([
                      [
                        'Tokens',
                        `${fmtN(sum(t => t.usage?.inputTokens ?? 0))} in · ` +
                          `${fmtN(sum(t => t.usage?.outputTokens ?? 0))} out · ` +
                          `${fmtN(sum(t => t.usage?.cacheReadTokens ?? 0))} cached`,
                      ],
                      [
                        'Cost · latency',
                        `${usd(sum(t => t.usage?.costUsd ?? 0))} · ${fmtN(sum(t => t.durationMs ?? 0))} ms`,
                      ],
                    ] as [string, string][])
                  : []),
              ]}
            />
          )}
          <DevOverlaySummary onWhy={op => setWhy(w => ({ op, n: (w?.n ?? 0) + 1 }))} />
          {found.length + leads.length > 0 && (
            <Section title="Findings & leads" right={found.length + leads.length}>
              {found.map(f => (
                <LinkRow
                  key={f.id}
                  icon="findings"
                  right={stLabel(normFStatus(f.status))}
                  onClick={() => links.finding(f.id)}
                >
                  <span data-testid="dev-finding-link">{f.title}</span>
                </LinkRow>
              ))}
              {leads.map(l => (
                <LinkRow
                  key={l.id}
                  icon="flag"
                  right={`lead · ${l.state}`}
                  onClick={
                    l.findingId !== null
                      ? () => links.finding(l.findingId!)
                      : l.trace[0]
                        ? () => links.exchange(l.trace[0]!.exchangeId)
                        : undefined
                  }
                >
                  <span data-testid="dev-lead-link">{l.title}</span>
                </LinkRow>
              ))}
            </Section>
          )}
          {worker && (
            <Section
              title="Turns"
              right={
                session.kind === 'ok' && session.result.kind === 'read'
                  ? plural(turns.length, 'turn')
                  : undefined
              }
            >
              <QueryState q={session} what="session" />
              {session.kind === 'ok' && session.result.kind === 'absent' && (
                <p className="text-fg-subtle!">No session DB at {session.result.path}.</p>
              )}
              {session.kind === 'ok' &&
                session.result.kind === 'read' &&
                (session.result.unreadableRows > 0 || session.result.orphanToolResults > 0) && (
                  <p className="text-warn!">
                    {plural(session.result.unreadableRows, 'unreadable row')} ·{' '}
                    {plural(session.result.orphanToolResults, 'orphan tool result')}
                  </p>
                )}
              {turns.map(t => (
                <TurnCard key={t.entryId} t={t} sessionId={worker.sessionId} focus={focus} />
              ))}
            </Section>
          )}
          <TimelineSection runId={runId} workerId={workerId} />
          <WhySection key={why?.n ?? 0} runId={runId} presetOp={why?.op ?? null} />
        </div>
      </PaneBody>
    </>
  )
}

function SessionInspector({ sel }: InspectorProps) {
  const mode = useInspectDevMode()
  if (mode.kind !== 'on') return <FallbackInspector sel={sel} />
  const slash = sel.id.indexOf('/')
  const workerId = slash < 0 ? sel.id : sel.id.slice(0, slash)
  return (
    <SessionInspectorBody
      key={sel.id}
      workerId={workerId}
      focus={slash < 0 ? null : sel.id.slice(slash + 1)}
    />
  )
}

export const devSessionInspectors: InspectorMap = { session: SessionInspector }
