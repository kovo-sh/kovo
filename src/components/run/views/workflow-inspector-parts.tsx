// Workflow inspector shared parts (split from `workflow-inspector.tsx`): class tokens, origin/finding/fact
// rows, lineage links, the cancel-step footer, worker link copy, and exchange rows.
import { useState } from 'react'
import type { ReactNode } from 'react'
import { useRun, useRunModel } from '../data.tsx'
import { FindingTitle, HostLabel, LinkRow, Tag } from '../display.tsx'
import { isRunFinished } from '../../../shared/run-status.ts'
import { isCancelableStepStatus } from '../../../step-status.ts'
import { fmtN, host } from '../format.ts'
import { SevGlyph, StatusGlyph } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import { normFStatus, stepLabel } from '../meta.ts'
import { aggStatus } from '../model.ts'
import type { ChainStep, Fact, FindingRow } from '../model.ts'
import { useLinks, useNav } from '../nav.tsx'
import { ExchangeLink, PaneFooter } from '../pane.tsx'
import { useToast } from '../toast.tsx'
import { cn, runBtn, runIconBtn, RW } from '../tw.ts'
import type { WfLayout } from './workflow-layout.ts'

export const WF_H2 =
  'm-0 mb-3 break-words text-[15px] font-semibold leading-[22px] tracking-[-0.012em] text-fg'
export const WF_META = 'mb-2.5 flex flex-wrap gap-1.5'
export const WF_CHIP =
  'inline-flex h-5 cursor-pointer items-center gap-[3px] rounded-[5px] border-0 bg-transparent px-1.5 font-sans text-[11px] font-normal text-fg-subtle shadow-[inset_0_0_0_1px_var(--line-2)] transition-[background-color,color] duration-[var(--d1)] hover:bg-hover hover:text-fg'
export const WF_SPIN =
  'size-3 flex-none rounded-full border-[1.5px] border-line-strong border-t-fg-muted animate-spin'
export const WF_LOAD = 'my-3.5 flex items-center gap-2 text-[12.5px] text-fg-subtle'
export const WF_NONE = 'my-3 text-[12.5px] text-fg-subtle'
const WF_MORE = 'my-1 mb-2! text-[12px]! text-fg-subtle!'
export const WF_PRE_JSON = cn(RW.pre, 'my-1.5 mb-1 max-h-[260px] text-[11.5px] leading-[17px]')
const WF_ORIGINS =
  'rw-wrap min-w-0 font-mono text-[11.5px] whitespace-normal [overflow-wrap:anywhere]'

/** Comma-joined origin hosts that wrap between hosts, never inside one; an over-long host ellipsizes. */
export function OriginList({
  origins,
  max = 6,
  title,
}: {
  origins: readonly string[]
  max?: number
  title?: string
}) {
  const shown = origins.slice(0, max)
  return (
    <span className={WF_ORIGINS} title={title}>
      {shown.map((o, i) => (
        <span key={o + i}>
          <span
            className="inline-block max-w-full truncate whitespace-nowrap align-bottom"
            title={o}
          >
            {host(o)}
          </span>
          {i < shown.length - 1 ? ', ' : ''}
        </span>
      ))}
      {origins.length > max && (
        <span className="whitespace-nowrap text-fg-subtle">
          {' +' + fmtN(origins.length - max)}
        </span>
      )}
    </span>
  )
}

/** Failed worker reason, surfaced under the title (clamped, expandable). */
export function FailureCallout({ text }: { text: string }) {
  const [full, setFull] = useState(false)
  const long = text.length > 220 || text.split('\n').length > 3
  return (
    <div
      role="alert"
      data-worker-failure=""
      className="mb-3 rounded-[7px] bg-danger-soft px-2.5 py-2 text-[12.5px] leading-[19px] text-fg shadow-[inset_0_0_0_1px_color-mix(in_oklch,var(--danger)_35%,transparent)]"
    >
      <p
        className={cn('m-0 whitespace-pre-wrap [overflow-wrap:anywhere]', !full && 'line-clamp-3')}
      >
        {text}
      </p>
      {long && (
        <button
          type="button"
          className={cn(runBtn({ variant: 'link' }), 'mt-1 text-[12px]')}
          aria-expanded={full}
          onClick={() => setFull(f => !f)}
        >
          {full ? 'Show less' : 'Show full error'}
        </button>
      )}
    </div>
  )
}
export const WF_TG = 'inline-flex size-3.5 items-center justify-center'
export const WF_CTX = 'flex flex-col divide-y divide-dashed divide-line'
const WF_CTX_ITEM = 'grid grid-cols-[18px_minmax(0,1fr)] gap-2 py-[7px] text-[12px] leading-[18px]'

export function FindingRows({ list, max = 10 }: { list: readonly FindingRow[]; max?: number }) {
  const links = useLinks()
  return (
    <>
      {list.slice(0, max).map(f => (
        <LinkRow
          key={f.id}
          glyph={
            <span className="inline-flex gap-1.5">
              <SevGlyph sev={f.severity} />
              <StatusGlyph status={normFStatus(f.status)} />
            </span>
          }
          right={
            f.origin ? (
              <span className="font-mono text-[12px]" title={f.origin}>
                <HostLabel host={host(f.origin)} quiet max={28} />
              </span>
            ) : null
          }
          trailing={null}
          onClick={() => links.finding(f.id)}
        >
          <FindingTitle title={f.title} />
        </LinkRow>
      ))}
      {list.length > max && <p className={WF_MORE}>+{list.length - max} more</p>}
    </>
  )
}

/** Up/downstream link row: a worker or a stack, labelled by how it connects. */
export function LineageRow({ L, id, other }: { L: WfLayout; id: string; other: string }) {
  const model = useRunModel()
  const nav = useNav()
  const e = L.edges.find(
    x => (x.from === other && x.to === id) || (x.from === id && x.to === other),
  )
  const n = L.byId.get(other)
  const stack = n?.kind === 'stack'
  const a = model.workerById.get(other)
  const title = stack ? n!.g!.title + ' × ' + n!.members!.length : (a?.title ?? other)
  const status = stack ? aggStatus(n!.members!) : (a?.status ?? 'complete')
  return (
    <LinkRow
      glyph={<StatusGlyph status={status} />}
      right={(e?.kind === 'causal' ? 'via facts' : 'handoff') + (e && e.n > 1 ? ' · ' + e.n : '')}
      trailing={null}
      onClick={() =>
        nav.select(stack ? { kind: 'stack', id: other } : { kind: 'worker', id: other }, {
          push: true,
        })
      }
    >
      {title}
    </LinkRow>
  )
}

export function FactItem({ f }: { f: Fact }) {
  const model = useRunModel()
  const links = useLinks()
  const [open, setOpen] = useState(false)
  return (
    <div className={WF_CTX_ITEM}>
      <span className="pt-0.5 text-fg-subtle">
        <Icon name="fact" />
      </span>
      <div className="min-w-0">
        <div className="text-[11.5px] text-fg-subtle">
          <b className="font-medium text-fg-muted">{f.kind}</b> ·{' '}
          <span className="font-mono text-[11.5px]">{host(f.origin)}</span>
          {f.tainted && <Tag className="ml-1.5 h-4 text-danger">tainted</Tag>}
        </div>
        <div className="line-clamp-3 text-fg-muted">{f.summary}</div>
        <div className="mt-[5px] flex flex-wrap gap-1">
          {f.exchangeIds.slice(0, 6).map(x => {
            const ex = model.exchangeById.get(x)
            const label = ex
              ? `${ex.method} ${ex.pathAndQuery.length > 28 ? ex.pathAndQuery.slice(0, 27) + '…' : ex.pathAndQuery} · ${ex.status}`
              : 'HTTP exchange'
            const tip = ex
              ? `${ex.method} ${ex.origin}${ex.pathAndQuery} (${ex.status}) · ID ${x}`
              : `Open HTTP exchange · ID ${x}`
            return (
              <button
                key={x}
                type="button"
                className={WF_CHIP}
                onClick={() => links.exchange(x)}
                title={tip}
              >
                {label}
                <Icon name="arrowR" size={10} />
              </button>
            )
          })}
          {f.evidenceIds.slice(0, 6).map(x => {
            const ev = model.evidenceById.get(x)
            const rawTitle = ev?.title ?? 'Evidence record'
            const label = rawTitle.length > 30 ? rawTitle.slice(0, 29) + '…' : rawTitle
            const tip = ev ? `${ev.title} (${ev.kind}) · ID ${x}` : `Open evidence · ID ${x}`
            return (
              <button
                key={x}
                type="button"
                className={WF_CHIP}
                onClick={() => links.evidence(x)}
                title={tip}
              >
                {label}
                <Icon name="ext" size={10} />
              </button>
            )
          })}
          <button
            type="button"
            className={WF_CHIP}
            onClick={() => setOpen(o => !o)}
            aria-expanded={open}
          >
            {open ? 'Hide data' : 'Data'}
            <Icon name={open ? 'chevU' : 'chevD'} size={10} />
          </button>
        </div>
        {open && <pre className={WF_PRE_JSON}>{JSON.stringify(f.data, null, 2)}</pre>}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------- cancel step

function useCancelStep(step: ChainStep | undefined) {
  const { detail, send } = useRun()
  const toast = useToast()
  const [pending, setPending] = useState<string | null>(null)
  const can =
    !!step &&
    isCancelableStepStatus(step.status) &&
    !isRunFinished(detail.run, detail.activity) &&
    pending !== step.id
  const cancel = () => {
    if (!step) return
    setPending(step.id)
    void send({ action: 'cancel_step', stepId: step.id }).then(
      () => {
        setPending(null)
        toast.show('Step #' + step.seq + ' canceled', { sub: step.title, icon: 'stop' })
      },
      (e: unknown) => {
        setPending(null)
        toast.show(e instanceof Error ? e.message : 'Could not cancel step.', { tone: 'error' })
      },
    )
  }
  return { can, cancel, pending: !!step && pending === step.id }
}

export function CancelFooter({ step, label }: { step: ChainStep; label?: ReactNode }) {
  const c = useCancelStep(step)
  if (!c.can && !c.pending) return null
  return (
    <PaneFooter
      stamped={
        c.pending ? (
          <>
            <Icon name="stop" />
            Canceling step #{step.seq}…
          </>
        ) : undefined
      }
    >
      <span className="min-w-0 truncate text-[12px] text-fg-subtle">
        {label ?? (
          <>
            Step #{step.seq} · {stepLabel(step.status, 'step')}
          </>
        )}
      </span>
      <span className="flex-1" />
      <button
        type="button"
        className={runBtn()}
        onClick={c.cancel}
        title="Cancel this chain step (the worker stops and the step is not retried)"
      >
        <Icon name="stop" />
        Cancel step
      </button>
    </PaneFooter>
  )
}

/** Copies a shareable deep link to this worker (the in-pane view is already the full view). */
export function CopyWorkerLink({ runId, workerId }: { runId: string; workerId: string }) {
  const toast = useToast()
  const copy = () => {
    const url = `${window.location.origin}/runs/${encodeURIComponent(runId)}/workers/${encodeURIComponent(workerId)}`
    if (!navigator.clipboard?.writeText) {
      toast.show('Could not copy to clipboard', { tone: 'error' })
      return
    }
    void navigator.clipboard.writeText(url).then(
      () => toast.show('Worker link copied', { icon: 'copy' }),
      () => toast.show('Could not copy to clipboard', { tone: 'error' }),
    )
  }
  return (
    <button
      type="button"
      className={cn(runIconBtn(), 'flex-none')}
      title="Copy worker link"
      aria-label="Copy worker link"
      data-testid="worker-copy-link"
      onClick={copy}
    >
      <Icon name="copy" />
    </button>
  )
}

export function ExchangeRows({ list }: { list: readonly { id: string }[] }) {
  return (
    <>
      {list.slice(0, 40).map(e => (
        <ExchangeLink key={e.id} id={e.id} />
      ))}
      {list.length > 40 && <p className={WF_MORE}>+{list.length - 40} more in Exchanges</p>}
    </>
  )
}
