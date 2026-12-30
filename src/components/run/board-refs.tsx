// Board timeline building blocks shared by board posts and thread messages: the collapsible
// message body (light Markdown) and the inline detail card for a referenced fact / exchange / finding / step.
import { useState } from 'react'
import type { ReactNode } from 'react'
import { parseBoardMarkdown } from './board-markdown.ts'
import type { BoardInline } from './board-markdown.ts'
import { useRunModel } from './data.tsx'
import { host, short } from './format.ts'
import { Icon } from './icons.tsx'
import { stepLabel, stLabel } from './meta.ts'
import { useLinks, useNav } from './nav.tsx'
import { cn, runBtn } from './tw.ts'

export type RefKind = 'fact' | 'exchange' | 'finding' | 'step'

const inlineNodes = (inline: readonly BoardInline[]): ReactNode[] =>
  inline.map((part, i) => {
    if (part.kind === 'text') return part.text
    if (part.kind === 'strong')
      return (
        <b key={i} className="font-medium text-fg">
          {part.text}
        </b>
      )
    return (
      <code key={i} className="rounded-[4px] bg-sunk px-1 font-mono text-[11.5px]">
        {part.text}
      </code>
    )
  })

function FormattedText({ text }: { text: string }) {
  return parseBoardMarkdown(text).map((block, i) => {
    switch (block.kind) {
      case 'heading':
        return (
          <div key={i} className="mt-1 font-medium text-fg first:mt-0">
            {inlineNodes(block.inline)}
          </div>
        )
      case 'item':
        return (
          // A plain block with a hanging indent: the line clamp of a long post does not count lines inside a flex row.
          <div key={i} className={cn('-indent-3.5', block.depth > 0 ? 'pl-7' : 'pl-3.5')}>
            <span className="text-fg-subtle">{block.marker}</span> {inlineNodes(block.inline)}
          </div>
        )
      case 'code':
        return (
          <pre
            key={i}
            className="m-0 my-1 whitespace-pre-wrap rounded-[5px] bg-sunk px-2 py-1 font-mono text-[11.5px] leading-[17px] [overflow-wrap:anywhere]"
          >
            {block.text}
          </pre>
        )
      case 'paragraph':
        return (
          <div key={i} className="mt-1 first:mt-0">
            {inlineNodes(block.inline)}
          </div>
        )
    }
  })
}

/** `plain`: the operator's own words, shown as typed. */
export function MessageBody({
  text,
  plain,
  muted,
  tainted,
}: {
  text: string
  plain?: boolean
  muted?: boolean
  tainted?: boolean
}) {
  const long = text.length > 320
  const [open, setOpen] = useState(false)
  return (
    <>
      <div
        className={cn(
          'mt-0.5 whitespace-pre-wrap break-words text-[12.5px] leading-[19px]',
          tainted
            ? 'text-fg-subtle line-through decoration-fg-faint'
            : muted
              ? 'text-fg-subtle'
              : 'text-fg-muted',
          long && !open && 'line-clamp-4',
        )}
      >
        {plain ? text : <FormattedText text={text} />}
      </div>
      {long && (
        <button
          type="button"
          className={cn(runBtn({ variant: 'link', size: 'none' }), 'mt-0.5')}
          onClick={() => setOpen(!open)}
        >
          {open ? 'Show less' : 'Show more'}
        </button>
      )}
    </>
  )
}

/** Inline detail for a referenced fact / exchange / finding / step, with a cross-link. */
export function RefDetail({ kind, id }: { kind: RefKind; id: string }) {
  const model = useRunModel()
  const links = useLinks()
  const nav = useNav()
  const linkClass = cn(
    runBtn({ variant: 'link', size: 'none' }),
    'mt-1 flex items-start justify-start gap-1.5 text-left',
  )
  let body: ReactNode
  if (kind === 'fact') {
    const f = model.factById.get(id)
    const w = f ? model.workerById.get(f.assignmentId) : undefined
    body = f ? (
      <>
        <b className="font-medium text-fg">
          {f.kind} · <span className="font-mono text-[12px]">{host(f.origin)}</span>
        </b>
        <p className="m-0 mt-0.5 text-fg-muted">
          {f.summary}
          {f.tainted ? ' (tainted by scope revocation)' : ''}
        </p>
        {w && (
          <button type="button" className={linkClass} onClick={() => links.worker(w.id)}>
            <Icon name="workflow" />
            Recorded by {w.title}
          </button>
        )}
      </>
    ) : (
      <p className="m-0 text-fg-subtle">Fact {short(id)} is not loaded in this run.</p>
    )
  } else if (kind === 'exchange') {
    const x = model.exchangeById.get(id)
    body = (
      <>
        {x ? (
          <>
            <b className="font-mono text-[12px] font-medium text-fg">
              {x.method} {host(x.origin)}
              {x.pathAndQuery}
            </b>
            <p className="m-0 mt-0.5 text-fg-muted">
              HTTP {x.status} · {x.mediaType || 'unknown type'} · {x.personaHandle ?? 'anonymous'}
            </p>
          </>
        ) : (
          <p className="m-0 text-fg-subtle">
            Exchange {short(id)} is outside the loaded window; it opens by id.
          </p>
        )}
        <button type="button" className={linkClass} onClick={() => links.exchange(id)}>
          <Icon name="exchanges" />
          Open in Exchanges
        </button>
      </>
    )
  } else if (kind === 'finding') {
    const f = model.findingById.get(id)
    body = f ? (
      <>
        <b className="font-medium text-fg">{f.title}</b>
        <p className="m-0 mt-0.5 text-fg-muted">
          {stLabel(f.status)} · {f.severity}
          {f.category ? ' · ' + f.category : ''}
        </p>
        <button type="button" className={linkClass} onClick={() => links.finding(f.id)}>
          <Icon name="findings" />
          Open finding
        </button>
      </>
    ) : (
      <p className="m-0 text-fg-subtle">Finding {short(id)} is not loaded.</p>
    )
  } else {
    const s = model.stepById.get(id)
    body = s ? (
      <>
        <b className="font-medium text-fg">
          Step #{s.seq} · {s.title}
        </b>
        <p className="m-0 mt-0.5 text-fg-muted">
          {stepLabel(s.status, 'step')} · {s.hypothesis}
        </p>
        <button
          type="button"
          className={linkClass}
          onClick={() =>
            s.assignedWorkerId
              ? links.worker(s.assignedWorkerId)
              : nav.open('workflow', { kind: 'step', id: s.id })
          }
        >
          <Icon name="workflow" />
          Open in Workflow
        </button>
      </>
    ) : (
      <p className="m-0 text-fg-subtle">Chain step {short(id)} is not loaded.</p>
    )
  }
  return (
    <div
      className="mt-1.5 rounded-[7px] bg-sunk px-2.5 py-2 text-[12px] leading-[18px] shadow-[inset_0_0_0_1px_var(--line)] [overflow-wrap:anywhere]"
      data-testid="board-ref-detail"
    >
      {body}
    </div>
  )
}
