// Overlay expected targets for `kovo inspect serve`, matched by the server over the WHOLE run DB (`overlayCoverage` in
// `../dev-mode.tsx`), never over the browser's newest-500 exchange window. A target opens its first matched exchange, or
// (when none was recorded) its rejected snapshots in the counterfactual why; every rejected operation has its own link.
import { inspectApi, useInspectQuery, type InspectTargetCoverage } from '../dev-mode.tsx'
import { LinkRow, Tag } from '../display.tsx'
import { fmtN, plural } from '../format.ts'
import { useLinks } from '../nav.tsx'
import { cn, runBtn } from '../tw.ts'
import { originOf } from '../../../shared/inspect-view.ts'

function TargetRow({ c, onWhy }: { c: InspectTargetCoverage; onWhy: (opId: string) => void }) {
  const links = useLinks()
  const t = c.target
  const label = `${t.method} ${t.origin === null ? '' : originOf(t.origin)}${t.pathAndQuery}`
  const reached = c.hits > 0
  const exchangeId = c.sampleExchangeIds[0]
  const rejectedOp = c.rejects.operations[0]
  const open =
    exchangeId !== undefined
      ? () => links.exchange(exchangeId)
      : rejectedOp !== undefined
        ? () => onWhy(rejectedOp.opId)
        : null
  const facts = [
    plural(c.hits, 'exchange'),
    c.statuses.join(', '),
    c.personas.map(p => p ?? 'anonymous').join(', '),
    c.leadIds.length > 0 && plural(c.leadIds.length, 'lead'),
    c.rejects.count > 0 && plural(c.rejects.count, 'rejection'),
    t.note,
  ]
    .filter(Boolean)
    .join(' · ')
  const tag = (
    <Tag tone={reached ? 'accent' : 'warn'} className="flex-none">
      {reached ? 'Reached' : 'Missed'}
    </Tag>
  )
  const name = <span className="font-mono text-[12px] text-fg">{label}</span>
  return (
    <div data-testid="dev-target" data-state={reached ? 'reached' : 'missed'} className="mb-1">
      {open ? (
        <LinkRow
          glyph={tag}
          sub={facts}
          trailing="chevR"
          onClick={open}
          title={[label, ...c.leadIds.map(id => `lead ${id}`)].join('\n')}
        >
          {name}
        </LinkRow>
      ) : (
        <div className="flex min-w-0 items-start gap-2 py-1.5 text-[12px]" title={label}>
          {tag}
          <span className="min-w-0 flex-1">
            {name}
            <small className="block text-[11.5px] leading-4 text-fg-subtle">{facts}</small>
          </span>
        </div>
      )}
      {c.rejects.operations.length > 0 && (
        <div className="flex min-w-0 flex-wrap gap-1">
          {c.rejects.operations.map(op => (
            <button
              key={op.opId}
              type="button"
              data-testid="dev-target-why"
              className={cn(runBtn({ variant: 'ghost', size: 'xs' }), 'min-w-0 max-w-full')}
              title={`Explain ${plural(op.count, 'rejection')} of ${op.opId}`}
              onClick={() => onWhy(op.opId)}
            >
              <span className="truncate">
                Why {fmtN(op.count)}× {op.opId}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

/** Every expected target of the loaded overlay, in overlay order. */
export function DevOverlayTargets({
  runId,
  onWhy,
}: {
  runId: string
  onWhy: (opId: string) => void
}) {
  const q = useInspectQuery(`overlay-coverage:${runId}`, () => inspectApi.overlayCoverage(runId))
  if (q.kind === 'idle' || q.kind === 'loading')
    return <p className="text-fg-subtle!">Matching expected targets…</p>
  if (q.kind === 'error') return <p className="text-danger!">{q.detail}</p>
  if (q.kind === 'missing') return <p className="text-danger!">Run not found in the run DB.</p>
  if (q.result.kind === 'none') return null
  const { targets, unattributedRejects } = q.result
  return (
    <div className="mb-2" data-testid="dev-targets">
      {targets.map((c, i) => (
        <TargetRow key={i} c={c} onWhy={onWhy} />
      ))}
      {unattributedRejects > 0 && (
        <p className="text-fg-subtle!">
          {plural(unattributedRejects, 'rejection')} of this run name no HTTP operation, so no
          target counts them.
        </p>
      )}
    </div>
  )
}
