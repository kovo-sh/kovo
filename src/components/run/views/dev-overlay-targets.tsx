// Overlay expected vulnerabilities (one funnel card each) and expected targets for `kovo inspect serve`, matched by the server over the WHOLE run DB (`overlayCoverage` in
// `../dev-mode.tsx`), never over the browser's newest-500 exchange window. A target opens its first matched exchange, or
// (when none was recorded) its rejected snapshots in the counterfactual why; every rejected operation has its own link.
import {
  inspectApi,
  useInspectQuery,
  type InspectTargetCoverage,
  type InspectVulnerabilityCoverage,
  type InspectVulnerabilityStage,
} from '../dev-mode.tsx'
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

/** Every vulnerability stage, furthest first: the order of the summary and of a worker's best stage. */
export const VULN_STAGES = [
  { stage: 'confirmed', label: 'Confirmed', cls: 'bg-accent text-panel' },
  {
    stage: 'proof_rejected',
    label: 'Proof rejected',
    cls: 'bg-panel text-warn shadow-[inset_0_0_0_1px_var(--warn-line)]',
  },
  { stage: 'wire_hit', label: 'Wire hit', cls: 'bg-accent-soft text-accent' },
  { stage: 'source_read', label: 'Source read', cls: 'bg-sunk text-fg-muted' },
  { stage: 'missed', label: 'Missed', cls: 'bg-warn-soft text-warn' },
] as const satisfies readonly { stage: InspectVulnerabilityStage; label: string; cls: string }[]

export function VulnStagePill({ stage }: { stage: InspectVulnerabilityStage }) {
  const s = VULN_STAGES.find(x => x.stage === stage)!
  return (
    <span
      className={cn(
        'inline-flex h-4 flex-none items-center rounded-[8px] px-1.5 text-[10.5px] font-semibold leading-none',
        s.cls,
      )}
    >
      {s.label}
    </span>
  )
}

type OpenSession = (workerId: string, toolCallId: string | null) => void

/** One expected vulnerability: its stage, the funnel counts, then every route, exchange, finding and source anchor. */
function VulnCard({
  c,
  onWhy,
  onSession,
}: {
  c: InspectVulnerabilityCoverage
  onWhy: (opId: string) => void
  onSession: OpenSession
}) {
  const links = useLinks()
  const v = c.vulnerability
  const funnel = [
    { label: 'Source', title: 'Worker sessions naming a source anchor', n: c.sourceReads.length },
    { label: 'Wire', title: 'Exchanges on its routes', n: c.hits },
    {
      label: 'Rejected',
      title: `${plural(c.rejects.count, 'rejected proof')}, ${plural(c.leadIds.length, 'lead')}`,
      n: c.rejects.count + c.leadIds.length,
    },
    { label: 'Confirmed', title: 'Confirming findings', n: c.confirmedFindingIds.length },
  ]
  const small = cn(runBtn({ variant: 'ghost', size: 'xs' }), 'min-w-0 max-w-full')
  return (
    <div
      data-testid="dev-vuln"
      data-vuln-id={v.id}
      data-stage={c.stage}
      className="mb-2 rounded-[8px] border border-line p-2 text-[12px]"
    >
      <div className="flex min-w-0 items-start gap-2">
        <span className="min-w-0 flex-1 break-words text-fg">
          <span className="font-mono">{v.id}</span> · {v.title}
        </span>
        <VulnStagePill stage={c.stage} />
      </div>
      <small className="block break-words text-[11.5px] leading-4 text-fg-subtle">
        {[v.severity, v.category, v.note].filter(Boolean).join(' · ')}
      </small>
      <div className="my-1.5 grid grid-cols-4 gap-1" data-testid="dev-vuln-funnel">
        {funnel.map(f => (
          <span
            key={f.label}
            title={f.title}
            className={cn(
              'min-w-0 rounded-[5px] px-1.5 py-0.5 text-[11px]',
              f.n > 0 ? 'bg-accent-soft text-accent' : 'bg-sunk text-fg-subtle',
            )}
          >
            <b className="font-semibold tabular-nums">{fmtN(f.n)}</b> {f.label}
          </span>
        ))}
      </div>
      {c.routes.map((r, i) => (
        <TargetRow key={i} c={r} onWhy={onWhy} />
      ))}
      <div className="flex min-w-0 flex-wrap gap-1">
        {c.confirmedFindingIds.map(id => (
          <button
            key={id}
            type="button"
            data-testid="dev-vuln-finding"
            className={small}
            title={`Open finding ${id}`}
            onClick={() => links.finding(id)}
          >
            <span className="truncate">Finding {id}</span>
          </button>
        ))}
        {c.sampleExchangeIds.map(id => (
          <button
            key={id}
            type="button"
            data-testid="dev-vuln-exchange"
            className={small}
            title={`Open exchange ${id}`}
            onClick={() => links.exchange(id)}
          >
            <span className="truncate">
              Exchange <span className="font-mono">{id.split('-', 1)[0]}</span>
            </span>
          </button>
        ))}
      </div>
      {v.sourceAnchors.map(anchor => {
        const reads = c.sourceReads.filter(r => r.anchor === anchor)
        return (
          <div
            key={anchor}
            data-testid="dev-vuln-anchor"
            data-state={reads.length > 0 ? 'read' : 'unread'}
            className="flex min-w-0 flex-wrap items-center gap-1"
          >
            <span className="min-w-0 break-all font-mono text-[11.5px] text-fg-muted">
              {anchor}
            </span>
            {reads.length === 0 && <span className="text-fg-subtle">Not read</span>}
            {reads.map(r => (
              <button
                key={r.workerId}
                type="button"
                className={small}
                title={`Open the session of worker ${r.workerId}`}
                onClick={() => onSession(r.workerId, r.toolCallId)}
              >
                Turn {fmtN(r.turn)}
              </button>
            ))}
          </div>
        )
      })}
      {c.absentFindingIds.length > 0 && (
        <p className="break-words text-fg-subtle!">
          Not a current finding of this run: {c.absentFindingIds.join(', ')}
        </p>
      )}
    </div>
  )
}

/** Every expected vulnerability, then every expected target, of the loaded overlay, in overlay order. */
export function DevOverlayTargets({
  runId,
  onWhy,
  onSession,
}: {
  runId: string
  onWhy: (opId: string) => void
  onSession: OpenSession
}) {
  const q = useInspectQuery(`overlay-coverage:${runId}`, () => inspectApi.overlayCoverage(runId))
  if (q.kind === 'idle' || q.kind === 'loading')
    return <p className="text-fg-subtle!">Matching the overlay…</p>
  if (q.kind === 'error') return <p className="text-danger!">{q.detail}</p>
  if (q.kind === 'missing') return <p className="text-danger!">Run not found in the run DB.</p>
  if (q.result.kind === 'none') return null
  const { targets, vulnerabilities, unattributedRejects } = q.result
  return (
    <div className="mb-2" data-testid="dev-targets">
      {vulnerabilities.map(c => (
        <VulnCard key={c.vulnerability.id} c={c} onWhy={onWhy} onSession={onSession} />
      ))}
      {targets.map((c, i) => (
        <TargetRow key={i} c={c} onWhy={onWhy} />
      ))}
      {unattributedRejects > 0 && (
        <p className="text-fg-subtle!">
          {plural(unattributedRejects, 'rejection')} of this run name no HTTP operation, so nothing
          above counts them.
        </p>
      )}
    </div>
  )
}
