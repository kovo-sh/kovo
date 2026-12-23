// Generic `AnnotationOverlayV1` UI for `kovo inspect serve` (`scripts/lib/inspect-overlay.ts`): the operator's overlay
// rides BESIDE every inspect answer (`{ result, overlay }`) and is rendered here as badges, never merged into a scan
// fact. Everything in this module renders `null` unless inspect dev mode is on (`../dev-mode.tsx`), so normal
// `kovo serve` (no inspect capabilities route) shows zero dev chrome.
//
//   <DevRowBadge kind="finding" findingId={f.id} />                       // overlay verdict tag on a finding row
//   <DevRowBadge kind="exchange" method="GET" origin={o} pathAndQuery={p} /> // expected-target marker on an exchange
//   <DevOverlaySummary />            // label, compare bundle, reached / missed targets, finding verdicts
//   <DevFindingOverlay findingId workerIds />  // finding inspector: verdict + finding -> session deep links
//   <DevExchangeJoins exchangeId workerId />   // exchange inspector: exchange -> round -> tool call -> session + diff
import { useState } from 'react'
import { useRun, useRunModel } from '../data.tsx'
import { LinkRow, Props, Section, Tag } from '../display.tsx'
import {
  inspectApi,
  useInspectDevMode,
  useInspectOverlay,
  useInspectQuery,
  type InspectExchangeDiff,
  type InspectExpectedTarget,
  type InspectFindingVerdict,
  type InspectLookup,
  type InspectQuery,
} from '../dev-mode.tsx'
import { fmtN } from '../format.ts'
import { normFStatus, stLabel } from '../meta.ts'
import { useLinks, useNav } from '../nav.tsx'
import { cn, runBtn, RW } from '../tw.ts'

/** `?sel=session:<workerId>` (optionally `/<toolCallId>` to focus one tool call). */
const sessionSelId = (workerId: string, toolCallId: string | null = null) =>
  toolCallId === null ? workerId : `${workerId}/${toolCallId}`

/** Open the dev session inspector for a worker in the current view (pushes the back stack). */
export function useOpenSession() {
  const nav = useNav()
  return (workerId: string, toolCallId: string | null = null) =>
    nav.select({ kind: 'session', id: sessionSelId(workerId, toolCallId) }, { push: true })
}

const VERDICT: Record<InspectFindingVerdict, { label: string; tone: 'accent' | 'warn' | 'solid' }> =
  {
    true_positive: { label: 'True positive', tone: 'accent' },
    false_positive: { label: 'False positive', tone: 'warn' },
    needs_review: { label: 'Needs review', tone: 'solid' },
  }

function VerdictTag({ verdict, note }: { verdict: InspectFindingVerdict; note: string | null }) {
  const v = VERDICT[verdict]
  return (
    <Tag
      tone={v.tone}
      className="flex-none"
      title={[`Overlay verdict: ${v.label}`, note].filter(Boolean).join(' · ')}
    >
      <span data-testid="dev-verdict-badge" data-verdict={verdict}>
        {v.label}
      </span>
    </Tag>
  )
}

const originOf = (raw: string) => (URL.canParse(raw) ? new URL(raw).origin : raw)

/** An expected target matches an exchange on method + exact path-and-query (+ origin when the target names one). */
function matchesTarget(
  t: InspectExpectedTarget,
  x: { method: string; origin: string; pathAndQuery: string },
) {
  return (
    t.method === x.method &&
    t.pathAndQuery === x.pathAndQuery &&
    (t.origin === null || originOf(t.origin) === originOf(x.origin))
  )
}
const targetText = (t: InspectExpectedTarget) =>
  `${t.method} ${t.origin === null ? '' : originOf(t.origin)}${t.pathAndQuery}`

type DevRowBadgeProps =
  | { kind: 'finding'; findingId: string }
  | { kind: 'exchange'; method: string; origin: string; pathAndQuery: string }

/** One overlay badge on a list row; `null` unless dev mode is on AND the overlay labels this row. */
export function DevRowBadge(props: DevRowBadgeProps) {
  const overlay = useInspectOverlay(useNav().runId)
  if (overlay.kind !== 'annotation') return null
  const a = overlay.annotation
  if (props.kind === 'finding') {
    const label = a.findingLabels[props.findingId]
    return label ? (
      <span data-testid="dev-row-badge" className="flex flex-none">
        <VerdictTag verdict={label.verdict} note={label.note} />
      </span>
    ) : null
  }
  const target = a.expectedTargets.find(t => matchesTarget(t, props))
  if (!target) return null
  return (
    <span data-testid="dev-row-badge" data-target="reached" className="flex flex-none">
      <Tag
        tone="accent"
        title={['Overlay expected target reached', target.note].filter(Boolean).join(' · ')}
      >
        Expected
      </Tag>
    </span>
  )
}

type TargetState = 'reached' | 'missed' | 'unverified'
const TARGET_STATE: Record<
  TargetState,
  { label: string; tone: 'accent' | 'warn' | 'solid'; why: string }
> = {
  reached: { label: 'Reached', tone: 'accent', why: 'a recorded exchange matches it' },
  missed: { label: 'Missed', tone: 'warn', why: 'no recorded exchange matches it' },
  unverified: {
    label: 'Not in loaded window',
    tone: 'solid',
    why: 'not among the loaded exchanges; older ones are not loaded in this view',
  },
}

/** Overlay header label, compare-bundle indicator, expected targets (reached / missed) and labelled findings. */
export function DevOverlaySummary() {
  const { detail, counts } = useRun()
  const model = useRunModel()
  const links = useLinks()
  const overlay = useInspectOverlay(detail.run.id)
  if (overlay.kind === 'off' || overlay.kind === 'pending') return null
  if (overlay.kind === 'none') {
    return (
      <Section title="Overlay">
        <p data-testid="dev-overlay-none">No --overlay annotation is loaded.</p>
      </Section>
    )
  }
  if (overlay.kind === 'invalid') {
    return (
      <Section title="Overlay">
        <p className="text-danger!" data-testid="dev-overlay-invalid">
          {overlay.detail}
        </p>
      </Section>
    )
  }
  const a = overlay.annotation
  const xs = detail.exchangesSummary
  const complete = xs.length >= counts.exchanges
  const stateOf = (t: InspectExpectedTarget): TargetState =>
    xs.some(x => matchesTarget(t, x)) ? 'reached' : complete ? 'missed' : 'unverified'
  const labelled = Object.entries(a.findingLabels)
  return (
    <Section
      title="Overlay"
      right={<span title={overlay.path}>{overlay.path.split('/').pop()}</span>}
    >
      <div data-testid="dev-overlay-summary">
        <div className="mb-2 flex min-w-0 flex-wrap gap-1.5">
          {a.label && (
            <Tag tone="warn" title={a.label}>
              <span data-testid="dev-overlay-label">{a.label}</span>
            </Tag>
          )}
          {a.compareBundlePath && (
            <Tag icon="fact" title={`Compare bundle: ${a.compareBundlePath}`}>
              <span data-testid="dev-compare-bundle">Compare bundle</span>
            </Tag>
          )}
        </div>
        {a.compareBundlePath && (
          <Props
            rows={[
              [
                'Compare bundle',
                <span className="break-all font-mono text-[12px]">{a.compareBundlePath}</span>,
              ],
            ]}
            wrap
          />
        )}
        {a.expectedTargets.length > 0 && (
          <div className="mb-2">
            {a.expectedTargets.map(t => {
              const st = stateOf(t)
              const s = TARGET_STATE[st]
              return (
                <div
                  key={targetText(t)}
                  className="flex min-h-[26px] min-w-0 items-center gap-2 text-[12px]"
                  data-testid="dev-target"
                  data-state={st}
                >
                  <Tag tone={s.tone} className="flex-none" title={`Expected target ${s.why}`}>
                    {s.label}
                  </Tag>
                  <span
                    className="min-w-0 flex-1 truncate font-mono text-[12px] text-fg"
                    title={targetText(t)}
                  >
                    {targetText(t)}
                  </span>
                  {t.note && (
                    <span className="min-w-0 max-w-[40%] truncate text-fg-subtle" title={t.note}>
                      {t.note}
                    </span>
                  )}
                </div>
              )
            })}
          </div>
        )}
        {labelled.map(([id, l]) => {
          const f = model.findingById.get(id)
          return (
            <LinkRow
              key={id}
              glyph={<VerdictTag verdict={l.verdict} note={l.note} />}
              right={f ? stLabel(normFStatus(f.status)) : 'not in this run'}
              onClick={f ? () => links.finding(id) : undefined}
              title={l.note ?? undefined}
            >
              {f ? f.title : <span className="font-mono text-[12px]">{id}</span>}
            </LinkRow>
          )
        })}
      </div>
    </Section>
  )
}

/** Finding inspector: the overlay verdict for this finding and finding -> session deep links (dev mode only). */
export function DevFindingOverlay({
  findingId,
  workerIds,
}: {
  findingId: string
  workerIds: readonly string[]
}) {
  const model = useRunModel()
  const overlay = useInspectOverlay(model.detail.run.id)
  const openSession = useOpenSession()
  if (overlay.kind === 'off') return null
  const label =
    overlay.kind === 'annotation' ? overlay.annotation.findingLabels[findingId] : undefined
  return (
    <Section title="Inspect" right={label ? undefined : 'no overlay label'}>
      <div data-testid="dev-finding-overlay">
        {label && (
          <div className="mb-2 flex min-w-0 items-center gap-2">
            <VerdictTag verdict={label.verdict} note={label.note} />
            {label.note && <span className="min-w-0 text-[12px] text-fg-muted">{label.note}</span>}
          </div>
        )}
        {workerIds.map(id => (
          <LinkRow
            key={id}
            icon="workflow"
            trailing="chevR"
            right="session"
            onClick={() => openSession(id)}
          >
            <span data-testid="dev-session-link">{model.workerById.get(id)?.title ?? id}</span>
          </LinkRow>
        ))}
      </div>
    </Section>
  )
}

function DiffView({ q }: { q: InspectQuery<InspectLookup<InspectExchangeDiff>> }) {
  if (q.kind === 'idle') return null
  if (q.kind === 'loading') return <p className="text-fg-subtle!">Diffing…</p>
  if (q.kind === 'error') return <p className="text-danger!">{q.detail}</p>
  if (q.kind === 'missing' || q.result.kind === 'not_found')
    return <p className="text-danger!">Exchange not found in this run.</p>
  const d = q.result.value
  const h = d.responseHeaders
  const same = (ok: boolean) => (ok ? 'same' : 'differs')
  return (
    <div data-testid="dev-exchange-diff">
      <Props
        rows={[
          ['Status', `${d.status.a} → ${d.status.b} (${same(d.status.same)})`],
          [
            'Test account',
            `${d.persona.a ?? 'anonymous'} → ${d.persona.b ?? 'anonymous'} (${same(d.persona.same)})`,
          ],
          ['Target', same(d.target.same)],
          ['Body', same(d.bodySame)],
          ['Headers', `+${h.added.length} −${h.removed.length} ~${h.changed.length}`],
        ]}
      />
    </div>
  )
}

/** Exchange inspector: exchange -> explore round -> tool call -> session deep links, plus a field-level diff. */
export function DevExchangeJoins({
  exchangeId,
  workerId,
}: {
  exchangeId: string
  workerId: string | null
}) {
  const runId = useNav().runId
  const links = useLinks()
  const openSession = useOpenSession()
  const on = useInspectDevMode().kind === 'on'
  const join = useInspectQuery(on ? `${runId}/${exchangeId}` : null, () =>
    inspectApi.exchange(runId, exchangeId),
  )
  const [other, setOther] = useState('')
  const [diffKey, setDiffKey] = useState<string | null>(null)
  const diff = useInspectQuery(on && diffKey ? diffKey : null, () =>
    inspectApi.diff(runId, exchangeId, other.trim()),
  )
  if (!on) return null
  const rounds = join.kind === 'ok' ? join.result.rounds : []
  const visits = join.kind === 'ok' ? join.result.visits : []
  const siblings = [...new Set(rounds.flatMap(r => r.exchangeIds))].filter(id => id !== exchangeId)
  return (
    <Section
      title="Inspect joins"
      right={join.kind === 'ok' ? `${rounds.length} rounds · ${visits.length} visits` : undefined}
    >
      <div data-testid="dev-exchange-joins">
        {workerId && (
          <LinkRow
            icon="workflow"
            trailing="chevR"
            right="session"
            onClick={() => openSession(workerId)}
          >
            Worker session
          </LinkRow>
        )}
        {join.kind === 'loading' && <p className="text-fg-subtle!">Reading joins…</p>}
        {join.kind === 'error' && <p className="text-danger!">{join.detail}</p>}
        {rounds.map(r => (
          <LinkRow
            key={`${r.scratchRoot}#${r.round}`}
            icon="node"
            trailing={r.kind === 'linked' && workerId ? 'chevR' : null}
            right={r.kind === 'linked' ? r.toolCallId : r.kind.replaceAll('_', ' ')}
            title={r.scratchRoot}
            onClick={
              r.kind === 'linked' && workerId
                ? () => openSession(workerId, r.toolCallId)
                : undefined
            }
          >
            <span data-testid="dev-round-link">
              Round {r.round} · {fmtN(r.exchangeIds.length)} exchanges
            </span>
          </LinkRow>
        ))}
        {visits.map(v => (
          <LinkRow
            key={`${v.scratchRoot}#${v.visitId}`}
            icon="globe"
            trailing={null}
            right={`${fmtN(v.frames)} frames`}
            title={v.scratchRoot}
          >
            Browser visit {v.visitId}
          </LinkRow>
        ))}
        {siblings.map(id => (
          <LinkRow key={id} icon="exchanges" trailing="chevR" onClick={() => links.exchange(id)}>
            <span className="font-mono text-[12px]">{id}</span>
          </LinkRow>
        ))}
        <form
          className="mt-1.5 flex items-center gap-1.5"
          onSubmit={e => {
            e.preventDefault()
            if (other.trim()) setDiffKey(`${exchangeId}→${other.trim()}`)
          }}
        >
          <input
            className={cn(RW.fieldInput, 'h-6 min-w-0 flex-1 font-mono text-[12px]')}
            placeholder="Diff with exchange id"
            aria-label="Diff with exchange id"
            list={`dev-diff-${exchangeId}`}
            value={other}
            onChange={e => setOther(e.target.value)}
          />
          <datalist id={`dev-diff-${exchangeId}`}>
            {siblings.map(id => (
              <option key={id} value={id} />
            ))}
          </datalist>
          <button
            type="submit"
            className={runBtn({ variant: 'ghost', size: 'xs' })}
            disabled={!other.trim()}
          >
            Diff
          </button>
        </form>
        <DiffView q={diff} />
      </div>
    </Section>
  )
}
