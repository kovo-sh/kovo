// Run header. Row 1: breadcrumb + run title + actions (resume/pause, "…" menu, panel toggle).
// Row 2: the fixed-slot KPI strip ([U7]) — Status · Phase n/N · Spend · Requests · Elapsed ·
// Round — each slot a compact label over a tabular `<Num>` value with a reserved width, so a live
// tick never slices or shifts a digit. Denominators, then low-priority slots, drop whole when the
// strip is narrow; tokens, turns, mode, hosts and leases live in the "More telemetry" popover.
import { Link, useNavigate, useRouter } from '@tanstack/react-router'
import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { ReactNode, RefObject } from 'react'
import { downloadReportMarkdown, exportSarifAction, removeRun } from '../../actions.ts'
import { canOfferResumeButton, isRunDeleteBlocked, isRunEditable } from '../../shared/run-status.ts'
import type { RunActivity } from '../../shared/run-status.ts'
import { approvalPolicyMeta, RUN_PHASES, runLifecycleMeta, runLifecycleOf, runPhaseOf } from '../run-state.ts'
import { CONFIGURE_MODEL_LABEL, MODEL_REQUIRED_TITLE, useQuickAddModel } from '../settings/ModelRequiredGate.tsx'
import { Dialog, DialogContent, DialogTitle } from '../ui/dialog.tsx'
import { useRun, useRunModel } from './data.tsx'
import { fmtAgo, fmtDur, fmtFullDateTime, fmtN, fmtTime, fmtUsd, host, plural, runLabel, short } from './format.ts'
import { StatusGlyph } from './glyphs.tsx'
import { BudgetPopover, deriveActiveLeaseGrants, GoalPopover, LeasesPopover, PolicyPopover, ScopePopover, TelemetryPopover } from './header-popovers.tsx'
import type { Popover } from './header-popovers.tsx'
import { Icon } from './icons.tsx'
import type { IconName } from './icons.tsx'
import { useShortcuts } from './keyboard.tsx'
import { normFStatus, runStatusLabel } from './meta.ts'
import { Meter } from './motion.tsx'
import { useNav } from './nav.tsx'
import { Num } from './num.tsx'
import { useOverlays } from './overlays.tsx'
import { useToast } from './toast.tsx'
import { leftOnDiskMessage } from '../left-on-disk.ts'
import { cn, runBtn, runDdItem, RW } from './tw.ts'

/** Window event the run hero / banners dispatch to open the header's budget popover. */
export const OPEN_BUDGET_EVENT = 'kovo:open-budget'
export function openBudgetPopover() {
  if (typeof window !== 'undefined') window.dispatchEvent(new Event(OPEN_BUDGET_EVENT))
}

/**
 * Labelled phase track on the canonical `RUN_PHASES` (one model for the header, consent stepper
 * and workflow): `compact` is the header slot ("2/5 Mapping"), `stepper` the consent track.
 */
export function PhaseTrack({ phase, variant = 'compact', className }: { phase: string; variant?: 'compact' | 'stepper'; className?: string }) {
  const info = runPhaseOf(phase)
  const state = (i: number) => (info.done || i + 1 < info.index ? 'done' : i + 1 === info.index ? 'current' : 'todo')
  if (variant === 'stepper') {
    return <ol className={cn('m-0 grid list-none grid-cols-5 border-t border-line p-0', className)} aria-label={info.ariaLabel} data-testid="consent-stepper" data-phase-index={info.index}>
      {RUN_PHASES.map((p, i) => {
        const st = state(i)
        return <li
          key={p.key}
          aria-current={st === 'current' ? 'step' : undefined}
          className={cn(
            'relative pr-3 pt-2.5 text-[12px] leading-[17px] text-fg-subtle before:absolute before:-top-px before:left-0 before:right-3 before:h-0.5 before:content-[""]',
            st === 'current' ? 'before:bg-accent' : st === 'done' ? 'before:bg-fg-subtle' : 'before:bg-line-2',
          )}
        >
          <b className={cn('mb-0.5 block font-medium', st === 'current' ? 'text-fg' : 'text-fg-muted')}><span className="num text-fg-subtle">{i + 1}</span> {p.label}</b>
          {p.summary}
        </li>
      })}
    </ol>
  }
  return <span className={cn('inline-flex items-center gap-1.5', className)} role="img" aria-label={info.ariaLabel} data-phase-index={info.index}>
    <span className="inline-flex gap-0.5" aria-hidden="true">
      {RUN_PHASES.map((p, i) => <i key={p.key} className={cn('h-1 w-2 rounded-[2px]', state(i) === 'done' ? 'bg-fg-subtle' : state(i) === 'current' ? 'bg-accent' : 'bg-line-2')} />)}
    </span>
    <span className="tabular-nums text-fg-subtle" aria-hidden="true">{info.index}/{info.total}</span>
    <span className="text-fg" aria-hidden="true">{info.label}</span>
  </span>
}

/**
 * Fit the run line without ever slicing a number: hide denominators
 * (`data-rl-sub`) first, then items/parts by priority (`data-p`, lowest
 * first), and finally drop trailing items whole while the line still overflows.
 */
export function fitRunline(rl: HTMLElement): void {
  const overflows = () => rl.scrollWidth > rl.clientWidth + 1
  const all = [...rl.querySelectorAll<HTMLElement>('[data-rl-sub], [data-p], [data-rl]')]
  all.forEach(i => { i.style.display = '' })
  const subs = [...rl.querySelectorAll<HTMLElement>('[data-rl-sub]')]
  for (const it of subs) { if (!overflows()) break; it.style.display = 'none' }
  const ranked = [...rl.querySelectorAll<HTMLElement>('[data-p]')].sort((a, b) => Number(a.dataset.p) - Number(b.dataset.p))
  for (const it of ranked) { if (!overflows()) break; it.style.display = 'none' }
  const shown = () => [...rl.querySelectorAll<HTMLElement>('[data-rl]')].filter(x => x.style.display !== 'none')
  for (let vis = shown(); overflows() && vis.length > 1; vis = shown()) vis[vis.length - 1]!.style.display = 'none'
  const vis = shown()
  rl.querySelectorAll<HTMLElement>('[data-rl]').forEach(x => {
    if (x === vis[vis.length - 1]) x.dataset.lastv = 'true'
    else delete x.dataset.lastv
  })
}

/** Re-fit the run line on resize and whenever its content changes. */
function useFitRunline(ref: RefObject<HTMLDivElement | null>, deps: unknown[]) {
  useLayoutEffect(() => {
    const rl = ref.current
    if (!rl) return
    const fit = () => fitRunline(rl)
    fit()
    const ro = new ResizeObserver(fit)
    ro.observe(rl)
    return () => ro.disconnect()
  }, deps)
}

function download(content: string, filename: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

const rlItemClass =
  'mr-3 inline-flex flex-none flex-col items-start justify-center gap-px whitespace-nowrap border-r border-line py-0.5 pr-3 last:border-r-0 data-[lastv=true]:border-r-0'
const rlBtnClass =
  'group/rlb mr-3 inline-flex h-auto min-h-[22px] flex-none cursor-pointer flex-col items-start justify-center gap-px whitespace-nowrap rounded-none border-0 border-r border-line bg-transparent py-0.5 pl-0 pr-3 text-left font-sans text-[12.5px] font-normal text-inherit shadow-none last:border-r-0 data-[lastv=true]:border-r-0 hover:bg-transparent'
/** KPI slot caption above its value. */
const rlLabel = 'text-[10.5px] font-medium leading-[13px] text-fg-subtle'
/** KPI slot value row (one line, tabular). */
const rlValue = 'inline-flex h-4 items-center gap-1 leading-4 text-fg-muted'

export function RunHeader() {
  const { detail, send, pending, refresh } = useRun()
  // Resume restarts scanning, so it is gated on an enabled model profile (quick-add opens in place).
  const quickAddModel = useQuickAddModel(() => refresh())
  const model = useRunModel()
  const nav = useNav()
  const toast = useToast()
  const openScope = useOverlays().editScope
  const navigate = useNavigate()
  const router = useRouter()
  const r = detail.run
  const runTitle = runLabel(r.goal, r.label)
  const [pop, setPop] = useState<Popover>(null)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [editingLabel, setEditingLabel] = useState(false)
  const [labelDraft, setLabelDraft] = useState(r.label ?? '')
  const wrap = useRef<HTMLDivElement>(null)
  const rl = useRef<HTMLDivElement>(null)
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!editingLabel) setLabelDraft(r.label ?? '')
  }, [r.id, r.label, editingLabel])
  useEffect(() => {
    if (r.status !== 'running') return
    setNow(Date.now())
    const id = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(id)
  }, [r.status])
  const dur = r.status === 'running' ? Math.max(0, now - r.createdAt) : Math.max(0, model.end - r.createdAt)
  const bPct = r.budgetUsd ? r.spentUsd / r.budgetUsd : 0
  const rPct = r.budgetRequests ? r.spentRequests / r.budgetRequests : 0
  const scopeN = model.scopeOrigins.length
  const { totalGrants } = deriveActiveLeaseGrants(detail)
  const editable = isRunEditable(detail.activity ?? r.status)
  const hasRunningLab = Boolean(detail.labTarget)
    || Boolean(detail.activity?.blockingReasons.some(reason => reason.code === 'running_lab_container'))
  const durLabel = fmtDur(dur)
  useFitRunline(rl, [r.status, r.phase, r.spentUsd, r.budgetUsd, r.spentRequests, r.budgetRequests, durLabel.length])
  const lifecycle = runLifecycleOf(detail.activity?.lifecycle ?? r.status)
  const phaseInfo = runPhaseOf(r.phase)

  useEffect(() => {
    if (!pop) return
    const down = (e: MouseEvent) => { if (!wrap.current?.contains(e.target as Node) && !(e.target as HTMLElement).closest?.('[data-rl-btn]')) setPop(null) }
    document.addEventListener('mousedown', down)
    return () => document.removeEventListener('mousedown', down)
  }, [pop])
  useShortcuts([{ key: 'Escape', allowInInput: true, run: () => setPop(null) }], { priority: 50, enabled: pop != null })
  useEffect(() => {
    const open = () => setPop('budget')
    window.addEventListener(OPEN_BUDGET_EVENT, open)
    return () => window.removeEventListener(OPEN_BUDGET_EVENT, open)
  }, [])

  const copyRunId = () => {
    const done = () => toast.show('Copied run ID', { icon: 'check', sub: short(r.id) })
    const fail = () => toast.show('Could not copy run ID', { tone: 'error' })
    if (!navigator.clipboard) { fail(); return }
    void navigator.clipboard.writeText(r.id).then(done, fail)
  }
  const run = (cmd: Parameters<typeof send>[0], done?: string) => send(cmd).then(() => { if (done) toast.show(done) }, () => {})

  // The overview hero owns the state's single filled CTA; the header copy stays a demoted default button.
  let action: ReactNode = null
  if (canOfferResumeButton(r)) {
    const resume = <button type="button" className={runBtn({ variant: 'default' })} disabled={pending > 0 || !detail.hasModel} aria-disabled={pending > 0 || !detail.hasModel ? true : undefined} title={detail.hasModel ? undefined : `${MODEL_REQUIRED_TITLE}.`} data-hero-demoted={nav.view === 'overview' || undefined} onClick={() => run({ action: 'resume' }, 'Resuming the run')}><Icon name="play" />Resume</button>
    action = detail.hasModel ? resume : <>
      <button type="button" className={runBtn({ variant: 'primary' })} data-testid="configure-model" disabled={quickAddModel.opening} onClick={quickAddModel.openSheet}><Icon name="plus" />{CONFIGURE_MODEL_LABEL}</button>
      {resume}
    </>
  } else if (r.status === 'budget_paused') {
    action = <button type="button" className={runBtn({ variant: 'default' })} data-hero-demoted={nav.view === 'overview' || undefined} onClick={() => setPop(pop === 'budget' ? null : 'budget')}><Icon name="budget" />Raise budget</button>
  } else if (r.status === 'running') {
    action = <button type="button" className={runBtn()} disabled={pending > 0} onClick={() => run({ action: 'pause' }, 'Pausing the run')}><Icon name="pause" />Pause</button>
  } else if (r.status === 'waiting' && nav.view !== 'overview') {
    action = <button type="button" className={runBtn({ variant: 'primary' })} onClick={() => nav.setView('overview')}>Review scope</button>
  } else if (model.report && nav.view !== 'report') {
    action = <button type="button" className={runBtn()} onClick={() => nav.setView('report')}><Icon name="report" />Report</button>
  }

  const item = (icon: IconName, label: ReactNode, onClick: () => void, opts: { disabled?: boolean; danger?: boolean; right?: ReactNode } = {}) =>
    <button type="button" role="menuitem" className={runDdItem({ danger: opts.danger })} disabled={opts.disabled} onClick={() => { if (!opts.disabled) onClick() }}>
      <Icon name={icon} className={opts.danger ? 'text-danger' : 'text-fg-subtle'} />
      <span>{label}</span>
      {opts.right != null && <span className="ml-auto text-[11.5px] text-fg-subtle">{opts.right}</span>}
    </button>

  return <header className="flex-none border-b border-line px-[18px]">
    <div className="flex h-11 min-w-0 items-center gap-2">
      <Link to="/projects/$projectId" params={{ projectId: detail.project.id }} className="min-w-0 max-w-[clamp(96px,22%,260px)] shrink truncate whitespace-nowrap text-fg-subtle hover:text-fg" title={detail.project.name ? `Open project · ${detail.project.name}` : 'Open project'} data-testid="run-crumb-project">
        {detail.project.name}
      </Link>
      <span className="flex-none text-fg-faint">/</span>
      <button
        type="button"
        className="group/cc num -mx-1 flex-none max-[1360px]:hidden -my-0.5 inline-flex h-auto cursor-pointer items-center gap-[5px] whitespace-nowrap rounded-[5px] border-0 bg-transparent px-1.5 py-0.5 font-sans text-[13px] font-normal text-fg-muted shadow-none transition-[background-color,color] duration-[var(--d1)] hover:bg-hover hover:text-fg"
        title={`Copy run ID (${short(r.id)}) · Started ${fmtFullDateTime(r.createdAt)}`}
        aria-label={`Copy run ID ${short(r.id)}`}
        suppressHydrationWarning
        onClick={copyRunId}
      >
        <span suppressHydrationWarning>{fmtAgo(r.createdAt)}</span>
        <Icon name="copy" size={11} className="text-fg-subtle opacity-65 transition-[opacity,color] duration-[var(--d1)] group-hover/cc:text-fg-muted group-hover/cc:opacity-100" />
      </button>
      {editingLabel ? (
        <form
          className="flex min-w-[140px] flex-1 items-center gap-1.5"
          onSubmit={e => {
            e.preventDefault()
            const trimmed = labelDraft.trim()
            const nextLabel = trimmed ? trimmed : null
            void send({ action: 'rename_run', label: nextLabel }).then(
              () => {
                setEditingLabel(false)
                toast.show(nextLabel ? 'Run renamed' : 'Run label cleared', { icon: 'check' })
              },
              (err: unknown) => toast.show(err instanceof Error ? err.message : 'Could not rename the run.', { tone: 'error' }),
            )
          }}
        >
          <input
            className={cn(RW.fieldInput, 'h-7 min-w-[160px] max-w-[420px] flex-1')}
            value={labelDraft}
            maxLength={160}
            placeholder={runLabel(r.goal)}
            aria-label="Run label"
            autoFocus
            onChange={e => setLabelDraft(e.target.value)}
            onKeyDown={e => {
              if (e.key === 'Escape') {
                e.preventDefault()
                setEditingLabel(false)
                setLabelDraft(r.label ?? '')
              }
            }}
          />
          <button type="submit" className={runBtn({ variant: 'primary', size: 'xs' })} disabled={pending > 0}>Save</button>
          <button
            type="button"
            className={runBtn({ variant: 'ghost', size: 'xs' })}
            disabled={pending > 0}
            onClick={() => {
              setEditingLabel(false)
              setLabelDraft(r.label ?? '')
            }}
          >
            Cancel
          </button>
        </form>
      ) : (
        <div className="flex min-w-[140px] flex-1 items-center gap-1" data-testid="run-title">
          <span
            className="min-w-0 cursor-default truncate font-medium text-fg"
            title={runTitle !== r.goal ? `${runTitle} — Goal: ${r.goal}` : r.goal}
            onDoubleClick={() => {
              setLabelDraft(r.label ?? '')
              setEditingLabel(true)
            }}
          >
            {runTitle}
          </span>
          <button
            type="button"
            className="inline-flex size-5 flex-none cursor-pointer items-center justify-center rounded-[4px] border-0 bg-transparent p-0 text-fg-subtle opacity-60 transition-[background-color,color,opacity] duration-[var(--d1)] hover:bg-hover hover:text-fg hover:opacity-100"
            title="Rename run"
            aria-label="Rename run"
            onClick={() => {
              setLabelDraft(r.label ?? '')
              setEditingLabel(true)
            }}
          >
            <Icon name="edit" size={11} />
          </button>
        </div>
      )}
      <span className="relative flex flex-none items-center gap-1.5" ref={wrap} data-testid="run-header-actions">
        {action}
        <button
          type="button"
          className={cn(runBtn({ variant: 'ghost' }), 'px-1.5')}
          title="More actions"
          aria-label="More actions"
          aria-haspopup="menu"
          aria-expanded={pop === 'menu'}
          onClick={() => setPop(pop === 'menu' ? null : 'menu')}
        >
          <Icon name="dots" />
        </button>
        <button
          type="button"
          className={cn(runBtn({ variant: nav.paneCollapsed ? 'ghost' : 'ghostOn' }), 'px-1.5')}
          title={nav.paneCollapsed ? 'Show panel (])' : 'Hide panel (])'}
          aria-label={nav.paneCollapsed ? 'Show panel' : 'Hide panel'}
          aria-pressed={!nav.paneCollapsed}
          onClick={() => nav.togglePane()}
        >
          <Icon name="panelR" />
        </button>
        {pop === 'menu' && <div className="absolute right-0 top-8 z-30 min-w-[232px] origin-top-right rounded-card bg-raise p-1.5 shadow-popover" role="menu">
          {item('budget', 'Budget and rate limit…', () => setPop('budget'), { right: fmtUsd(r.budgetUsd) })}
          {r.capabilityTier === 3 && item('shield', 'Approval policy…', () => setPop('policy'), { right: approvalPolicyMeta[r.approvalPolicy ?? 'auto_review'].short })}
          {(totalGrants > 0 || r.capabilityTier === 3) && item('lock', 'Approval leases…', () => setPop('leases'), { right: totalGrants > 0 ? String(totalGrants) : 'None' })}
          {item('globe', 'Scope hosts…', () => setPop('scope'), { right: plural(scopeN, 'host') })}
          {item('copy', 'Copy run ID', () => { setPop(null); copyRunId() }, { right: short(r.id) })}
          {item('edit', 'Rename run', () => { setPop(null); setLabelDraft(r.label ?? ''); setEditingLabel(true) })}
          {item('edit', 'Revise goal…', () => setPop('goal'), { disabled: !editable })}
          <div className={RW.menuSep} />
          {item('chat', 'Open the board', () => { setPop(null); nav.openChat(null) }, { right: 'C' })}
          {model.report && item('download', 'Download report (Markdown)', () => {
            setPop(null)
            const ver = `report v${model.report!.version}${model.report!.partial ? ' (partial)' : ''}`
            downloadReportMarkdown({ data: { runId: r.id, reportId: model.report!.id } }).then(res => {
              download(res.content, res.filename, 'text/markdown; charset=utf-8')
              toast.show(`Exported Markdown · ${ver}`, { icon: 'download', sub: res.filename })
            }, () => toast.show('Could not export the report', { tone: 'error' }))
          })}
          {model.report && item('download', 'Export SARIF 2.1.0', () => {
            setPop(null)
            const ver = `report v${model.report!.version}${model.report!.partial ? ' (partial)' : ''}`
            exportSarifAction({ data: { runId: r.id, reportId: model.report!.id } }).then(res => {
              download(res.content, res.filename, 'application/sarif+json; charset=utf-8')
              toast.show(`Exported SARIF · ${ver}`, { icon: 'download', sub: res.filename })
            }, () => toast.show('Could not export SARIF', { tone: 'error' }))
          })}
          <div className={RW.menuSep} />
          {editable && r.status !== 'waiting' && item('stop', 'Stop run', () => {
            setPop(null)
            void send({ action: 'stop' }).then(
              () => toast.show('Stopping the run', { sub: 'A partial report is saved', icon: 'stop' }),
              (e: unknown) => toast.show(e instanceof Error ? e.message : 'Could not stop the run.', { tone: 'error' }),
            )
          }, { danger: true })}
          {item('trash', 'Delete run…', () => {
            setPop(null)
            setDeleteOpen(true)
          }, { danger: true })}
        </div>}
        {pop === 'budget' && <BudgetPopover onClose={() => setPop(null)} />}
        {pop === 'policy' && <PolicyPopover onClose={() => setPop(null)} />}
        {pop === 'leases' && <LeasesPopover onClose={() => setPop(null)} />}
        {pop === 'scope' && <ScopePopover onClose={() => setPop(null)} onEdit={() => { setPop(null); openScope() }} />}
        {pop === 'goal' && <GoalPopover onClose={() => setPop(null)} />}
        {pop === 'telemetry' && <TelemetryPopover totalGrants={totalGrants} onOpen={setPop} />}
      </span>
    </div>
    {quickAddModel.sheet}
    <DeleteRunDialog
      open={deleteOpen}
      activity={detail.activity}
      hasRunningLab={hasRunningLab}
      onClose={() => setDeleteOpen(false)}
      onDeleted={async () => {
        setDeleteOpen(false)
        toast.show('Run deleted', { icon: 'check' })
        await router.invalidate()
        await navigate({ to: '/projects/$projectId', params: { projectId: detail.project.id }, replace: true })
      }}
    />
    <div className="-mt-1 flex h-[38px] min-w-0 items-center gap-2">
      <div
        className="num flex min-w-0 flex-1 items-center overflow-hidden whitespace-nowrap text-[12.5px] text-fg-muted"
        ref={rl}
        data-testid="run-line"
        aria-label="Run telemetry"
        role="group"
      >
        <span className={rlItemClass} data-rl="" data-kpi="status">
          <span className={rlLabel}>Status</span>
          <span className={rlValue}><StatusGlyph status={runLifecycleMeta[lifecycle].glyph} /><b className="font-medium text-fg">{runLifecycleMeta[lifecycle].label}</b></span>
        </span>
        <button
          type="button"
          className={rlBtnClass}
          data-rl=""
          data-p="4"
          data-kpi="phase"
          title={`${phaseInfo.ariaLabel} · Open the workflow`}
          onClick={() => nav.setView('workflow')}
        >
          <span className={rlLabel}>Phase</span>
          <span className={rlValue}><PhaseTrack phase={r.phase} /></span>
        </button>
        <button
          type="button"
          className={rlBtnClass}
          data-rl=""
          data-rl-btn=""
          data-p="8"
          data-kpi="spend"
          title={`Budget ${fmtUsd(r.spentUsd)} of ${fmtUsd(r.budgetUsd)} · ${fmtN(r.spentTokens)} tokens`}
          onClick={() => setPop(pop === 'budget' ? null : 'budget')}
        >
          <span className={rlLabel}>Spend</span>
          <span className={rlValue}>
            <span className="inline-flex" data-p="5"><Meter id="hdr.budget" value={bPct} /></span>
            <b className="font-medium text-fg"><Num value={r.spentUsd} kind="usd" /></b>
            <span className="text-fg-subtle group-hover/rlb:text-fg-muted" data-rl-sub="">/ <Num value={r.budgetUsd} kind="usd" /> (<Num value={bPct} kind="pct" />)</span>
          </span>
        </button>
        <span
          className={rlItemClass}
          data-rl=""
          data-p="7"
          data-kpi="requests"
          title={r.budgetRequests ? `${fmtN(r.spentRequests)} of ${fmtN(r.budgetRequests)} HTTP requests sent through the safety proxy` : 'HTTP requests sent through the safety proxy (uncapped)'}
        >
          <span className={rlLabel}>Requests</span>
          <span className={rlValue}>
            {r.budgetRequests > 0 && <span className="inline-flex" data-p="5"><Meter id="hdr.req" value={rPct} /></span>}
            <b className="font-medium text-fg"><Num value={r.spentRequests} kind="count" /></b>
            {r.budgetRequests > 0
              ? <span className="text-fg-subtle" data-rl-sub="">/ <Num value={r.budgetRequests} kind="count" /> (<Num value={rPct} kind="pct" />)</span>
              : <span className="text-fg-subtle" data-rl-sub="">· uncapped</span>}
          </span>
        </span>
        <span className={rlItemClass} data-rl="" data-p={r.status === 'running' ? '6' : '3'} data-rl-elapsed="" data-kpi="elapsed" title={`Started ${fmtFullDateTime(r.createdAt)}`}>
          <span className={rlLabel}>Elapsed</span>
          <span className={rlValue}><span className="tabular-nums text-fg" suppressHydrationWarning>{r.status === 'running' || dur > 60_000 ? fmtDur(dur) : 'Created ' + fmtTime(r.createdAt)}</span></span>
        </span>
      </div>
      <button
        type="button"
        className={cn(runBtn({ variant: pop === 'telemetry' ? 'ghostOn' : 'ghost', size: 'sm' }), 'flex-none')}
        data-rl-btn=""
        aria-haspopup="dialog"
        aria-expanded={pop === 'telemetry'}
        title="Tokens, turns, mode, hosts and leases"
        onClick={() => setPop(pop === 'telemetry' ? null : 'telemetry')}
      >
        <Icon name="sliders" />More telemetry
      </button>
    </div>
  </header>
}

function DeleteRunDialog({ open, activity: activityIn, hasRunningLab, onClose, onDeleted }: {
  open: boolean
  /** Stays mounted for exit motion, so tolerate a detail payload without derived activity. */
  activity: RunActivity | null | undefined
  hasRunningLab: boolean
  onClose: () => void
  onDeleted: () => Promise<void>
}) {
  const { detail } = useRun()
  const model = useRunModel()
  const r = detail.run
  const activity: RunActivity = activityIn ?? { lifecycle: r.status, hasLiveWork: false, hasParkedApprovals: false, blockingReasons: [] }
  const [deleting, setDeleting] = useState(false)
  const [err, setErr] = useState('')
  const [leftOnDisk, setLeftOnDisk] = useState<readonly string[]>([])
  const totalFindings = model.findings.length
  const confirmedFindings = model.findings.filter(f => normFStatus(f.status) === 'confirmed').length
  const stopNeeded = activity.hasLiveWork || activity.hasParkedApprovals
  const isBlocked = isRunDeleteBlocked(activity) || hasRunningLab
  const dialogTitle = stopNeeded ? 'Stop & delete run' : hasRunningLab ? 'Stop lab & delete run' : 'Delete run'
  const activeWarning = activity.hasLiveWork && hasRunningLab
    ? 'Active workers and a local lab container are running. Confirming will stop both before deleting.'
    : activity.hasLiveWork
      ? 'Active workers are running. Confirming will stop them before deleting.'
      : activity.hasParkedApprovals
        ? 'This paused run has parked approval requests awaiting decision. Confirming will cancel them before deleting.'
        : 'A local lab container is still running. Confirming will stop and clean it up before deleting.'
  const confirmBusyLabel = stopNeeded ? 'Stopping & deleting…' : hasRunningLab ? 'Stopping lab & deleting…' : 'Deleting…'

  useEffect(() => {
    if (!open) return
    setDeleting(false)
    setErr('')
  }, [open])
  useShortcuts([{ key: 'Escape', allowInInput: true, run: close }], { priority: 100, exclusive: true, enabled: open })

  function close() {
    if (deleting) return
    // The run of this page is gone: leave the page, now that the person has read what is left.
    if (leftOnDisk.length > 0) void onDeleted()
    else onClose()
  }

  async function handleConfirm() {
    if (deleting) return
    setDeleting(true)
    setErr('')
    try {
      const result = await removeRun({ data: { runId: r.id, stopActive: isBlocked } })
      if (result.leftOnDisk.length > 0) {
        setLeftOnDisk(result.leftOnDisk)
        setDeleting(false)
      } else await onDeleted()
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Could not delete the run.')
      setDeleting(false)
    }
  }

  return <Dialog open={open} closeOnEscape={!deleting} onOpenChange={open => { if (!open) close() }}>
    <DialogContent className="max-w-[460px] overflow-hidden rounded-2xl border-line-2 p-0" role="alertdialog">
      <div className={RW.sheetH}>
        <Icon name="trash" className="text-danger" />
        <DialogTitle className="text-[13.5px] font-medium text-fg">{dialogTitle}</DialogTitle>
        <button
          type="button"
          className={cn(runBtn({ variant: 'ghost' }), 'ml-auto px-1.5')}
          disabled={deleting}
          onClick={close}
          aria-label="Close"
        >
          <Icon name="close" />
        </button>
      </div>
      <div className="flex flex-col gap-3 px-4 py-3.5">
        <p className="m-0 text-[12.5px] leading-[18px] text-fg-muted">
          Permanently delete this run and all of its findings, HTTP traffic, reports, and artifacts. This cannot be undone.
        </p>
        <div className="flex flex-col gap-1.5 rounded-lg border border-line bg-sunk px-3 py-2.5">
          <div className="line-clamp-2 text-[13px] font-medium text-fg" title={r.goal}>{runLabel(r.goal, r.label)}</div>
          <div className="num flex flex-wrap items-center gap-1.5 text-[12px] text-fg-subtle">
            <StatusGlyph status={r.status} />
            <span>{runStatusLabel(r.status)}</span>
            <span className="text-fg-faint">·</span>
            <span>{plural(totalFindings, 'finding')}{confirmedFindings > 0 ? ` (${confirmedFindings} confirmed)` : ''}</span>
            <span className="text-fg-faint">·</span>
            <span>{fmtN(r.spentRequests)} req · {fmtUsd(r.spentUsd)}</span>
          </div>
        </div>
        {isBlocked && <div className="flex items-start gap-2 rounded-lg bg-warn-soft px-[11px] py-[9px] text-[12px] leading-[17px] text-fg shadow-[inset_0_0_0_1px_var(--warn-line)]" role="status">
          <Icon name="alert" className="mt-0.5 flex-none text-warn" />
          <span>{activeWarning}</span>
        </div>}
        {(err || leftOnDisk.length > 0) && <p className="m-0 text-[12px] text-danger [overflow-wrap:anywhere]" role="alert">
          {err || leftOnDiskMessage('run', leftOnDisk)}
        </p>}
      </div>
      <div className={cn(RW.sheetF, 'justify-end')}>
        <button type="button" className={runBtn({ variant: 'ghost' })} disabled={deleting} onClick={close}>
          {leftOnDisk.length > 0 ? 'Close' : 'Cancel'}
        </button>
        <button
          type="button"
          className={runBtn({ variant: 'dangerSolid' })}
          disabled={deleting || leftOnDisk.length > 0}
          onClick={() => void handleConfirm()}
        >
          <Icon name="trash" />
          {deleting ? confirmBusyLabel : dialogTitle}
        </button>
      </div>
    </DialogContent>
  </Dialog>
}
