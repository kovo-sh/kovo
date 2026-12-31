// Surface: what the run found on each host and how much of the app it requested.
// Summary: findings, reviewed Tier 2 leads, requested routes and hosts.
// Endpoints: the discovered route inventory (when the run recorded one).
import { useCallback, useEffect, useMemo } from 'react'
import type { ReactNode } from 'react'
import { useRun, useRunModel, useVerdict } from '../data.tsx'
import { EmptyState, HostLabel, LinkRow, Props, Section, Seg, Tag } from '../display.tsx'
import { projectRunFindings, runFindingsScopeContext } from '../../../findings-view.ts'
import { fmtDate, fmtN, host, plural, readRunUrlParam, syncRunUrlParam } from '../format.ts'
import { CovGlyph, CovSwatch, SevGlyph, StatusGlyph, TierBars } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import { CATS, COV_L, normFStatus, PHASE_LABEL, prettyCat, RISKL, SEV_LABEL, SEV_ORDER, stepLabel, stLabel } from '../meta.ts'
import type { CoverageStatus } from '../meta.ts'
import { isThreatRanking } from '../model.ts'
import type { Coverage, SurfaceOrigin } from '../model.ts'
import { useLinks, useNav, useViewState } from '../nav.tsx'
import { usePaletteCommands } from '../palette.tsx'
import { ExchangeLink, PaneBody, PaneHeader } from '../pane.tsx'
import type { InspectorMap, InspectorProps } from '../pane.tsx'
import { readRoutes, wasRequested } from '../route-reading.ts'
import { cn, covTileClass, runBtn, RW } from '../tw.ts'
import { RequestedRoutes } from './requested-routes.tsx'
import { judgedImpactOf, LeadsReadError, useLeadsRead } from './reviewed-lead-cards.tsx'
import { EndpointInspector, EndpointsList } from './surface-endpoints.tsx'

type Mode = 'summary' | 'endpoints'
const isSurfaceMode = (v: string | null): v is Mode => v === 'summary' || v === 'endpoints'

export function SurfaceView() {
  const { detail } = useRun()
  const nav = useNav()
  const [mode, setModeState] = useViewState<Mode>('surface.mode', 'summary')
  const setMode = useCallback((next: Mode) => {
    setModeState(next)
    syncRunUrlParam('mode', next === 'summary' ? null : next)
  }, [setModeState])
  useEffect(() => {
    const fromUrl = readRunUrlParam('mode')
    if (isSurfaceMode(fromUrl)) {
      if (fromUrl !== mode) setModeState(fromUrl)
    } else if (mode !== 'summary') {
      syncRunUrlParam('mode', mode)
    }
    const onPop = () => {
      const u = readRunUrlParam('mode')
      setModeState(isSurfaceMode(u) ? u : 'summary')
    }
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  const hasEndpoints = (detail.endpoints?.length ?? 0) > 0

  usePaletteCommands([
    { id: 'sf.summary', section: 'Actions', label: 'Surface: findings, leads and requested routes', icon: 'surface',
      run: () => { nav.setView('surface'); setMode('summary') } },
    ...(hasEndpoints ? [{ id: 'sf.endpoints', section: 'Actions', label: 'Surface: endpoint inventory', icon: 'node' as const,
      run: () => { nav.setView('surface'); setMode('endpoints') } }] : []),
  ])

  const effMode: Mode = hasEndpoints ? mode : 'summary'
  const modeSeg = hasEndpoints && <Seg<Mode> title="Summary or endpoints" value={effMode} onChange={setMode} options={[
    { value: 'summary', label: 'Summary', icon: 'surface' },
    { value: 'endpoints', label: 'Endpoints', icon: 'node' },
  ]} />
  return effMode === 'endpoints' ? <EndpointsList modeSeg={modeSeg} /> : <SurfaceSummary modeSeg={modeSeg} />
}

// ---------------------------------------------------------------- summary

function SummaryBlock({ slot, title, count, children }: { slot: string; title: string; count?: number; children: ReactNode }) {
  return <section data-slot={slot} aria-label={title} className="mb-6 min-w-0">
    <h3 className="m-0 mb-1.5 text-[12.5px] font-medium text-fg">
      {title}{count != null && <span className="ml-1.5 font-normal tabular-nums text-fg-subtle">{fmtN(count)}</span>}
    </h3>
    {children}
  </section>
}
const NONE = 'm-0 text-[12.5px] leading-[19px] text-fg-subtle'

function SurfaceSummary({ modeSeg }: { modeSeg: ReactNode }) {
  const { detail } = useRun()
  const model = useRunModel()
  const verdict = useVerdict()
  const nav = useNav()
  const links = useLinks()
  const [, setFindingsTab] = useViewState<string>('findings.tab', 'confirmed')
  const M = model.surface
  // `verdict.leads` is rebuilt with every run-detail refresh, so it doubles as the refresh key.
  const { data, failed } = useLeadsRead(detail.run.id, verdict.leads, false)
  const leads = data?.judgedAssessments ?? []
  // The same projection as every count of the run, so this list and the headline always agree.
  const findings = useMemo(() => {
    const view = projectRunFindings(model.findings, runFindingsScopeContext(model.run, model.detail))
    return [...view.confirmed, ...view.advisories]
      .sort((a, b) => (SEV_ORDER[a.effectiveSeverity] ?? 9) - (SEV_ORDER[b.effectiveSeverity] ?? 9))
  }, [model])
  const endpoints = detail.endpoints ?? []
  const hosts = useMemo(() => {
    const listed = new Map<string, { listed: number; requested: number }>()
    for (const ep of endpoints) {
      const n = listed.get(ep.origin) ?? { listed: 0, requested: 0 }
      listed.set(ep.origin, { listed: n.listed + 1, requested: n.requested + (wasRequested(ep) ? 1 : 0) })
    }
    return M.origins.map(o => ({
      ...o,
      found: findings.filter(x => x.finding.origin === o.origin).length,
      routes: listed.get(o.origin) ?? null,
      waiting: (M.approvalsByOrigin[o.origin] ?? []).filter(a => a.status === 'pending').length,
    })).sort((a, b) => b.found - a.found || a.host.localeCompare(b.host))
  }, [M, findings, endpoints])
  const openLeads = () => { setFindingsTab('leads'); nav.setView('findings') }

  return <>
    <div className={RW.toolbar}>
      <span className="min-w-0 truncate text-[12px] tabular-nums text-fg-subtle">{plural(hosts.length, M.ghost ? 'seed host' : 'host')}</span>
      <span className="min-w-2 flex-1" />
      {modeSeg}
    </div>
    <div className="min-h-0 flex-1 overflow-auto" data-slot="surface-summary">
      <div className="mx-auto w-full min-w-0 max-w-[880px] px-[18px] pb-10 pt-4">
        {M.ghost ? <div className="mb-5 flex items-center gap-2 rounded-[7px] bg-sunk px-2.5 py-2 text-[12px] text-fg-muted shadow-[inset_0_0_0_1px_var(--line)]">
          <StatusGlyph status="waiting" />
          <span className="min-w-0 flex-1">Nothing has been requested. Findings and routes appear here after you approve the scope.</span>
          <button type="button" className={cn(runBtn(), 'ml-auto flex-none')} onClick={() => nav.setView('overview')}>Review scope</button>
        </div> : <>
          <SummaryBlock slot="surface-findings" title="Findings" count={findings.length}>
            {!findings.length && <p className={NONE}>No finding is confirmed.</p>}
            {findings.map(({ finding: f, effectiveSeverity: sev }) => <LinkRow key={f.id} glyph={<SevGlyph sev={sev} />}
              right={<span className="font-mono">{host(f.origin)}</span>}
              title={`${SEV_LABEL[sev] ?? sev} · ${stLabel(normFStatus(f.status))}`}
              onClick={() => links.finding(f.id)}>{f.title}</LinkRow>)}
          </SummaryBlock>
          <SummaryBlock slot="surface-leads" title="Tier 2 leads" count={failed && !data ? undefined : leads.length}>
            {failed && <LeadsReadError what="the reviewed leads" />}
            {data && !leads.length && <p className={NONE}>No Tier 2 lead passed review.</p>}
            {leads.map(j => <LinkRow key={j.assessmentId} glyph={<StatusGlyph status="needs_review" />}
              right={<>
                {judgedImpactOf(j) && <span data-slot="surface-lead-impact">Tier 2 impact {judgedImpactOf(j)} · </span>}
                <span className="font-mono">{host(j.origin)}</span>
              </>}
              title="Tier 2 calibrated impact is advisory and does not block CI"
              onClick={openLeads}>{j.writeUp?.title ?? j.operationKey}</LinkRow>)}
          </SummaryBlock>
          <SummaryBlock slot="surface-routes" title="Requested routes">
            <RequestedRoutes routes={readRoutes(model.report?.body, endpoints)} />
          </SummaryBlock>
        </>}
        <SummaryBlock slot="surface-hosts" title="Hosts" count={hosts.length}>
          {!hosts.length && <p className={NONE}>No hosts yet.</p>}
          {hosts.map(o => <LinkRow key={o.origin} glyph={<Icon name="globe" />} title={o.host} trailing={null}
            className={nav.sel?.kind === 'host' && nav.sel.id === o.origin ? 'bg-sel' : undefined}
            onClick={() => nav.select({ kind: 'host', id: o.origin })}
            right={[
              o.waiting > 0 && plural(o.waiting, 'pending approval'),
              o.found > 0 && plural(o.found, 'finding'),
              o.routes && `${fmtN(o.routes.requested)} of ${plural(o.routes.listed, 'endpoint')} requested`,
            ].filter(Boolean).join(' · ') || undefined}><HostLabel host={o.host} apex={M.apex} max={48} /></LinkRow>)}
        </SummaryBlock>
      </div>
    </div>
  </>
}

// ---------------------------------------------------------------- inspectors

function ExchangeLinks({ origin, max }: { origin: string; max: number }) {
  const model = useRunModel()
  const links = useLinks()
  const xl = model.exchangesByOrigin.get(origin) ?? []
  const [, setOrigin] = useViewState<string>('exchanges.origin', '')
  if (!xl.length) return null
  return <Section title="Exchanges against origin" right={fmtN(xl.length)}>
    {xl.slice(0, max).map(e => <ExchangeLink key={e.id} id={e.id} showHost={false} />)}
    <LinkRow icon="exchanges" onClick={() => { setOrigin(origin); links.view('exchanges') }}>Show every exchange for {host(origin)}</LinkRow>
  </Section>
}

function CellInspector({ sel }: InspectorProps) {
  const model = useRunModel()
  const links = useLinks()
  const nav = useNav()
  const M = model.surface
  const i = sel.id.lastIndexOf('|')
  const o = sel.id.slice(0, i), cat = sel.id.slice(i + 1)
  const cc = CATS.find(c => c[0] === cat)
  if (!cc) return <><PaneHeader title="Coverage note" />
    <PaneBody><EmptyState icon="surface" title="Unknown category">{cat}</EmptyState></PaneBody></>
  const r: Coverage | undefined = M.cov[o]?.[cat]
  const st = (r?.status ?? 'untested') as CoverageStatus
  const all = M.findingsByCell[sel.id] ?? []
  const mapped = st === 'untested'
  const rec = r?.assignmentId ? model.workerById.get(r.assignmentId) : undefined
  const wl = [...(M.workersByOrigin[o] ?? [])].map(w => model.workerById.get(w)!).filter(w => w && w !== rec).sort((a, b) => b.createdAt - a.createdAt)
  const linked = r?.linkedFindingId ? model.findingById.get(r.linkedFindingId) : undefined
  return <>
    <PaneHeader title="Coverage note" sub={<><span className="font-mono text-[12px]">{host(o)}</span> · {cc[2]}</>} />
    <PaneBody><div className={RW.detail}>
      <h2 className="m-0 mb-2 break-words text-[15px] font-semibold leading-[22px] tracking-[-0.012em] text-fg">{cc[1]}</h2>
      <div className="flex flex-wrap items-center gap-2">
        <span className={cn('inline-flex h-[22px] items-center gap-1.5 rounded-[5px] border pl-[7px] pr-2 text-[12px] font-medium', covTileClass(st), st === 'untested' && 'border-line-2 text-fg-subtle')}>
          <CovGlyph status={st} />{COV_L[st]}
        </span>
        <button type="button" className={runBtn({ variant: 'link', size: 'none' })} onClick={() => nav.select({ kind: 'host', id: o }, { push: true })}>
          <span className="font-mono text-[12px]">{host(o)}</span><Icon name="arrowR" />
        </button>
      </div>
      <Section title="Coverage summary">
        {r ? <p>{r.summary}</p> : <p>No coverage note on {cc[1].toLowerCase()} is recorded for this host.</p>}
        {r && (r.enforcingControl || r.proofGapReason || r.updatedAt) && <Props rows={[
          ...(r.enforcingControl ? [['Control', <span className="rw-wrap whitespace-normal break-words leading-[18px]">{r.enforcingControl}</span>] as [ReactNode, ReactNode]] : []),
          ...(r.proofGapReason ? [['Proof gap', <span className="rw-wrap whitespace-normal break-words leading-[18px] text-warn">{r.proofGapReason}</span>] as [ReactNode, ReactNode]] : []),
          ['Updated', fmtDate(r.updatedAt)],
        ]} />}
      </Section>
      {all.length > 0 && <Section title="Findings in this category" right={all.length}>
        {all.map(f => <LinkRow key={f.id} glyph={<><SevGlyph sev={f.severity} /></>} onClick={() => links.finding(f.id)}
          title={`${SEV_LABEL[f.severity] ?? f.severity} · ${stLabel(normFStatus(f.status))}`}>
          <span className="mr-1.5 inline-flex align-[-2px]"><StatusGlyph status={normFStatus(f.status)} /></span>{f.title}{linked?.id === f.id && <span className="text-fg-subtle"> · linked</span>}
        </LinkRow>)}
        {mapped && <p className="mb-2! mt-1.5! flex items-center gap-1.5 text-[12px]! leading-[18px]! text-fg-subtle!">Mapped from the finding’s category; no coverage note was recorded.</p>}
      </Section>}
      {rec && <Section title="Recorded by">
        <LinkRow glyph={<StatusGlyph status={rec.status} />} trailing="workflow" onClick={() => links.worker(rec.id)}>{rec.title}</LinkRow>
      </Section>}
      {wl.length > 0 && <Section title="Other workers on this origin" right={wl.length}>
        {wl.slice(0, 5).map(w => <LinkRow key={w.id} glyph={<StatusGlyph status={w.status} />} right={PHASE_LABEL[w.phase] ?? w.phase} trailing={null} onClick={() => links.worker(w.id)}>{w.title}</LinkRow>)}
        {wl.length > 5 && <p className="mb-2! mt-1.5! flex items-center gap-1.5 text-[12px]! leading-[18px]! text-fg-subtle!">+{wl.length - 5} more · open the origin for the full list</p>}
      </Section>}
      <ExchangeLinks origin={o} max={6} />
    </div></PaneBody>
  </>
}

function HostInspector({ sel }: InspectorProps) {
  const { detail } = useRun()
  const model = useRunModel()
  const links = useLinks()
  const M = model.surface
  const o = sel.id
  const om: SurfaceOrigin | undefined = M.origins.find(x => x.origin === o)
  const fl = M.findingsByOrigin[o] ?? []
  const wl = [...(M.workersByOrigin[o] ?? [])].map(w => model.workerById.get(w)!).filter(Boolean).sort((a, b) => a.createdAt - b.createdAt)
  const aps = (M.approvalsByOrigin[o] ?? []).slice().sort((a, b) => Number(b.status === 'pending') - Number(a.status === 'pending') || b.createdAt - a.createdAt)
  const tm = model.risk.get(o)
  const ranked = detail.threatModel?.entries ?? []
  const rank = ranked.findIndex(e => e.origin === o)
  const notes = Object.values(M.cov[o] ?? {}).filter(x => x.proofGapReason || x.enforcingControl)
  const isRanked = isThreatRanking(ranked)
  const tier = om?.tier ?? 'unranked'
  return <>
    <PaneHeader title="Origin" />
    <PaneBody><div className={RW.detail}>
      {isRanked && <div className="mb-2.5 flex flex-wrap gap-1.5">
        <Tag><TierBars tier={tier} />{RISKL[tier]}</Tag>
        {(om?.tags ?? []).slice(0, 4).map(t => <Tag key={t}>{t}</Tag>)}
      </div>}
      <h2 className="m-0 mb-3 break-words font-mono text-[14px] font-semibold leading-[22px] text-fg">{host(o)}</h2>
      {isRanked && tm && <Section title="Threat model" right={rank >= 0 ? `#${rank + 1} of ${ranked.length}` : undefined}>
        <p>{tm.rationale}</p>
        {tm.surfaceTags.length > 4 && <div className="mb-2.5 flex flex-wrap gap-[5px]">{tm.surfaceTags.slice(4).map(t => <Tag key={t}>{t}</Tag>)}</div>}
      </Section>}
      {aps.length > 0 && <Section title="Approvals" right={aps.filter(a => a.status === 'pending').length ? aps.filter(a => a.status === 'pending').length + ' pending' : aps.length}>
        {aps.slice(0, 6).map(a => <LinkRow key={a.id}
          glyph={<StatusGlyph status={a.status === 'pending' ? 'waiting_approval' : a.status} />} right={stepLabel(a.status, 'approval')}
          trailing="queue" onClick={() => links.queueItem('ap:' + a.id)}><span className="font-mono text-[12px]">{a.method} {a.pathAndQuery}</span></LinkRow>)}
      </Section>}
      {notes.length > 0 && <Section title="Controls and proof gaps" right={notes.length}>
        {notes.map(x => <LinkRow key={x.id} glyph={<CovSwatch status={x.status} size={[14, 11]} />} trailing={null}
          sub={x.proofGapReason ? 'Proof gap: ' + x.proofGapReason : 'Control: ' + x.enforcingControl}
          onClick={() => links.cell(o, x.category)}>{prettyCat(x.category)}</LinkRow>)}
      </Section>}
      {fl.length > 0 && <Section title="Findings" right={fl.length}>
        {fl.slice(0, 12).map(f => <LinkRow key={f.id} glyph={<SevGlyph sev={f.severity} />} onClick={() => links.finding(f.id)}>
          <span className="mr-1.5 inline-flex align-[-2px]"><StatusGlyph status={normFStatus(f.status)} /></span>{f.title}
        </LinkRow>)}
        {fl.length > 12 && <p className="mb-2! mt-1.5! flex items-center gap-1.5 text-[12px]! leading-[18px]! text-fg-subtle!">+{fl.length - 12} more in Findings</p>}
      </Section>}
      {wl.length > 0 && <Section title="Workers" right={wl.length}>
        {wl.slice(0, 8).map(w => <LinkRow key={w.id} glyph={<StatusGlyph status={w.status} />} right={PHASE_LABEL[w.phase] ?? w.phase} trailing={null} onClick={() => links.worker(w.id)}>{w.title}</LinkRow>)}
        {wl.length > 8 && <p className="mb-2! mt-1.5! flex items-center gap-1.5 text-[12px]! leading-[18px]! text-fg-subtle!">+{wl.length - 8} more</p>}
      </Section>}
      <ExchangeLinks origin={o} max={4} />
      {!om && <p className="my-1.5 mb-2 flex items-center gap-1.5 text-[12px] leading-[18px] text-fg-subtle">This origin isn’t on the current surface map.</p>}
    </div></PaneBody>
  </>
}

/** Inspectors this view owns, keyed by selection kind. */
export const surfaceInspectors: InspectorMap = {
  cell: CellInspector,
  host: HostInspector,
  endpoint: EndpointInspector,
}
