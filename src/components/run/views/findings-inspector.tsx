// Finding inspector (owned by Agent Q). Opened from Findings, and by every
// cross-link to a finding (Surface, Workflow, Exchanges, palette…).
//
// Evidence-first order: (1) the verdict card — status, effective severity, latest Verify Fix
// outcome, one-line summary, control vs. variant; (2) Proof — structured receipt diff, composite
// chain rail, cited exchanges (open for confirmed findings); (3) Fix — remediation, code, retests,
// patches. Triage lives in a header popover (`t`); the sticky footer leads with "Copy fix prompt" (primary) beside Verify Fix.
import { lazy, Suspense, useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'

import { triageFindingAction } from '../../../actions-triage.ts'
import type { OperatorSeverityOverride, OperatorTriageStatus } from '../../../actions-triage.ts'
import { indexFindingFixStates, normalizeFindingSeverity, normalizeFindingSeverityOverride } from '../../../findings-view.ts'
import type { FindingFixInfo, FindingFixState } from '../../../findings-view.ts'
import { useRun, useRunModel } from '../data.tsx'
import { Disclosure, EmptyState, FindingTitle, HostLabel, LinkRow, Props, Section, Tag } from '../display.tsx'
import { cap, fmtDate, host, plural } from '../format.ts'
import { CopyMorphIcon, FIX_STATE_LABEL, SevGlyph, StatusGlyph, useCopyFlash } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import { useShortcuts } from '../keyboard.tsx'
import { covCat, normFStatus, SEV_LABEL, stLabel } from '../meta.ts'
import type { FindingRow } from '../model.ts'
import { useLinks } from '../nav.tsx'
import { ExchangeLink, PaneBody, PaneHeader } from '../pane.tsx'
import type { InspectorProps } from '../pane.tsx'
import { useToast } from '../toast.tsx'
import { cn, runBtn, RW } from '../tw.ts'
import {
  CLIPBOARD_ERROR, CLIPBOARD_ERROR_SUB, RateLimitBucketCard, ReproduceBlock, UploadPolicyCard, writeClipboard,
} from './finding-proof-cards.tsx'
import {
  classifyProofFamily, decideControlVariant, extractRateLimitProof, extractUploadPolicyProof, hopStatus, humanizeCategory, presentFinding,
  reproExchangeIdFor, reproTargetOf,
} from './finding-proof-model.ts'
import type {
  FindingPresentation, ProofFamily, ProofPairDecision, RateLimitProof, ReproTarget, UploadPolicyProof,
} from './finding-proof-model.ts'
import { useServerDraft } from '../../settings/useServerDraft.ts'
import { getTriageStatusMeta, getTriageStatusOptions } from './findings.tsx'
import type { FindingWithTriage } from './findings.tsx'
import { savedTriageDraft, triageDraftEquals } from './triage-draft.ts'
import type { TriageDraft } from './triage-draft.ts'
import { CodeLocations, extractReplayInfraFailure, FoundBy, OnSurface, ReplayFailureCallout } from './queue-read.tsx'
import {
  canGeneratePatch, compiledPredicateShaOf, CompositeProofDagCard, EVIDENCE_PAGE_SIZE, EXCHANGES_PAGE_SIZE, extractCompositeProofSummary,
  TIER_L,
} from './finding-verify-dag.tsx'
import type { CompositeDagSummary } from './finding-verify-dag.tsx'
import { FindingFooter, FixHistory, loadProof, useDismiss } from './finding-footer-actions.tsx'
import type { FixPromptContext, ReplayRow } from './finding-footer-actions.tsx'

// Public surface (ReportView, proof viewers): verification gates, composite DAG, and the shared patch proposal card.
export { canGeneratePatch, canVerifyFix, CompositeProofDagCard, EDGE_KIND_LABEL, extractCompositeProofSummary } from './finding-verify-dag.tsx'
export type { CompositeDagEdgeSummary, CompositeDagSummary } from './finding-verify-dag.tsx'
export { PatchProposalCard } from './finding-patch-proposals.tsx'

/** Pre-block text: strings verbatim, structured values pretty-printed (never one compact JSON line). */
const text = (v: unknown) => v == null ? '' : typeof v === 'string' ? v : JSON.stringify(v, null, 2)

/** Expected/Observed table cell: strings inline, structured receipts as an indented block, empty as "—". */
function ObservedValue({ value }: { value: unknown }) {
  if (value == null || value === '') return <span className="font-sans text-fg-subtle">—</span>
  if (typeof value !== 'object') return <>{String(value)}</>
  const pretty = JSON.stringify(value, (_k, v: unknown) => v === null ? undefined : v, 2)
  if (!pretty || pretty === '{}' || pretty === '[]') return <span className="font-sans text-fg-subtle">—</span>
  return <pre data-slot="observed-receipt" className={cn(RW.pre, 'm-0 max-h-40 rounded-none border-0 bg-transparent p-0 text-fg')}>{pretty}</pre>
}

/** Prose with paired backticks rendered as inline code spans (plain React text nodes, no HTML injection). */
function ProseWithCode({ children }: { children: string }) {
  const parts = children.split(/`([^`]+)`/)
  return <>{parts.map((part, i) => i % 2 === 1
    ? <code key={i} className="rounded-[4px] bg-sunk px-1 font-mono text-[11.5px] text-fg">{part}</code>
    : part)}</>
}

const SEVERITY_OVERRIDE_OPTIONS: readonly { value: OperatorSeverityOverride; label: string }[] = [
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
]

// ---------------------------------------------------------------- triage popover

/** Operator triage form (status, severity override, notes) persisted alongside the machine verdict. */
function TriageForm({ runId, f, onSaved }: { runId: string; f: FindingWithTriage; onSaved: () => void }) {
  const { refresh } = useRun()
  const toast = useToast()
  const triage = f.operatorTriage ?? null
  // Background refreshes (SSE, other operators) never clobber unsaved status / severity / notes.
  const [draft, setDraft, meta] = useServerDraft(savedTriageDraft(f), { equals: triageDraftEquals })
  const { status, severityOverride, notes } = draft
  const set = (patch: Partial<TriageDraft>) => setDraft(d => ({ ...d, ...patch }))
  const [saving, setSaving] = useState(false)
  const dirty = meta.dirty

  const save = async () => {
    setSaving(true)
    try {
      await triageFindingAction({ data: { runId, findingId: f.id, status, severityOverride, notes } })
      await refresh()
      toast.show('Triage saved', { icon: 'check', sub: f.title || 'Untitled finding' })
      onSaved()
    } catch (e) {
      toast.show(e instanceof Error ? e.message : 'Kovo could not save triage.', { tone: 'error' })
    } finally {
      setSaving(false)
    }
  }

  return <div data-slot="finding-triage-bar">
    <div className="mb-1.5 flex items-center justify-between gap-2">
      <span className="text-[11.5px] font-medium text-fg-subtle">Triage</span>
      {triage?.updatedAt ? <span className="text-[11px] text-fg-subtle">Updated <span className="num">{fmtDate(triage.updatedAt)}</span></span> : null}
    </div>
    <div className="flex flex-wrap items-center gap-1.5">
      <select aria-label="Triage status" className={cn(RW.fieldInput, 'min-w-[130px] flex-1')} value={status} disabled={saving}
        onChange={e => set({ status: e.target.value as OperatorTriageStatus })}>
        {getTriageStatusOptions().map(opt => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
      </select>
      <select aria-label="Severity override" className={cn(RW.fieldInput, 'min-w-[135px] flex-1')} value={severityOverride ?? ''} disabled={saving}
        onChange={e => set({ severityOverride: (e.target.value || null) as OperatorSeverityOverride | null })}>
        <option value="">{f.severity ? `Severity: Machine (${SEV_LABEL[f.severity] ?? f.severity})` : 'Severity: Machine (unrated)'}</option>
        {SEVERITY_OVERRIDE_OPTIONS.map(opt => <option key={opt.value} value={opt.value}>Override: {opt.label}</option>)}
      </select>
    </div>
    <textarea aria-label="Operator triage notes" rows={2} className={cn(RW.fieldTextarea, 'mt-1.5 w-full')} placeholder="Operator triage notes…"
      value={notes} disabled={saving} onChange={e => set({ notes: e.target.value })} />
    <div className="mt-1.5 flex items-center justify-end gap-2">
      {dirty && meta.serverChanged && <span role="status" className="mr-auto text-[11.5px] text-fg-subtle">Updated elsewhere ·{' '}
        <button type="button" className={runBtn({ variant: 'link' })} onClick={meta.acceptServer}>Reload</button></span>}
      <button type="button" className={runBtn({ variant: dirty ? 'primary' : 'default', size: 'sm' })} disabled={!dirty || saving} onClick={() => void save()}>
        <Icon name="check" />{saving ? 'Saving…' : 'Save'}
      </button>
    </div>
  </div>
}

/** Header `Triage ▾` popover (`t` toggles it); a dot marks a set status, severity override or note. */
function TriagePopover({ runId, f }: { runId: string; f: FindingWithTriage }) {
  const [open, setOpen] = useState(false)
  const close = useCallback(() => setOpen(false), [])
  const ref = useDismiss(open, close)
  useEffect(() => { setOpen(false) }, [f.id])
  useShortcuts([{ key: 't', run: () => setOpen(o => !o) }], { priority: 20 })
  const t = f.operatorTriage
  const isSet = Boolean(t && (t.status !== 'open' || t.severityOverride || t.notes?.trim()))
  return <div ref={ref}>
    <button type="button" data-testid="triage-toggle" className={cn(runBtn({ variant: open ? 'ghostOn' : 'ghost', size: 'sm' }), 'relative')}
      aria-haspopup="dialog" aria-expanded={open} title={'Triage (T)' + (isSet ? ' · set' : '')} onClick={() => setOpen(o => !o)}>
      Triage<Icon name="chev" className="text-fg-subtle" />
      {isSet && <span data-slot="triage-dot" aria-hidden="true" className="absolute right-0.5 top-0.5 size-1.5 rounded-full bg-accent" />}
    </button>
    {/* Anchored to the inspector aside (nearest positioned ancestor) so it spans the pane at any width. */}
    {open && <div role="dialog" aria-label="Triage" data-slot="triage-popover"
      className="absolute inset-x-3 top-[46px] z-30 rounded-card bg-raise p-2.5 shadow-[0_0_0_1px_var(--line-2),var(--shadow-pop)]">
      <TriageForm key={f.id} runId={runId} f={f} onSaved={close} />
    </div>}
  </div>
}

// ---------------------------------------------------------------- lazy proof viewers

const ReceiptView = lazy(() => loadProof().then(m => ({ default: m.ReceiptView })))
const ControlVariantCells = lazy(() => loadProof().then(m => ({ default: m.ControlVariantCells })))
const ReceiptTree = lazy(() => loadProof().then(m => ({ default: m.ReceiptTree })))
/** Lazily loaded `CompositeDagRail` (code-split proof viewers chunk), shared with ReportView. */
export const LazyDagRail = lazy(() => loadProof().then(m => ({ default: m.CompositeDagRail })))

// ---------------------------------------------------------------- verdict + proof beats

/** Pane-header sub: "High · host" with no dangling separator; "Unrated" when both are empty. */
function findingSub(sev: string, origin: string): string {
  return [sev ? (SEV_LABEL[sev] ?? sev) : '', origin ? host(origin) : ''].filter(Boolean).join(' · ') || 'Unrated'
}

/** First sentence of the reason for the verdict card's one-line "what happened". */
function firstSentence(s: string | null | undefined): string {
  const t = (s ?? '').trim()
  const m = /^(.{12,}?[.!?])(\s|$)/.exec(t)
  return m ? m[1]! : t
}

/** Inspector property rows; values that can be long carry titles and truncate or wrap as chips. */
function findingPropRows(
  f: FindingRow,
  spans: readonly string[],
  on: { origin: () => void; category?: () => void },
): [ReactNode, ReactNode, (() => void)?][] {
  const rows: [ReactNode, ReactNode, (() => void)?][] = []
  if (f.origin) rows.push(['Origin', <HostLabel host={host(f.origin)} max={36} className="font-mono text-[12px]" />, on.origin])
  rows.push(['Category', humanizeCategory(f.category), on.category])
  if (f.cwe) rows.push(['Weakness', <span className="font-mono text-[12px]" title={f.cwe}>{f.cwe}</span>])
  if (f.verificationTier) rows.push(['Verified', TIER_L[f.verificationTier] ?? cap(f.verificationTier)])
  if (spans.length > 1) {
    rows.push(['Spans', <span className="rw-wrap flex min-w-0 flex-wrap gap-1 py-0.5" data-slot="finding-spans">
      {spans.map(o => host(o)).map((h, i) => <Tag key={i + h} mono title={h} className="max-w-full"><span className="min-w-0 truncate">{h}</span></Tag>)}
    </span>])
  }
  return rows
}

const BADGE_FADE = 'transition-[color,background-color,border-color,opacity] duration-150 ease-out motion-reduce:transition-none'
const FIX_TAG_TONE: Record<FindingFixState, string> = {
  none: '', verifying: 'text-fg-muted shadow-[inset_0_0_0_1px_var(--line-2)]', verified_fixed: 'bg-ok-soft text-ok', still_reproducible: 'bg-danger-soft text-danger',
}

/** What the provenance line needs (all already in the browser; display-only, never decides a verdict). */
export interface ProofProvenanceInfo {
  replay?: Pick<ReplayRow, 'attemptCount' | 'verifiedInline' | 'proofVerdict'>
  replayMode: CompositeDagSummary['replayMode'] | null
  chainConfirmed: boolean | null
  oracle: string | null
  predicateSha: string | null
}

/** Concise "how was this proven" line under the verdict tags: replay status · attempts · oracle · predicate sha (copyable). */
function ProofProvenance({ info }: { info: ProofProvenanceInfo }) {
  const toast = useToast()
  const [copied, flash] = useCopyFlash()
  const { replay, oracle, predicateSha } = info
  const base = 'm-0! mb-2! flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11.5px]! leading-[17px]!'
  if (!replay) {
    return <p data-testid="proof-provenance" data-replayed="false" className={cn(base, 'text-warn!')}>
      <Icon name="alert" className="flex-none" /><span>Not replayed — judge/static evidence only</span>
    </p>
  }
  const confirmed = replay.proofVerdict === 'confirmed' || info.chainConfirmed === true
  const how = !confirmed ? 'Replay did not confirm'
    : replay.verifiedInline ? 'Verified inline by replay'
      : info.replayMode === 'one_shot_transcript' ? 'Replayed from recorded transcript' : 'Replayed from clean session'
  const attempts = Math.max(1, Math.trunc(Number(replay.attemptCount) || 1))
  const copySha = async () => {
    if (!predicateSha) return
    try {
      await writeClipboard(predicateSha)
      flash()
    } catch {
      toast.show(CLIPBOARD_ERROR, { tone: 'error', sub: CLIPBOARD_ERROR_SUB })
    }
  }
  const dot = <span aria-hidden="true" className="text-fg-faint"> · </span>
  return <p data-testid="proof-provenance" data-replayed={confirmed ? 'true' : 'false'} className={cn(base, 'text-fg-muted!')}>
    <span className={cn('inline-flex items-center gap-1 font-medium', confirmed ? 'text-fg' : 'text-warn')}>
      <Icon name={confirmed ? 'replay' : 'alert'} className="flex-none" />{how}
    </span>
    {dot}<span data-slot="provenance-attempts" className="tabular-nums">{plural(attempts, 'attempt')}</span>
    {oracle && <>{dot}<span className="min-w-0">oracle <code className="rounded-[4px] bg-sunk px-1 font-mono text-[11px] text-fg [overflow-wrap:anywhere]">{oracle}</code></span></>}
    {predicateSha && <>{dot}<span className="inline-flex min-w-0 items-center gap-1">predicate sha256{' '}
      <button type="button" data-testid="provenance-sha" title={`Copy predicate sha256 ${predicateSha}`} aria-label="Copy predicate sha256"
        className="inline-flex h-auto cursor-pointer items-center gap-1 whitespace-nowrap rounded-[4px] border-0 bg-sunk px-1 font-mono text-[11px] text-fg shadow-none hover:bg-hover"
        onClick={() => void copySha()}>
        {predicateSha.slice(0, 12)}…<CopyMorphIcon copied={copied} size={11} />
      </button>
    </span></>}
  </p>
}

/** Beat 1: the single elevated verdict surface (status, effective severity, Verify Fix outcome, summary, control vs. variant). */
function VerdictCard({ f, st, sev, machineSev, fix, triage, replay, noReceipt, view, cv, provenance }: {
  f: FindingRow
  st: ReturnType<typeof normFStatus>
  sev: string
  machineSev: string
  fix: FindingFixInfo
  triage: FindingWithTriage['operatorTriage']
  replay?: ReplayRow
  noReceipt: boolean
  view: FindingPresentation
  cv: ProofPairDecision
  provenance: ProofProvenanceInfo
}) {
  const triageMeta = triage && triage.status !== 'open' ? getTriageStatusMeta(triage.status) : null
  const fixText = fix.state === 'none' ? null
    : [(st === 'confirmed' ? 'Confirmed' : stLabel(st)) + ' → ' + FIX_STATE_LABEL[fix.state], fix.at ? fmtDate(fix.at) : ''].filter(Boolean).join(' · ')
  const summary = view.summary
  return <section data-slot="verdict-card" aria-label="Verdict" className="mb-4 min-w-0 rounded-[10px] bg-raise p-3 shadow-[0_0_0_1px_var(--line-2),var(--shadow-sm)]">
    <div className="mb-2 flex min-w-0 flex-wrap items-center gap-1.5">
      <Tag tone={st === 'confirmed' ? 'accent' : st === 'static_verified' ? 'solid' : st === 'needs_review' ? 'warn' : undefined} className={BADGE_FADE}><StatusGlyph status={st} />{stLabel(st)}</Tag>
      <Tag title={sev !== machineSev ? `Operator override · machine severity ${SEV_LABEL[machineSev] ?? machineSev}` : undefined}>
        <SevGlyph sev={sev} />{sev ? (SEV_LABEL[sev] ?? sev) : 'Unrated'}
      </Tag>
      {fixText && <span data-slot="fix-header-tag" data-fix-state={fix.state} className={cn('inline-flex h-5 min-w-0 items-center gap-1 rounded-[10px] px-[7px] text-[11.5px] font-medium', BADGE_FADE, FIX_TAG_TONE[fix.state])}>
        <span className="min-w-0 truncate">{fixText}</span>
      </span>}
      {noReceipt && <Tag tone="warn">No receipt attached</Tag>}
      {triageMeta && <Tag tone={triageMeta.tone}>Triage: {triageMeta.short}</Tag>}
    </div>
    <ProofProvenance info={provenance} />
    {st === 'needs_review' && <div data-slot="needs-review-banner" className="mb-2.5 flex items-start gap-2 rounded-[7px] bg-warn-soft px-2.5 py-2 text-[12px] leading-[17px] text-fg-muted shadow-[inset_0_0_0_1px_var(--warn-line)]">
      <Icon name="alert" className="mt-0.5 flex-none text-warn" />
      <span><b className="font-medium text-fg">Unverified lead — not confirmed</b> — Kovo observed supporting evidence, but automated replay did not confirm it{f.runtimeProofGap ? ': ' + f.runtimeProofGap : '.'} It is not counted as a finding; review the evidence and dismiss or re-verify it from the Leads tab.</span>
    </div>}
    <h2 className="m-0 mb-1.5 break-words text-[15px] font-semibold leading-[22px] tracking-[-0.012em] text-fg"><FindingTitle title={view.title} /></h2>
    {summary && <p data-slot="verdict-summary" className={cn('m-0 break-words text-[12.5px] leading-[19px] text-fg-muted', cv.show && 'mb-2.5')}>{summary}</p>}
    {cv.show && <Suspense fallback={<div className="h-[44px]" aria-hidden="true" />}>
      <ControlVariantCells diff={replay?.lastVerificationDiff} proofReceipt={replay?.proofReceipt} exchangeIds={f.exchangeIds ?? []} pair={cv.pair} />
    </Suspense>}
  </section>
}

export interface ProofCards {
  family: ProofFamily
  upload: UploadPolicyProof | null
  rateLimit: RateLimitProof | null
  mintedAtMs: number | null
  cv: ProofPairDecision
  reproId?: string
  reproFallback: ReproTarget | null
}

/** Beat 2: evidence — oracle-aware proof card, expected/observed, control vs. variant diff, inline repro and cited exchanges. */
function ProofBeat({ f, st, replay, dag, exIds, view, cards }: {
  f: FindingRow
  st: string
  replay?: ReplayRow
  dag: CompositeDagSummary | null
  exIds: readonly string[]
  view: FindingPresentation
  cards: ProofCards
}) {
  const model = useRunModel()
  const obs = f.check?.observed
  const hasCheck = Boolean(f.check && (f.check.expected || obs !== undefined))
  const longReason = !view.reasonIsMachine && Boolean(f.reason && firstSentence(f.reason) !== f.reason.trim())
  const hasRepro = Boolean(cards.reproId || cards.reproFallback?.origin)
  const familyCard = cards.family === 'upload_policy' && cards.upload
    ? <UploadPolicyCard proof={cards.upload} mintedAtMs={cards.mintedAtMs} />
    : cards.family === 'xff_ratelimit' && cards.rateLimit
      ? <RateLimitBucketCard proof={cards.rateLimit} />
      : null
  if (!hasCheck && !replay && !dag && !exIds.length && !longReason && !familyCard && !hasRepro) return null
  return <Disclosure title="Proof" defaultOpen={st === 'confirmed' || st === 'needs_review'}
    right={[replay ? 'receipt' : '', exIds.length ? plural(exIds.length, 'exchange') : ''].filter(Boolean).join(' · ') || undefined}>
    <div data-slot="proof-beat" className="min-w-0 pt-1">
      {longReason && <p className="mb-2.5! text-fg!">{f.reason}</p>}
      {familyCard}
      {hasCheck && <div className={cn(RW.cmp, 'divide-y divide-line')}>
        <div className="grid grid-cols-[72px_1fr] text-[12px] leading-[18px]">
          <span className="min-w-0 border-r border-line bg-sunk px-2.5 py-[7px] text-fg-subtle">Expected</span>
          <span className="min-w-0 break-words px-2.5 py-[7px] text-fg-muted [overflow-wrap:anywhere]">{f.check?.expected || '—'}</span>
        </div>
        <div className="grid grid-cols-[72px_1fr] text-[12px] leading-[18px]">
          <span className="min-w-0 border-r border-line bg-sunk px-2.5 py-[7px] text-fg-subtle">Observed</span>
          <span className="min-w-0 break-words px-2.5 py-[7px] font-mono text-[12px] text-fg [overflow-wrap:anywhere]"><ObservedValue value={obs} /></span>
        </div>
      </div>}
      <Suspense fallback={<p className="text-[12px]! text-fg-subtle!">Loading proof…</p>}>
        {dag && <CompositeProofDagCard summary={dag} variant="plain"><LazyDagRail summary={dag} /></CompositeProofDagCard>}
        {replay && cards.cv.show && <ReceiptView diff={replay.lastVerificationDiff} proofReceipt={replay.proofReceipt} exchangeIds={exIds} pair={cards.cv.pair} />}
      </Suspense>
      {hasRepro && <ReproduceBlock key={f.id} exchangeId={cards.reproId} fallback={cards.reproFallback} />}
      {exIds.length > 0 && <div data-slot="proof-exchanges" className="mb-1">
        {exIds.slice(0, 3).map(id => <ExchangeLink key={id} id={id} showHost={model.exchangeById.get(id)?.origin !== f.origin} />)}
        {exIds.length > 3 && <p className="mt-1! text-[12px]! text-fg-subtle!">{plural(exIds.length - 3, 'more exchange')} under Technical details.</p>}
      </div>}
    </div>
  </Disclosure>
}

export function FindingInspector({ sel }: InspectorProps) {
  const model = useRunModel()
  const links = useLinks()
  const [showAllExchanges, setShowAllExchanges] = useState(false)
  const [showAllEvidence, setShowAllEvidence] = useState(false)
  useEffect(() => {
    setShowAllExchanges(false)
    setShowAllEvidence(false)
  }, [sel.id])
  const f = model.findingById.get(sel.id)
  if (!f) {
    return <>
      <PaneHeader title="Finding" sub={<span title={`Finding ${sel.id}`}>Not found</span>} />
      <PaneBody><EmptyState icon="findings" title="Finding not found">It may have been superseded since the run refreshed.</EmptyState></PaneBody>
    </>
  }
  const st = normFStatus(f.status)
  const cat = covCat(f.category)
  const chain = f.findingKind === 'multi_step_chain'
  const replay = model.detail.replaySpecs.find(r => (f.replaySpecId && r.id === f.replaySpecId) || r.findingId === f.id)
  const retests = model.detail.retestRuns.filter(r => r.findingId === f.id).slice().sort((a, b) => b.createdAt - a.createdAt)
  const compositeDag = extractCompositeProofSummary(replay, retests)
  const spans = replay?.sourceOrigins ?? []
  const exIds = f.exchangeIds ?? []
  const evs = f.evidenceIds.map(id => model.evidenceById.get(id)).filter(Boolean)
  const visibleExIds = showAllExchanges ? exIds : exIds.slice(0, EXCHANGES_PAGE_SIZE)
  const visibleEvs = showAllEvidence ? evs : evs.slice(0, EVIDENCE_PAGE_SIZE)
  const workers = model.findingWorkers.get(f.id) ?? []
  const superseded = f.supersededByFindingId ? model.findingById.get(f.supersededByFindingId) : undefined
  const codeLocs = f.codeLocations ?? []
  const diff = replay?.lastVerificationDiff as unknown
  const replayInfraFailure = extractReplayInfraFailure(f, diff)
  const triage = (f as FindingWithTriage).operatorTriage ?? null
  const machineSev = f.severity ? normalizeFindingSeverity(f.severity) : ''
  const sev = normalizeFindingSeverityOverride(triage?.severityOverride) ?? machineSev
  const fix = indexFindingFixStates([f], model.detail).get(f.id) ?? { state: 'none' as const, at: null }
  const fixLabel = fix.state === 'none' ? null : FIX_STATE_LABEL[fix.state]
  const hasPatches = (model.detail.patchProposals ?? []).some(p => p.findingId === f.id)

  // Oracle-aware proof: classify the proof family, parse its evidence, and decide whether a genuine
  // control vs. variant pair exists (policy inspections and multi-phase bursts never get one).
  const family = classifyProofFamily(f, replay?.proofReceipt, Boolean(compositeDag))
  const upload = family === 'upload_policy' ? extractUploadPolicyProof(f, replay?.proofReceipt) : null
  const rateLimit = family === 'xff_ratelimit' ? extractRateLimitProof(f, replay?.proofReceipt) : null
  const cv = decideControlVariant({ family, diff: replay?.lastVerificationDiff, proofReceipt: replay?.proofReceipt, exchangeIds: exIds, statusOf: id => model.exchangeById.get(id)?.status })
  const view = presentFinding(f, family, { upload, rateLimit, steps: compositeDag?.hops.length, claimedImpact: compositeDag?.claimedImpact, proofReceipt: replay?.proofReceipt })
  const reproId = reproExchangeIdFor(family, { upload, rateLimit }, exIds, id => model.exchangeById.has(id))
  const prompt: FixPromptContext = {
    family, view, upload, rateLimit, claimedImpact: compositeDag?.claimedImpact ?? null, reproFallback: reproTargetOf(replay?.proofReceipt),
    steps: compositeDag ? compositeDag.hops.map(h => ({
      actor: h.actor, method: h.method, origin: h.origin, path: h.pathAndQuery, claim: h.claimedDelta,
      status: hopStatus(h.exchangeIds, id => model.exchangeById.get(id)?.status),
    })) : null,
  }
  const cards: ProofCards = {
    family, upload, rateLimit, cv, reproId,
    mintedAtMs: upload?.signedExchangeId ? model.exchangeById.get(upload.signedExchangeId)?.createdAt ?? null : null,
    reproFallback: prompt.reproFallback,
  }
  const oracleRule = replay?.proofReceipt && typeof replay.proofReceipt === 'object'
    ? (replay.proofReceipt as { verification?: { rule?: unknown } }).verification?.rule
    : undefined
  const internals: [ReactNode, ReactNode][] = [
    ...(typeof oracleRule === 'string' && oracleRule ? [['Oracle', <span className="font-mono text-[12px]">{oracleRule}</span>] as [ReactNode, ReactNode]] : []),
    ...(compositeDag ? [
      ['Chain ID', <span className="min-w-0 truncate font-mono text-[12px]" title={compositeDag.chainId}>{compositeDag.chainId}</span>],
      ['Replay mode', compositeDag.replayMode === 'fresh_clean_replay' ? 'Mode-A · fresh replay' : 'Mode-B · transcript'],
      ...(compositeDag.terminalOracleFamily ? [['Terminal oracle', <span className="font-mono text-[12px]">{compositeDag.terminalOracleFamily}</span>]] : []),
      ['Terminal hop', <span className="font-mono text-[12px]">{compositeDag.terminalHopId}</span>],
      ...(compositeDag.patchBrokeHopId ? [['Patch broke at', <span className="font-mono text-[12px]">{compositeDag.patchBrokeHopId}</span>]] : []),
    ] as [ReactNode, ReactNode][] : []),
  ]
  const provenance: ProofProvenanceInfo = {
    replay, replayMode: compositeDag?.replayMode ?? null, chainConfirmed: compositeDag?.confirmed ?? null,
    oracle: typeof oracleRule === 'string' && oracleRule ? oracleRule : compositeDag?.terminalOracleFamily ?? null,
    predicateSha: compiledPredicateShaOf(replay?.proofReceipt),
  }
  const machineReason = view.reasonIsMachine && f.reason?.trim() ? f.reason.trim() : null
  const chainVerdict = compositeDag?.verificationReason && compositeDag.verificationReason !== machineReason ? compositeDag.verificationReason : null

  const hasTechnicalDetails = Boolean(
    f.verification || replay || f.counterevidence || internals.length || machineReason
    || f.confidenceRationale || f.severityChangeConditions || f.runtimeProofGap
    || workers.length || cat || exIds.length || evs.length,
  )
  const techSummary = [
    exIds.length ? plural(exIds.length, 'exchange') : '',
    evs.length ? plural(evs.length, 'record') : '',
  ].filter(Boolean).join(' · ')

  const bannerCls = 'mb-3 flex items-center gap-2 rounded-[7px] bg-sunk px-2.5 py-2 text-[12px] text-fg-muted shadow-[inset_0_0_0_1px_var(--line)]'

  return <>
    <PaneHeader title="Finding" sub={<span title={`Finding ${f.id}`}>{findingSub(sev, f.origin)}</span>}
      extra={<TriagePopover runId={model.detail.run.id} f={f as FindingWithTriage} />} />
    <PaneBody><div className={cn(RW.detail, 'pb-6 [overflow-wrap:anywhere]')}>
      {superseded && <div className={bannerCls}><Icon name="alert" /><span>Superseded by a newer finding.</span>
        <button type="button" className={cn(runBtn({ variant: 'ghost' }), 'ml-auto')} onClick={() => links.finding(superseded.id)}>Open<Icon name="arrowR" /></button></div>}
      <VerdictCard f={f} st={st} sev={sev} machineSev={machineSev} fix={fix} triage={triage} replay={replay} view={view} cv={cv}
        provenance={provenance}
        noReceipt={st === 'confirmed' && !replay && !evs.length && !exIds.length} />
      {replayInfraFailure && <ReplayFailureCallout reason={replayInfraFailure} />}
      <Props rows={findingPropRows(f, spans, {
        origin: () => links.host(f.origin),
        category: cat ? () => links.cell(f.origin, cat) : undefined,
      })} />

      {view.impact && <Section title="Why it matters"><p><ProseWithCode>{view.impact}</ProseWithCode></p></Section>}

      <ProofBeat f={f} st={st} replay={replay} dag={compositeDag} exIds={exIds} view={view} cards={cards} />

      {(view.remediation || view.recheck || codeLocs.length > 0 || canGeneratePatch(f) || hasPatches || retests.length > 0) && <Section title="Fix" right={fixLabel ?? undefined}>
        {view.remediation && <p><ProseWithCode>{view.remediation}</ProseWithCode></p>}
        {view.recheck && <p><b className="font-medium text-fg">Recheck.</b> <ProseWithCode>{view.recheck}</ProseWithCode></p>}
        {!view.remediation && !view.recheck && !codeLocs.length && <p className="text-fg-subtle!">No remediation guidance was recorded for this finding.</p>}
        <CodeLocations codeLocs={codeLocs} />
        <FixHistory f={f} replay={replay} />
      </Section>}

      {hasTechnicalDetails && <Disclosure title="Technical details & raw evidence" right={techSummary || undefined}>
        <Props rows={[
          ['Kind', <>{chain ? <><Icon name="chain" />Multi-step chain</> : 'Baseline check'}{f.check?.id && !chain && <span className="font-mono text-[12px] text-fg-subtle">{f.check.id}</span>}</>],
          ...(f.confidence ? [['Confidence', cap(f.confidence)] as [string, ReactNode]] : []),
        ]} />
        {(internals.length > 0 || machineReason || chainVerdict) && <Section title="Proof internals">
          <div data-slot="proof-internals">
            {internals.length > 0 && <Props className="mb-2" rows={internals} />}
            {machineReason && <p data-slot="kernel-verdict"><b className="font-medium text-fg">Kernel verdict.</b> <span className="font-mono text-[11.5px]">{machineReason}</span></p>}
            {chainVerdict && <p><b className="font-medium text-fg">Chain verdict.</b> {chainVerdict}</p>}
          </div>
        </Section>}
        {replay && !cv.show && <Suspense fallback={null}><ReceiptTree diff={replay.lastVerificationDiff} proofReceipt={replay.proofReceipt} /></Suspense>}
        {f.verification && <Section title="Verification"><p>{f.verification}</p></Section>}
        {replay && <Section title="Automated replay" right={replay.verifiedInline ? 'Verified inline' : plural(replay.attemptCount, 'attempt')}>
          <p title={`Replay spec ${replay.id}`}>Automated replay over {(replay.sourceOrigins ?? []).map(host).filter(Boolean).join(', ') || 'the recorded origins'}. {cv.show ? 'Re-sends the recorded HTTP requests directly and compares control vs. variant responses; the structured receipt is under Proof.' : 'Re-sends the recorded HTTP requests directly and re-checks the oracle; the structured receipt is below.'}</p>
          {typeof diff === 'string' && diff.trim() && <pre className={RW.pre}>{text(diff)}</pre>}
        </Section>}
        {f.counterevidence && <Section title="Counterevidence"><p>{f.counterevidence}</p></Section>}
        {(f.confidenceRationale || f.severityChangeConditions || f.runtimeProofGap) && <Section title="Confidence & proof">
          {f.confidenceRationale && <p>{f.confidenceRationale}</p>}
          {f.severityChangeConditions && <p><b className="font-medium text-fg">Severity would change if</b> {f.severityChangeConditions}</p>}
          {f.runtimeProofGap && <p><b className="font-medium text-fg">Runtime proof gap.</b> {f.runtimeProofGap}</p>}
        </Section>}
        <FoundBy workers={workers} />
        {cat && <OnSurface origin={f.origin} category={cat} />}
        {exIds.length > 0 && <Section title="Exchanges" right={<span className="tabular-nums">{exIds.length}</span>}>
          {visibleExIds.map(id => <ExchangeLink key={id} id={id} showHost={model.exchangeById.get(id)?.origin !== f.origin} />)}
          {exIds.length > EXCHANGES_PAGE_SIZE && (
            <button
              type="button"
              className={cn(runBtn({ variant: 'link', size: 'none' }), 'mt-1 text-[12px]')}
              onClick={() => setShowAllExchanges(v => !v)}
            >
              {showAllExchanges ? `Show first ${EXCHANGES_PAGE_SIZE} items` : `Show all ${exIds.length} items`}
            </button>
          )}
        </Section>}
        {evs.length > 0 && <Section title="Evidence records" right={<span className="tabular-nums">{evs.length}</span>}>
          {visibleEvs.map(e => <LinkRow key={e!.id} icon="fact" right={e!.kind} trailing={null} onClick={() => links.evidence(e!.id)}>{e!.title}</LinkRow>)}
          {evs.length > EVIDENCE_PAGE_SIZE && (
            <button
              type="button"
              className={cn(runBtn({ variant: 'link', size: 'none' }), 'mt-1 text-[12px]')}
              onClick={() => setShowAllEvidence(v => !v)}
            >
              {showAllEvidence ? `Show first ${EVIDENCE_PAGE_SIZE} items` : `Show all ${evs.length} items`}
            </button>
          )}
        </Section>}
      </Disclosure>}
    </div></PaneBody>
    <FindingFooter f={f} replay={replay} primaryExchangeId={reproId} fix={fix} fixLabel={fixLabel} prompt={prompt} />
  </>
}
