// Unverified Leads tab (Findings → Leads): every lead as a `LeadDisclosureCard`, kept apart from
// confirmed findings so no lead is ever counted, ranked or styled as one. Open leads first;
// operator-dismissed leads follow in a quiet section. Actions are real server functions only
// (`src/server/app/rpc/leads.ts`): Dismiss records an operator false-positive triage on the
// backing row (server-rejected for confirmed findings); Re-verify asks the coordinator to
// re-attempt confirmation (host-composed `inject_hint`) while the run can still plan. Kernel-rejected
// C19 verification leads (finding-free `verification_leads` store) are listed alongside and are
// dismissed / re-verified by their stored lead id. Open leads render in tier sections: Tier 1.5 Judged
// (advisory policy corroboration, CI exit 0), Tier 2 Runtime-Evidenced (sealed runtime facts) and
// Tier 3 Unverified; a judged lead appears once, as Tier 1.5, never again as a Tier 2/3 card.
import { useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import {
  dismissLeadAction,
  listVerificationLeadsAction,
  reverifyLeadAction,
} from '../../../actions-triage.ts'
import { groupLeadsByTier } from '../../../report-summary.ts'
import type { LeadsByTier, RunLead } from '../../../report-summary.ts'
import { useRun, useRunModel, useVerdict } from '../data.tsx'
import { EmptyState } from '../display.tsx'
import { fmtN, host, operatorErrorCopy, plural } from '../format.ts'
import { StatusGlyph } from '../glyphs.tsx'
import { useLinks, useNav } from '../nav.tsx'
import { useToast } from '../toast.tsx'
import { runBtn } from '../tw.ts'
import { LeadDisclosureCard } from './lead-disclosure-card.tsx'
import type { LeadReverifyState, LeadTraceView } from './lead-disclosure-card.tsx'

function leadMatches(l: RunLead, q: string): boolean {
  if (!q) return true
  const hay = [l.title, l.origin, l.rejectCode, l.missingFact, l.witnessKind, l.gap]
    .filter(Boolean)
    .join(' ')
    .toLowerCase()
  return q
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every(t => hay.includes(t))
}

type LeadsWire = Awaited<ReturnType<typeof listVerificationLeadsAction>>
type StoredLeadWire = LeadsWire['leads'][number]
type JudgedWire = LeadsWire['judgedAssessments'][number]

/** Project one stored verification lead into the tab's lead card shape (no severity). */
function storedRunLead(l: StoredLeadWire, fallbackOrigin: string): RunLead {
  return {
    id: l.leadId ? storedLeadKey(l.leadId) : `lead:${l.title}`,
    findingId: null,
    title: l.title,
    origin: l.origin ?? fallbackOrigin,
    rejectCode: l.rejectCode,
    missingFact: l.missingFact,
    witnessKind: l.witnessKind,
    gap: null,
    trace: l.exchangeIds.map(exchangeId => ({ exchangeId })),
    state: l.status === 'dismissed' ? 'dismissed' : 'open',
    createdAt: null,
    tier: l.tier,
    kisSnapshotId: l.kisSnapshotId,
    admitClass: l.admitClass,
  }
}

/** Lead-card id of a stored lead (the run detail's `lead:<leadId>` identity). */
const storedLeadKey = (leadId: string) => `lead:${leadId}`

/**
 * One card per lead: the stored-lead RPC row replaces the run detail's copy of the same lead, and a lead a Judged
 * assessment corroborates leaves the Tier 2 / Tier 3 lists (it is shown once, as Tier 1.5).
 */
function mergeLeadsByTier(
  detail: LeadsByTier,
  stored: readonly RunLead[],
  judgedLeadIds: ReadonlySet<string>,
): LeadsByTier {
  const storedIds = new Set(stored.map(l => l.id))
  const fromStored = groupLeadsByTier(stored)
  const merge = (base: readonly RunLead[], extra: readonly RunLead[]) =>
    [...base.filter(l => !storedIds.has(l.id)), ...extra].filter(l => !judgedLeadIds.has(l.id))
  return {
    tier2RuntimeEvidenced: merge(detail.tier2RuntimeEvidenced, fromStored.tier2RuntimeEvidenced),
    tier3Unverified: merge(detail.tier3Unverified, fromStored.tier3Unverified),
  }
}

function judgedMatches(j: JudgedWire, q: string): boolean {
  if (!q) return true
  const hay = [j.operationKey, j.origin, j.label, j.steelmanDefense].join(' ').toLowerCase()
  return q
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every(t => hay.includes(t))
}

/** Tier 1.5 Judged card: advisory corroboration over cited source spans; never a confirmed finding. */
function JudgedAssessmentCard({ j }: { j: JudgedWire }) {
  return (
    <article
      data-slot="judged-assessment-card"
      data-assessment-id={j.assessmentId}
      data-lead-tier={j.tier}
      aria-label={'Judged lead: ' + j.operationKey}
      className="min-w-0 rounded-[10px] bg-raise p-3 shadow-[0_0_0_1px_var(--line-2),var(--shadow-sm)]"
    >
      <div
        data-slot="judged-advisory-banner"
        role="note"
        className="mb-2.5 min-w-0 rounded-[7px] bg-warn-soft px-2.5 py-2 text-[12px] leading-[17px] text-fg-muted shadow-[inset_0_0_0_1px_var(--warn-line)]"
      >
        <b className="font-medium text-fg">Tier 1.5 Judged — Advisory, Not Confirmed</b>
        {' — '}A blind reviewer corroborated an explicit source restriction this operation's wire
        behavior violates. It is advisory (CI exit 0), carries no severity, and is excluded from
        every confirmed count.
      </div>
      <h3 className="m-0 mb-1 break-words font-mono text-[13px] font-semibold leading-5 text-fg">
        {j.operationKey}
      </h3>
      <p className="m-0 mb-2.5 break-all font-mono text-[12px] text-fg-subtle">{host(j.origin)}</p>
      <dl className="m-0 flex flex-col gap-1 text-[12px] leading-[18px]">
        <div className="flex min-w-0 items-baseline gap-2">
          <dt className="w-[104px] flex-none text-[11.5px] text-fg-subtle">Label</dt>
          <dd data-slot="judged-label" className="m-0 min-w-0 flex-1 break-words font-mono text-fg">
            {j.label}
          </dd>
        </div>
        <div className="flex min-w-0 items-baseline gap-2">
          <dt className="w-[104px] flex-none text-[11.5px] text-fg-subtle">Steelman defense</dt>
          <dd data-slot="judged-steelman" className="m-0 min-w-0 flex-1 break-words text-fg-muted">
            {j.steelmanDefense}
          </dd>
        </div>
        <div className="flex min-w-0 items-baseline gap-2">
          <dt className="w-[104px] flex-none text-[11.5px] text-fg-subtle">Cited spans</dt>
          <dd className="m-0 flex min-w-0 flex-1 flex-col font-mono text-fg">
            {j.citedSpans.map(sp => (
              <span key={sp.spanId} data-slot="judged-cited-span" className="break-all">
                {`${sp.path}:${sp.startLine}-${sp.endLine}`}
              </span>
            ))}
          </dd>
        </div>
      </dl>
    </article>
  )
}

function TierSection(props: { slot: string; title: string; count: number; children: ReactNode }) {
  if (!props.count) return null
  return (
    <section
      data-slot={props.slot}
      aria-label={props.title}
      className="flex min-w-0 flex-col gap-3"
    >
      <h3 className="m-0 mt-1 text-[12px] font-medium text-fg-muted">
        {props.title}{' '}
        <span className="font-normal tabular-nums text-fg-subtle">{fmtN(props.count)}</span>
      </h3>
      {props.children}
    </section>
  )
}

/** Stored (kernel-rejected) leads of the run, refetched whenever the run model refreshes. */
function useStoredLeads(runId: string, origin: string, refreshKey: unknown) {
  const [stored, setStored] = useState<{
    leads: RunLead[]
    ids: Map<string, string>
    judged: JudgedWire[]
  }>({ leads: [], ids: new Map(), judged: [] })
  useEffect(() => {
    let off = false
    listVerificationLeadsAction({ data: { runId } })
      .then(res => {
        if (off) return
        const ids = new Map<string, string>()
        const leads = res.leads.map(l => {
          const lead = storedRunLead(l, origin)
          if (l.leadId) ids.set(lead.id, l.leadId)
          return lead
        })
        setStored({ leads, ids, judged: res.judgedAssessments })
      })
      .catch(() => {
        // A stale / failed read leaves the finding-backed leads intact; the next refresh retries.
        if (!off) setStored({ leads: [], ids: new Map(), judged: [] })
      })
    return () => {
      off = true
    }
  }, [runId, origin, refreshKey])
  return stored
}

export function LeadsView({
  filter = '',
  onClearFilter,
}: {
  filter?: string
  onClearFilter?: () => void
}) {
  const model = useRunModel()
  const verdict = useVerdict()
  const { refresh, pending } = useRun()
  const links = useLinks()
  const nav = useNav()
  const toast = useToast()
  const [busyId, setBusyId] = useState<string | null>(null)
  const run = model.run
  const stored = useStoredLeads(run.id, run.candidates[0]?.origin ?? '', verdict.leads)
  const byTier = useMemo(
    () =>
      mergeLeadsByTier(
        verdict.leadsByTier,
        stored.leads,
        new Set(stored.judged.map(j => storedLeadKey(j.leadId))),
      ),
    [verdict.leadsByTier, stored.leads, stored.judged],
  )
  const allLeads = useMemo(
    () => [...byTier.tier2RuntimeEvidenced, ...byTier.tier3Unverified],
    [byTier],
  )

  const leads = useMemo(() => allLeads.filter(l => leadMatches(l, filter)), [allLeads, filter])
  const judged = stored.judged.filter(j => judgedMatches(j, filter))
  const open = leads.filter(l => l.state === 'open')
  const openByTier = groupLeadsByTier(open)
  const dismissed = leads.filter(l => l.state === 'dismissed')

  const live =
    run.phase !== 'complete' &&
    !['complete', 'stopped', 'failed'].includes(run.status) &&
    run.status !== 'waiting'
  const reverify: LeadReverifyState = live
    ? { enabled: true, reason: null }
    : {
        enabled: false,
        reason:
          run.status === 'waiting'
            ? 'Start the run to re-verify leads.'
            : 'The run has ended; start a new run to re-verify.',
      }

  const traceOf = (l: RunLead): LeadTraceView[] =>
    l.trace.map(t => {
      const x = model.exchangeById.get(t.exchangeId)
      return {
        exchangeId: t.exchangeId,
        method: x?.method ?? null,
        path: x?.pathAndQuery ?? null,
        status: x?.status ?? null,
      }
    })

  const dismiss = async (l: RunLead, note: string) => {
    const leadId = stored.ids.get(l.id)
    if (!l.findingId && !leadId) return
    setBusyId(l.id)
    try {
      await dismissLeadAction({
        data: {
          runId: run.id,
          ...(leadId ? { leadId } : { findingId: l.findingId! }),
          ...(note ? { notes: note } : {}),
        },
      })
      await refresh()
      toast.show('Lead dismissed', { icon: 'check', sub: l.title })
    } catch (e) {
      toast.show(e instanceof Error ? e.message : 'Kovo could not dismiss this lead.', {
        tone: 'error',
      })
    } finally {
      setBusyId(null)
    }
  }

  const reverifyLead = async (l: RunLead, note: string) => {
    setBusyId(l.id)
    try {
      const asset = run.candidates.find(c => c.origin === l.origin && run.approved.includes(c.id))
      await reverifyLeadAction({
        data: {
          runId: run.id,
          ...(stored.ids.has(l.id) ? { leadId: stored.ids.get(l.id)! } : {}),
          title: l.title,
          ...(l.origin ? { origin: l.origin } : {}),
          ...(asset ? { targetAssetId: asset.id } : {}),
          ...(l.missingFact ? { missingFact: l.missingFact } : {}),
          ...(l.rejectCode ? { rejectCode: l.rejectCode } : {}),
          ...(note ? { note } : {}),
        },
      })
      await refresh()
      toast.show('Re-verification requested', { icon: 'replay', sub: l.title })
    } catch (e) {
      toast.show(operatorErrorCopy(e) || 'Kovo could not request re-verification.', {
        tone: 'error',
      })
    } finally {
      setBusyId(null)
    }
  }

  if (!allLeads.length && !stored.judged.length) {
    return (
      <EmptyState icon="findings" title="No unverified leads">
        Every observation in this run was either confirmed by automated replay or ruled out.
      </EmptyState>
    )
  }
  if (!leads.length && !judged.length) {
    return (
      <EmptyState
        icon="search"
        title="No leads match"
        action={
          onClearFilter ? (
            <button type="button" className={runBtn()} onClick={onClearFilter}>
              Clear filter
            </button>
          ) : undefined
        }
      >
        Try a different filter.
      </EmptyState>
    )
  }

  const card = (l: RunLead) => (
    <LeadDisclosureCard
      key={l.id}
      lead={l}
      trace={traceOf(l)}
      reverify={reverify}
      canDismiss={Boolean(l.findingId || stored.ids.has(l.id)) && l.state === 'open'}
      busy={busyId === l.id || pending > 0}
      onOpenTrace={id => links.exchange(id)}
      onOpenFinding={id => nav.select({ kind: 'finding', id })}
      onDismiss={note => void dismiss(l, note)}
      onReverify={note => void reverifyLead(l, note)}
    />
  )

  return (
    <div
      data-slot="leads-view"
      className="mx-auto flex w-full min-w-0 max-w-[880px] flex-col gap-3 px-[18px] py-3.5"
    >
      <p data-slot="leads-summary" className="m-0 text-[12.5px] leading-[19px] text-fg-muted">
        {plural(open.length + judged.length, 'open lead')}
        {dismissed.length > 0 ? ` · ${dismissed.length} dismissed` : ''}
        {' — '}observed but not confirmed by automated replay. Leads are never counted as findings
        and carry no severity.
      </p>
      <TierSection
        slot="tier15-judged-section"
        title="Tier 1.5 — Judged (Policy-Corroborated, Advisory, CI exit 0)"
        count={judged.length}
      >
        {judged.map(j => (
          <JudgedAssessmentCard key={j.assessmentId} j={j} />
        ))}
      </TierSection>
      <TierSection
        slot="tier2-leads-section"
        title="Tier 2 — Runtime-Evidenced Leads (Sealed Runtime Facts)"
        count={openByTier.tier2RuntimeEvidenced.length}
      >
        {openByTier.tier2RuntimeEvidenced.map(card)}
      </TierSection>
      <TierSection
        slot="tier3-leads-section"
        title="Tier 3 — Unverified Leads"
        count={openByTier.tier3Unverified.length}
      >
        {openByTier.tier3Unverified.map(card)}
      </TierSection>
      {dismissed.length > 0 && (
        <h3 className="m-0 mt-1 text-[11.5px] font-medium text-fg-subtle">Dismissed leads</h3>
      )}
      {dismissed.map(card)}
    </div>
  )
}

/** Report's "Unverified leads" section: titles + host only (no severity), never inside the findings table. */
export function ReportLeadsSection(props: {
  leads: readonly { id: string; title: string; origin: string }[]
  headingClassName: string
  bodyClassName: string
}) {
  if (!props.leads.length) return null
  return (
    <section data-slot="report-leads" aria-label="Unverified leads">
      <h2 className={props.headingClassName}>
        Unverified leads{' '}
        <span className="font-normal tabular-nums text-fg-subtle">{fmtN(props.leads.length)}</span>
      </h2>
      <p className={props.bodyClassName}>
        Observed but not confirmed by automated replay. Leads carry no severity and are not counted
        as findings.
      </p>
      <ul className="m-0 mt-1.5 list-none p-0">
        {props.leads.map(f => (
          <li
            key={f.id}
            data-lead-fid={f.id}
            className="flex min-w-0 items-center gap-2 border-b border-line py-1.5 text-[12.5px]"
          >
            <StatusGlyph status="needs_review" />
            <span className="min-w-0 flex-1 truncate text-fg" title={f.title}>
              {f.title || 'Untitled lead'}
            </span>
            {f.origin && (
              <span className="max-w-[40%] flex-none truncate font-mono text-[12px] text-fg-subtle">
                {host(f.origin)}
              </span>
            )}
          </li>
        ))}
      </ul>
    </section>
  )
}
