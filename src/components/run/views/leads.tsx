// Reviewed leads tab (Findings → Reviewed leads) and the Report's reviewed-tier section. Both show only what a blind
// reviewer promoted: Tier 2 — Live Verified, and the retired Tier 3 of old runs, kept apart from confirmed findings so no
// lead is ever counted, ranked or styled as one. Everything unreviewed sits in the collapsed `InternalLeadsDrawer`.
import { useState } from 'react'
import { dismissSourceEvidencedFindingAction } from '../../../actions-triage.ts'
import { useRun, useVerdict } from '../data.tsx'
import { EmptyState } from '../display.tsx'
import { operatorErrorCopy, plural } from '../format.ts'
import { useToast } from '../toast.tsx'
import { runBtn } from '../tw.ts'
import { InternalLeadsDrawer } from './internal-leads-drawer.tsx'
import {
  judgedMatches,
  LeadsReadError,
  ReviewedTierSections,
  SourceEvidencedCard,
  sourceEvidencedMatches,
  useLeadsRead,
} from './reviewed-lead-cards.tsx'
import type { SourceEvidencedWire } from './reviewed-lead-cards.tsx'

const TIER2_BASIS =
  'Kovo saw the effect of each Tier 2 lead live, and a model judged that it breaks a rule in the source.'
const TIER2_IMPACT = 'The Tier 2 calibrated impact is a CVSS estimate and does not block CI.'

export function LeadsView({
  filter = '',
  onClearFilter,
}: {
  filter?: string
  onClearFilter?: () => void
}) {
  const verdict = useVerdict()
  const { detail, refresh, pending } = useRun()
  const toast = useToast()
  const [busyId, setBusyId] = useState<string | null>(null)
  const runId = detail.run.id
  // `verdict.leads` is rebuilt with every run-detail refresh, so it doubles as the refresh key.
  const { data, failed } = useLeadsRead(runId, verdict.leads, false)
  const all = data?.sourceEvidencedFindings ?? []
  const judged = (data?.judgedAssessments ?? []).filter(j => judgedMatches(j, filter))
  const matching = all.filter(f => sourceEvidencedMatches(f, filter))
  const open = matching.filter(f => f.disposition === 'open')
  const dismissed = matching.filter(f => f.disposition === 'dismissed')
  const total = (data?.judgedAssessments.length ?? 0) + all.length

  const dismiss = async (f: SourceEvidencedWire, note: string) => {
    setBusyId(f.sourceFindingId)
    try {
      await dismissSourceEvidencedFindingAction({
        data: { runId, sourceFindingId: f.sourceFindingId, ...(note ? { notes: note } : {}) },
      })
      await refresh()
      toast.show('Lead dismissed', { icon: 'check', sub: f.title })
    } catch (e) {
      toast.show(operatorErrorCopy(e) || 'Kovo could not dismiss this lead.', { tone: 'error' })
    } finally {
      setBusyId(null)
    }
  }

  return (
    <div
      data-slot="leads-view"
      className="mx-auto flex w-full min-w-0 max-w-[880px] flex-col gap-3 px-[18px] py-3.5"
    >
      {failed && <LeadsReadError what="the reviewed leads" />}
      {data && total === 0 && (
        <EmptyState icon="findings" title="No reviewed leads">
          No Tier 2 lead passed review in this run.
        </EmptyState>
      )}
      {total > 0 && matching.length + judged.length === 0 && (
        <EmptyState
          icon="search"
          title="No reviewed leads match"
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
      )}
      {matching.length + judged.length > 0 && (
        <p data-slot="leads-summary" className="m-0 text-[12.5px] leading-[19px] text-fg-muted">
          {plural(open.length + judged.length, 'reviewed lead')}
          {dismissed.length > 0 ? ` · ${dismissed.length} dismissed` : ''}
          {judged.length > 0 ? `. ${TIER2_BASIS} ${TIER2_IMPACT}` : '.'} Leads are advisory: they are
          never counted as findings.
        </p>
      )}
      <ReviewedTierSections
        judged={judged}
        sourceEvidenced={open}
        dismissOf={f => ({
          busy: busyId === f.sourceFindingId || pending > 0,
          onDismiss: note => void dismiss(f, note),
        })}
      />
      {dismissed.length > 0 && (
        <h3 className="m-0 mt-1 text-[11.5px] font-medium text-fg-subtle">Dismissed leads</h3>
      )}
      {dismissed.map(f => (
        <SourceEvidencedCard key={f.sourceFindingId} f={f} dismiss={null} />
      ))}
      <InternalLeadsDrawer reviewed={data} filter={filter} />
    </div>
  )
}

/** Report section: open reviewed tiers only (read-only cards), never inside the findings table. */
export function ReportLeadsSection(props: { headingClassName: string; bodyClassName: string }) {
  const verdict = useVerdict()
  const { detail } = useRun()
  const { data, failed } = useLeadsRead(detail.run.id, verdict.leads, false)
  const judged = data?.judgedAssessments ?? []
  const open = (data?.sourceEvidencedFindings ?? []).filter(f => f.disposition === 'open')
  const count = judged.length + open.length
  if (!count && !failed) return null
  return (
    <section
      data-slot="report-leads"
      aria-label="Reviewed leads"
      className="flex min-w-0 flex-col gap-3"
    >
      <div>
        <h2 className={props.headingClassName}>Reviewed leads</h2>
        <p className={props.bodyClassName}>
          {judged.length > 0 ? `${TIER2_BASIS} ${TIER2_IMPACT} ` : ''}Leads are advisory: they are not
          counted as findings.
        </p>
      </div>
      {failed && <LeadsReadError what="the reviewed leads" />}
      <ReviewedTierSections judged={judged} sourceEvidenced={open} dismissOf={null} />
    </section>
  )
}
