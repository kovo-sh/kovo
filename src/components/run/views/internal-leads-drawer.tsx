// "Internal Investigation Leads (debug)": the collapsed drawer under Findings → Reviewed leads. It holds everything no
// reviewer promoted: kernel-rejected / unproved `verification_leads` rows and finding-backed drafts. The stored rows are
// requested (`includeInternal: true`) only while the drawer is open, because its body mounts on open. Actions are real
// server functions (`src/server/app/rpc/leads.ts`): Dismiss records an operator disposition; Re-verify asks the
// coordinator to re-attempt confirmation (host-composed `inject_hint`) while the run can still plan.
import { useMemo, useState } from 'react'
import { dismissLeadAction, reverifyLeadAction } from '../../../actions-triage.ts'
import { openLeadCount } from '../../../report-summary.ts'
import type { RunLead } from '../../../report-summary.ts'
import { useRun, useRunModel, useVerdict } from '../data.tsx'
import { Disclosure } from '../display.tsx'
import { fmtN, operatorErrorCopy } from '../format.ts'
import { useLinks, useNav } from '../nav.tsx'
import { useToast } from '../toast.tsx'
import { LeadDisclosureCard } from './lead-disclosure-card.tsx'
import type { LeadReverifyState, LeadTraceView } from './lead-disclosure-card.tsx'
import { LeadsReadError, matchesTerms, useLeadsRead } from './reviewed-lead-cards.tsx'
import type { LeadsWire } from './reviewed-lead-cards.tsx'

type UnverifiedLeadWire = NonNullable<LeadsWire['internalLeads']>[number]

/** Project one stored verification lead into the tab's lead card shape (no severity). */
function storedRunLead(l: UnverifiedLeadWire, fallbackOrigin: string): RunLead {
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
    custody: l.custody,
    kisSnapshotId: l.kisSnapshotId,
    admitClass: l.admitClass,
  }
}

/** Lead-card id of a stored lead (the run detail's `lead:<leadId>` identity). */
const storedLeadKey = (leadId: string) => `lead:${leadId}`

/** Lead-card ids a reviewed tier promoted: shown once, as that tier, never again as an internal lead. */
function promotedLeadKeys(reviewed: LeadsWire | null): ReadonlySet<string> {
  if (!reviewed) return new Set()
  return new Set(
    [
      ...reviewed.judgedAssessments.map(j => j.leadId),
      ...reviewed.sourceEvidencedFindings.flatMap(f =>
        f.wireWitness ? [f.wireWitness.leadId] : [],
      ),
    ].map(storedLeadKey),
  )
}

const leadMatches = (l: RunLead, q: string): boolean =>
  matchesTerms(q, [l.title, l.origin, l.rejectCode, l.missingFact, l.witnessKind, l.gap])

/** The collapsed drawer; hidden when the run has no internal lead. */
export function InternalLeadsDrawer(props: { reviewed: LeadsWire | null; filter: string }) {
  const { leadsByCustody } = useVerdict()
  const promoted = useMemo(() => promotedLeadKeys(props.reviewed), [props.reviewed])
  const leads = useMemo(
    () =>
      [...leadsByCustody.kisSealed, ...leadsByCustody.unsealedExplore].filter(
        l => !promoted.has(l.id),
      ),
    [leadsByCustody, promoted],
  )
  if (!leads.length) return null
  return (
    <section
      data-slot="internal-leads-drawer"
      aria-label="Internal Investigation Leads (debug)"
      className="min-w-0"
    >
      <Disclosure title="Internal Investigation Leads (debug)" right={fmtN(openLeadCount(leads))}>
        <InternalLeadsBody known={leads} promoted={promoted} filter={props.filter} />
      </Disclosure>
    </section>
  )
}

/** Mounted only while the drawer is open: opting in is what loads the stored rows. */
function InternalLeadsBody({
  known,
  promoted,
  filter,
}: {
  known: readonly RunLead[]
  promoted: ReadonlySet<string>
  filter: string
}) {
  const model = useRunModel()
  const verdict = useVerdict()
  const { refresh, pending } = useRun()
  const links = useLinks()
  const nav = useNav()
  const toast = useToast()
  const [busyId, setBusyId] = useState<string | null>(null)
  const run = model.run
  const { data, failed } = useLeadsRead(run.id, verdict.leads, true)
  const origin = run.candidates[0]?.origin ?? ''
  const { ids, leads } = useMemo(() => {
    const rows = data?.internalLeads ?? []
    const stored = rows.map(l => storedRunLead(l, origin)).filter(l => !promoted.has(l.id))
    const storedIds = new Set(stored.map(l => l.id))
    return {
      ids: new Map(rows.flatMap(l => (l.leadId ? [[storedLeadKey(l.leadId), l.leadId]] : []))),
      // One card per lead: the RPC row replaces the run detail's copy of the same lead.
      leads: [...stored, ...known.filter(l => !storedIds.has(l.id))],
    }
  }, [data, known, promoted, origin])
  const shown = leads.filter(l => leadMatches(l, filter))
  const open = shown.filter(l => l.state === 'open')
  const dismissed = shown.filter(l => l.state === 'dismissed')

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
    const leadId = ids.get(l.id)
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
          ...(ids.has(l.id) ? { leadId: ids.get(l.id)! } : {}),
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

  const card = (l: RunLead) => (
    <LeadDisclosureCard
      key={l.id}
      lead={l}
      trace={traceOf(l)}
      reverify={reverify}
      canDismiss={Boolean(l.findingId || ids.has(l.id)) && l.state === 'open'}
      busy={busyId === l.id || pending > 0}
      onOpenTrace={id => links.exchange(id)}
      onOpenFinding={id => nav.select({ kind: 'finding', id })}
      onDismiss={note => void dismiss(l, note)}
      onReverify={note => void reverifyLead(l, note)}
    />
  )

  return (
    <div data-slot="internal-leads" className="flex min-w-0 flex-col gap-3 p-px pb-1">
      <p className="m-0 text-[12.5px] leading-[19px] text-fg-muted">
        Raw observations and drafts no reviewer promoted, kept for debugging this run. They are not
        findings and are not part of any reviewed tier.
      </p>
      {failed && <LeadsReadError what="the stored internal leads" />}
      {open.map(card)}
      {dismissed.length > 0 && (
        <h4 className="m-0 mt-1 text-[11.5px] font-medium text-fg-subtle">
          Dismissed internal leads
        </h4>
      )}
      {dismissed.map(card)}
      {!shown.length && (
        <p className="m-0 text-[12.5px] text-fg-subtle">No internal leads match the filter.</p>
      )}
    </div>
  )
}
