// The two reviewed advisory tiers, shared by Findings → Reviewed leads and the Report:
//   - Tier 2 — Live Verified: a blind reviewer corroborated an explicit source restriction the wire behavior violates;
//   - Tier 3 — Source-Evidenced (retired; only runs of older versions have rows): a blind reviewer argued a defect over source spans the host re-read at the pinned
//     intake commit, explicitly NOT wire-proven (the card always says why no runtime proof exists).
// A Tier 2 card shows its calibrated impact (advisory CVSS v3.1, blocks no CI); a Tier 3 card carries no rating.
// Neither carries a "Confirmed" badge, Verify Fix or patch actions, and neither enters a confirmed count.
import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { listVerificationLeadsAction } from '../../../actions-triage.ts'
import { exportedTierSpec } from '../../../lead.ts'
import type { LiveVerifiedWriteUp } from '../../../shared/finding-reproduction.ts'
import { Disclosure, ProseWithCode, Tag } from '../display.tsx'
import { fmtN, host } from '../format.ts'
import { Icon } from '../icons.tsx'
import { SEV_LABEL } from '../meta.ts'
import { cn, runBtn, RW } from '../tw.ts'

type LeadsAnswer = Awaited<ReturnType<typeof listVerificationLeadsAction>>
/** A Tier 2 row with what a report prints of it; `null`: the read did not ask for it (the internal-leads drawer). */
export type JudgedWire = LeadsAnswer['judgedAssessments'][number] & {
  readonly writeUp: LiveVerifiedWriteUp | null
}
export type LeadsWire = Omit<LeadsAnswer, 'judgedAssessments' | 'judgedWriteUps'> & {
  readonly judgedAssessments: readonly JudgedWire[]
}
export type SourceEvidencedWire = LeadsWire['sourceEvidencedFindings'][number]

const CARD = 'min-w-0 rounded-[10px] bg-raise p-3 shadow-[0_0_0_1px_var(--line-2),var(--shadow-sm)]'
const BANNER =
  'mb-2.5 min-w-0 rounded-[7px] bg-warn-soft px-2.5 py-2 text-[12px] leading-[17px] text-fg-muted shadow-[inset_0_0_0_1px_var(--warn-line)]'

const tierTitle = (tier: JudgedWire['tier'] | SourceEvidencedWire['tier']): string => {
  const spec = exportedTierSpec(tier)
  return `${spec.displayTier} — ${spec.label}`
}

/** Every whitespace-separated term of `q` appears in the joined text. */
export function matchesTerms(q: string, parts: readonly (string | null)[]): boolean {
  const hay = parts.filter(Boolean).join(' ').toLowerCase()
  return q
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every(t => hay.includes(t))
}

export const judgedMatches = (j: JudgedWire, q: string): boolean =>
  matchesTerms(q, [
    j.operationKey,
    j.origin,
    j.confidence,
    j.reasoning,
    ...(j.writeUp ? [j.writeUp.title, j.writeUp.className, j.writeUp.reason] : []),
  ])

export const sourceEvidencedMatches = (f: SourceEvidencedWire, q: string): boolean =>
  matchesTerms(q, [
    f.title,
    f.origin,
    f.vulnerabilityCase,
    f.steelmanDefense,
    f.missingRuntimeProofReason,
    ...f.citedSpans.map(sp => sp.path),
  ])

/** Each Tier 2 row joined to its own write-up. */
export function joinWriteUps(answer: LeadsAnswer): LeadsWire {
  const { judgedAssessments, judgedWriteUps, ...rest } = answer
  const byId = new Map((judgedWriteUps ?? []).map(w => [w.assessmentId, w]))
  return {
    ...rest,
    judgedAssessments: judgedAssessments.map(j => ({
      ...j,
      writeUp: byId.get(j.assessmentId) ?? null,
    })),
  }
}

/** What the last `listVerificationLeads` read settled to; a failed refresh keeps the rows already shown. */
export interface LeadsRead {
  readonly data: LeadsWire | null
  readonly failed: boolean
}

/** The run's leads RPC, re-read whenever the run model refreshes (`refreshKey`). */
export function useLeadsRead(
  runId: string,
  refreshKey: unknown,
  includeInternal: boolean,
): LeadsRead {
  const [read, setRead] = useState<LeadsRead>({ data: null, failed: false })
  useEffect(() => {
    let off = false
    // The drawer reads only the internal rows, so it leaves the write-ups to the view that shows them.
    const data = { runId, includeInternal, includeWriteUps: !includeInternal }
    listVerificationLeadsAction({ data }).then(
      answer => {
        if (!off) setRead({ data: joinWriteUps(answer), failed: false })
      },
      () => {
        if (!off)
          setRead(prev => ({ data: prev.data?.runId === runId ? prev.data : null, failed: true }))
      },
    )
    return () => {
      off = true
    }
  }, [runId, refreshKey, includeInternal])
  return read.data && read.data.runId !== runId ? { data: null, failed: false } : read
}

/** Inline notice of a failed read, so an unread tier is never shown as an empty one. */
export function LeadsReadError({ what }: { what: string }) {
  return (
    <p role="alert" data-slot="leads-read-error" className="m-0 text-[12.5px] text-warn">
      Kovo could not load {what}. The next run refresh retries.
    </p>
  )
}

function Row({ label, slot, children }: { label: string; slot?: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 items-baseline gap-2">
      <dt className="w-[116px] flex-none text-[11.5px] text-fg-subtle">{label}</dt>
      <dd data-slot={slot} className="m-0 min-w-0 flex-1 break-words text-fg-muted">
        {children}
      </dd>
    </div>
  )
}

function CitedSpans(props: {
  spans: Readonly<SourceEvidencedWire['citedSpans'] | JudgedWire['citedSpans']>
  slot: string
}) {
  const { spans, slot } = props
  return (
    <span className="flex min-w-0 flex-col font-mono text-fg">
      {spans.map(sp => (
        <span key={sp.spanId} data-slot={slot} className="break-all">
          {`${sp.path}:${sp.startLine}-${sp.endLine}`}
        </span>
      ))}
    </span>
  )
}

/** How to repeat the lead by hand, or the one sentence that says why the evidence does not allow it. */
function LeadSteps({ steps }: { steps: LiveVerifiedWriteUp['reproduction'] }) {
  if (steps.kind !== 'steps') return <>{steps.why}</>
  return (
    <Disclosure title="Show the steps" right={fmtN(steps.steps.length)}>
      {steps.accounts.length > 0 && (
        <p className="m-0 mb-1.5">
          <ProseWithCode>{steps.accounts.join('; ')}</ProseWithCode>
        </p>
      )}
      <ol className="m-0 flex min-w-0 list-decimal flex-col gap-2 pl-4">
        {steps.steps.map((step, i) => (
          <li key={i} className="min-w-0 break-words">
            <ProseWithCode>{step.text}</ProseWithCode>
            {step.command && <pre className={cn(RW.pre, 'my-1 text-[11.5px]')}>{step.command}</pre>}
            {step.fills.map((fill, k) => (
              <div key={k}>
                <ProseWithCode>{fill}</ProseWithCode>
              </div>
            ))}
            <div>
              <ProseWithCode>{step.look}</ProseWithCode>
            </div>
          </li>
        ))}
      </ol>
    </Disclosure>
  )
}

/** `4.3 Medium`; `null`: the row has no calibrated impact. */
export const judgedImpactOf = ({
  cvssScore,
  calibratedSeverity,
}: Pick<JudgedWire, 'cvssScore' | 'calibratedSeverity'>): string | null =>
  cvssScore === null || calibratedSeverity === null
    ? null
    : `${cvssScore.toFixed(1)} ${SEV_LABEL[calibratedSeverity]}`

const CONFIDENCE_TEXT = {
  high: 'High: source and recorded requests both show it',
  medium: 'Medium: a guard is likely missing, worth a review',
} as const satisfies Record<Exclude<JudgedWire['confidence'], 'unstated'>, string>

export function JudgedAssessmentCard({ j }: { j: JudgedWire }) {
  const w = j.writeUp
  const title = w?.title ?? j.operationKey
  const kind = w ? [w.className, w.cwe].filter(Boolean).join(' · ') : ''
  const impact = judgedImpactOf(j)
  // A row without a level is older: it holds the defense its reviewer weighed.
  const reason = w?.reason ?? (j.confidence === 'unstated' ? null : j.reasoning)
  return (
    <article
      data-slot="judged-assessment-card"
      data-assessment-id={j.assessmentId}
      data-lead-tier={j.tier}
      aria-label={'Live-verified lead: ' + title}
      className={CARD}
    >
      <div data-slot="judged-advisory-banner" role="note" className={BANNER}>
        <b className="font-medium text-fg">{tierTitle(j.tier)}: advisory, not confirmed</b>
        {' — '}A blind reviewer read the source and found that this operation's recorded behavior
        likely crosses a boundary between users or roles. It does not block CI and is excluded from
        every confirmed count.
      </div>
      <h4
        data-slot="judged-title"
        className="m-0 mb-1 break-words text-[14px] font-semibold leading-5 text-fg"
      >
        {title}
      </h4>
      <p className="m-0 mb-2.5 break-all font-mono text-[12px] text-fg-subtle">
        {j.operationKey} · {host(j.origin)}
      </p>
      <dl className="m-0 flex flex-col gap-1.5 text-[12px] leading-[18px]">
        {kind && <Row label="Kind">{kind}</Row>}
        <Row label="Tier 2 impact" slot="judged-impact">
          {impact ? (
            <>
              <span className="text-fg">{impact}</span> · calibrated, advisory
              <span className="block break-all font-mono text-[11.5px] text-fg-subtle">
                {j.cvssVector}
              </span>
            </>
          ) : (
            'Not calibrated'
          )}
        </Row>
        {j.confidence !== 'unstated' && (
          <Row label="Confidence" slot="judged-confidence">
            {CONFIDENCE_TEXT[j.confidence]}
          </Row>
        )}
        {reason && (
          <Row label="Why it is a fault" slot="judged-reason">
            <ProseWithCode>{reason}</ProseWithCode>
          </Row>
        )}
        <Row label="Source lines">
          <CitedSpans spans={j.citedSpans} slot="judged-cited-span" />
        </Row>
        {w && (
          <Row label="How to repeat" slot="judged-steps">
            <LeadSteps steps={w.reproduction} />
          </Row>
        )}
        {w && (
          <Row label="Fix" slot="judged-fix">
            {w.fix}
          </Row>
        )}
      </dl>
    </article>
  )
}

/** Dismiss controls of one open Tier 3 card (the Report renders the card read-only, without them). */
export interface SourceEvidencedDismiss {
  readonly busy: boolean
  readonly onDismiss: (note: string) => void
}

export function SourceEvidencedCard({
  f,
  dismiss,
}: {
  f: SourceEvidencedWire
  dismiss: SourceEvidencedDismiss | null
}) {
  // Local, keyed by the parent per row id: SSE refreshes re-render the card without clobbering input.
  const [note, setNote] = useState('')
  const noteId = 'source-evidenced-note-' + f.sourceFindingId
  const dismissed = f.disposition === 'dismissed'
  const witness = f.wireWitness
  return (
    <article
      data-slot="source-evidenced-card"
      data-source-finding-id={f.sourceFindingId}
      data-lead-tier={f.tier}
      data-lead-state={f.disposition}
      aria-label={f.title}
      className={cn(CARD, dismissed && 'opacity-70')}
    >
      <div data-slot="source-evidenced-banner" role="note" className={BANNER}>
        <b className="font-medium text-fg">{tierTitle(f.tier)}: advisory, not wire-proven</b>
        {' — '}A blind reviewer argued this defect from the pinned source spans below. Kovo has no
        runtime proof of it, so it carries no severity and is excluded from every confirmed count.
      </div>
      <h4 className="m-0 mb-1 break-words text-[14px] font-semibold leading-5 text-fg">
        {f.title}
      </h4>
      <div className="mb-2.5 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-[12px] text-fg-subtle">
        <span className="min-w-0 break-all font-mono">{host(f.origin)}</span>
        {witness && (
          <span data-slot="wire-witness-badge" className="inline-flex min-w-0">
            <Tag
              icon="exchanges"
              title={`Rejected attempt ${witness.kisSnapshotId} (${witness.admitClass})`}
            >
              Wire witness: {witness.rejectCode}
            </Tag>
          </span>
        )}
        {dismissed && <span data-slot="source-evidenced-dismissed">Dismissed</span>}
      </div>
      <dl className="m-0 flex flex-col gap-1.5 text-[12px] leading-[18px]">
        <Row label="Vulnerability case" slot="source-evidenced-case">
          <span className="text-fg">{f.vulnerabilityCase}</span>
        </Row>
        <Row label="Steelman defense" slot="source-evidenced-steelman">
          {f.steelmanDefense}
        </Row>
        <Row label="No runtime proof" slot="source-evidenced-missing-proof">
          {f.missingRuntimeProofReason}
        </Row>
        <Row label="Pinned spans">
          <CitedSpans spans={f.citedSpans} slot="source-evidenced-span" />
          <span className="font-mono text-[11.5px] text-fg-subtle" title={f.intakeCommitSha}>
            at commit {f.intakeCommitSha.slice(0, 12)}
          </span>
        </Row>
      </dl>
      {dismiss && !dismissed && (
        <div className="mt-2.5 flex min-w-0 flex-col gap-1.5">
          <label htmlFor={noteId} className="text-[11.5px] text-fg-subtle">
            Operator note (optional)
          </label>
          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
            <input
              id={noteId}
              data-slot="source-evidenced-note"
              type="text"
              value={note}
              maxLength={4000}
              placeholder="Why dismiss"
              onChange={e => setNote(e.target.value)}
              className="h-[28px] min-w-0 flex-1 rounded-control border border-line bg-panel px-2 text-[12.5px] text-fg outline-none focus:border-line-strong"
            />
            <button
              type="button"
              data-slot="source-evidenced-dismiss"
              className={cn(
                runBtn({ variant: 'ghost' }),
                'h-auto min-h-[28px] whitespace-normal py-1 shadow-none',
              )}
              disabled={dismiss.busy}
              title="Dismiss this source-evidenced lead"
              onClick={() => dismiss.onDismiss(note.trim())}
            >
              <Icon name="x" />
              Dismiss
            </button>
          </div>
        </div>
      )}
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

/** The two reviewed tier sections; `dismissOf` is `null` where the surface is read-only. */
export function ReviewedTierSections(props: {
  judged: readonly JudgedWire[]
  sourceEvidenced: readonly SourceEvidencedWire[]
  dismissOf: ((f: SourceEvidencedWire) => SourceEvidencedDismiss) | null
}) {
  const { judged, sourceEvidenced, dismissOf } = props
  return (
    <>
      <TierSection
        slot="tier2-live-verified-section"
        title={tierTitle('tier_2_live_verified')}
        count={judged.length}
      >
        {judged.map(j => (
          <JudgedAssessmentCard key={j.assessmentId} j={j} />
        ))}
      </TierSection>
      <TierSection
        slot="tier3-source-evidenced-section"
        title={`${tierTitle('tier_3_source_evidenced')} (retired)`}
        count={sourceEvidenced.length}
      >
        <p className="m-0 text-[12px] leading-[17px] text-fg-subtle">
          From an older version of Kovo. New runs review a lead only after its effect was seen live.
        </p>
        {sourceEvidenced.map(f => (
          <SourceEvidencedCard
            key={f.sourceFindingId}
            f={f}
            dismiss={dismissOf ? dismissOf(f) : null}
          />
        ))}
      </TierSection>
    </>
  )
}
