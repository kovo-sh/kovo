/** Patch proposal card: diff block, caller/retest tags, approved-patch export and the operator review controls. */
import { useEffect, useState } from 'react'
import { reviewPatchProposalAction } from '../../../actions-triage.ts'
import type { PatchProposalReviewStatus } from '../../../actions-triage.ts'
import {
  callerCompatibilityLabels,
  dynamicRetestLabels,
  patchStatusLabels,
} from '../../../report-summary.ts'
import { Tag } from '../display.tsx'
import { CopyMorphIcon, useCopyFlash } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import type { Detail } from '../model.ts'
import { useToast } from '../toast.tsx'
import { cn, runBtn, RW } from '../tw.ts'
import { CLIPBOARD_ERROR, CLIPBOARD_ERROR_SUB, writeClipboard } from './finding-proof-cards.tsx'

type PatchRiskInput = Pick<
  Detail['patchProposals'][number],
  'callerCompatibility' | 'dynamicRetestVerdict'
>
/** Why approving this patch needs an explicit second click (`null` = safe to approve directly). */
function patchApprovalRisk(
  p: PatchRiskInput & Partial<Pick<Detail['patchProposals'][number], 'status'>>,
): string | null {
  const risks = [
    p.status === 'withheld' ? 'Gate 6 withheld it as unverified' : '',
    p.callerCompatibility === 'breaks_callers' ? 'it breaks legitimate callers' : '',
    p.dynamicRetestVerdict === 'reproduced'
      ? 'the dynamic retest still reproduces the finding'
      : '',
  ].filter(Boolean)
  return risks.length ? `Kovo flagged this patch: ${risks.join(' and ')}.` : null
}

/** Unified-diff block: add/remove lines tinted, lines never broken mid-token (scrolls horizontally instead). */
function DiffBlock({ diff }: { diff: string }) {
  return (
    <pre
      data-slot="patch-diff"
      className={cn(
        RW.pre,
        'mt-1.5 max-h-[240px] overflow-x-auto whitespace-pre break-normal [overflow-wrap:normal] px-0',
      )}
    >
      <div className="w-max min-w-full">
        {diff.split('\n').map((l, i) => (
          <div
            key={i}
            className={cn(
              'px-3',
              l[0] === '+' && !l.startsWith('+++')
                ? 'bg-ok-soft'
                : l[0] === '-' && !l.startsWith('---')
                  ? 'bg-danger-soft'
                  : '',
            )}
          >
            {l || ' '}
          </div>
        ))}
      </div>
    </pre>
  )
}

export type PatchProposalItem = Detail['patchProposals'][number]

type PatchTagTone = 'danger' | 'warn' | 'ok' | 'neutral'
const PATCH_TAG_CLS: Record<PatchTagTone, string> = {
  danger: 'bg-danger-soft text-danger shadow-none',
  warn: 'bg-warn-soft text-warn shadow-[inset_0_0_0_1px_var(--warn-line)]',
  ok: 'bg-ok-soft text-ok shadow-none',
  neutral: '',
}
const CALLER_TONE: Record<string, PatchTagTone> = {
  breaks_callers: 'danger',
  needs_operator_step: 'warn',
  attacker_only: 'neutral',
}
const RETEST_PATCH_TONE: Record<string, PatchTagTone> = {
  reproduced: 'danger',
  fixed: 'ok',
  inconclusive: 'neutral',
  skipped: 'neutral',
}

/** Shared Approve / Reject + editable review notes control for patch proposals in FindingInspector and ReportView. */
export function PatchProposalReview({
  runId,
  proposal,
  onReviewed,
  compact = false,
}: {
  runId: string
  proposal: PatchProposalItem
  onReviewed: () => Promise<void>
  compact?: boolean
}) {
  const toast = useToast()
  const [notes, setNotes] = useState(proposal.reviewNotes ?? '')
  const [busy, setBusy] = useState<'approved' | 'rejected' | 'notes' | null>(null)
  const [confirming, setConfirming] = useState(false)
  const risk = proposal.status === 'approved' ? null : patchApprovalRisk(proposal)

  useEffect(() => {
    setNotes(proposal.reviewNotes ?? '')
    setConfirming(false)
  }, [proposal.id, proposal.updatedAt, proposal.reviewNotes])

  const notesDirty = notes.trim() !== (proposal.reviewNotes ?? '').trim()

  const submit = async (
    status: PatchProposalReviewStatus,
    mode: 'approved' | 'rejected' | 'notes',
  ) => {
    setConfirming(false)
    setBusy(mode)
    try {
      await reviewPatchProposalAction({
        data: {
          runId,
          proposalId: proposal.id,
          status,
          reviewNotes: notes,
        },
      })
      await onReviewed()
      toast.show(
        mode === 'approved'
          ? 'Patch approved'
          : mode === 'rejected'
            ? 'Patch rejected'
            : 'Patch review notes saved',
        { icon: 'check' },
      )
    } catch (e) {
      toast.show(e instanceof Error ? e.message : 'Kovo could not update this patch review.', {
        tone: 'error',
      })
    } finally {
      setBusy(null)
    }
  }

  const currentReviewStatus: PatchProposalReviewStatus =
    proposal.status === 'approved'
      ? 'approved'
      : proposal.status === 'rejected'
        ? 'rejected'
        : 'pending'

  return (
    <div className="mt-1.5" data-slot="patch-proposal-review">
      <textarea
        aria-label="Patch review notes"
        rows={compact ? 2 : 2}
        className={cn(RW.fieldTextarea, 'w-full')}
        placeholder="Operator review notes…"
        value={notes}
        disabled={busy !== null}
        onChange={e => setNotes(e.target.value)}
      />
      {confirming && risk && (
        <div
          role="alertdialog"
          aria-label="Confirm patch approval"
          data-slot="patch-approve-confirm"
          className="mt-1.5 min-w-0 rounded-[7px] bg-danger-soft px-2.5 py-2 text-[12px] leading-[17px] text-fg-muted"
        >
          <p className="m-0! flex min-w-0 items-start gap-2 text-[12px]! leading-[17px]! text-fg-muted!">
            <Icon name="alert" className="mt-0.5 flex-none text-danger" />
            <span className="min-w-0 break-words">
              <b className="font-medium text-fg">Approve anyway?</b> {risk} Approving marks it as
              reviewed and ready to apply.
            </span>
          </p>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              data-testid="patch-approve-confirm"
              className={runBtn({ variant: 'dangerSolid', size: 'sm' })}
              disabled={busy !== null}
              onClick={() => void submit('approved', 'approved')}
            >
              <Icon name="check" />
              Approve anyway
            </button>
            <button
              type="button"
              className={runBtn({ variant: 'ghost', size: 'sm' })}
              disabled={busy !== null}
              onClick={() => setConfirming(false)}
            >
              Cancel
            </button>
          </div>
        </div>
      )}
      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          data-testid="patch-approve"
          className={runBtn({
            variant: proposal.status === 'approved' ? 'primary' : 'default',
            size: 'sm',
          })}
          disabled={busy !== null || confirming}
          title={risk ?? undefined}
          onClick={() => {
            if (risk) setConfirming(true)
            else void submit('approved', 'approved')
          }}
        >
          <Icon name={risk ? 'alert' : 'check'} />
          {busy === 'approved' ? 'Approving…' : risk ? 'Approve…' : 'Approve'}
        </button>
        <button
          type="button"
          className={runBtn({
            variant: proposal.status === 'rejected' ? 'dangerSolid' : 'default',
            size: 'sm',
          })}
          disabled={busy !== null}
          onClick={() => void submit('rejected', 'rejected')}
        >
          <Icon name="x" />
          {busy === 'rejected' ? 'Rejecting…' : 'Reject'}
        </button>
        {notesDirty && (
          <button
            type="button"
            className={runBtn({ variant: 'ghost', size: 'sm' })}
            disabled={busy !== null}
            onClick={() => void submit(currentReviewStatus, 'notes')}
          >
            {busy === 'notes' ? 'Saving…' : 'Save notes'}
          </button>
        )}
      </div>
    </div>
  )
}

/** Download filename for an approved patch (stable, filesystem-safe). */
export function patchFileName(p: Pick<PatchProposalItem, 'id' | 'findingId'>): string {
  const safe = (v: string) =>
    v
      .replace(/[^A-Za-z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 24) || 'patch'
  return `kovo-${safe(p.findingId)}-${safe(p.id)}.patch`
}

/** Approved-patch export row: Copy diff, Download `.patch` and the `git apply` hint. */
function PatchExport({ proposal }: { proposal: PatchProposalItem }) {
  const toast = useToast()
  const [copied, flash] = useCopyFlash()
  const file = patchFileName(proposal)
  const diff = proposal.diff.endsWith('\n') ? proposal.diff : proposal.diff + '\n'
  const copy = async () => {
    try {
      await writeClipboard(diff)
      flash()
    } catch {
      toast.show(CLIPBOARD_ERROR, { tone: 'error', sub: CLIPBOARD_ERROR_SUB })
    }
  }
  const download = () => {
    const url = URL.createObjectURL(new Blob([diff], { type: 'text/x-diff; charset=utf-8' }))
    const a = document.createElement('a')
    a.href = url
    a.download = file
    a.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return (
    <div data-slot="patch-export" className="mt-1.5 min-w-0">
      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          data-testid="patch-copy-diff"
          className={runBtn({ size: 'sm' })}
          onClick={() => void copy()}
        >
          <CopyMorphIcon copied={copied} />
          <span className="grid">
            <span aria-hidden="true" className="invisible col-start-1 row-start-1">
              Copy diff
            </span>
            <span className="col-start-1 row-start-1">{copied ? 'Copied' : 'Copy diff'}</span>
          </span>
        </button>
        <button
          type="button"
          data-testid="patch-download"
          className={runBtn({ size: 'sm' })}
          onClick={download}
          title={`Download ${file}`}
        >
          <Icon name="download" />
          Download .patch
        </button>
      </div>
      <div
        data-slot="patch-apply-hint"
        className="mt-1.5 min-w-0 text-[11.5px] leading-[16px] text-fg-subtle"
      >
        <span className="break-words">
          Apply from the root of{' '}
          {proposal.repo ? (
            <code className="rounded-[4px] bg-sunk px-1 font-mono text-fg">{proposal.repo}</code>
          ) : (
            'the repository'
          )}
          :
        </span>
        <pre
          className={cn(
            RW.pre,
            'mt-1 mb-0 overflow-x-auto whitespace-pre break-normal py-1 text-[11.5px] [overflow-wrap:normal]',
          )}
        >
          git apply {file}
        </pre>
      </div>
    </div>
  )
}

/**
 * One patch proposal: toned status / caller / retest tags, the diff (shown for draft AND approved patches so
 * it is reviewed before Approve), the approved-patch export row and the review controls.
 */
export function PatchProposalCard({
  runId,
  proposal,
  onReviewed,
  compact = false,
}: {
  runId: string
  proposal: PatchProposalItem
  onReviewed: () => Promise<void>
  compact?: boolean
}) {
  const p = proposal
  const showDiff = (p.status === 'draft' || p.status === 'approved') && p.diff.trim().length > 0
  const callerTone = CALLER_TONE[p.callerCompatibility] ?? 'neutral'
  const retestTone = RETEST_PATCH_TONE[p.dynamicRetestVerdict] ?? 'neutral'
  return (
    <div
      data-slot="patch-proposal"
      data-status={p.status}
      className="min-w-0 py-2 text-[12px] leading-[18px] text-fg-muted"
    >
      <div className="mb-1 flex flex-wrap items-center gap-1.5">
        <Tag
          tone={
            p.status === 'withheld' || p.status === 'rejected'
              ? 'warn'
              : p.status === 'approved'
                ? 'accent'
                : 'default'
          }
        >
          {patchStatusLabels[p.status]}
        </Tag>
        <span data-slot="patch-caller-tag" data-tone={callerTone} className="contents">
          <Tag className={PATCH_TAG_CLS[callerTone]}>
            {callerCompatibilityLabels[p.callerCompatibility]}
          </Tag>
        </span>
        <span data-slot="patch-retest-tag" data-tone={retestTone} className="contents">
          <Tag className={PATCH_TAG_CLS[retestTone]}>
            {dynamicRetestLabels[p.dynamicRetestVerdict]}
          </Tag>
        </span>
      </div>
      {showDiff && <DiffBlock diff={p.diff} />}
      {p.status === 'approved' && p.diff.trim() && <PatchExport proposal={p} />}
      <PatchProposalReview runId={runId} proposal={p} onReviewed={onReviewed} compact={compact} />
    </div>
  )
}
