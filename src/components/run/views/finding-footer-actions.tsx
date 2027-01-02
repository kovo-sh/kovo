/** FindingInspector footer actions: copy menu, Verify Fix, and the fix history (retests + patch proposals). */
import { useCallback, useEffect, useRef, useState } from 'react'
import { generatePatchAction } from '../../../actions.ts'
import type { FindingFixInfo } from '../../../findings-view.ts'
import { useRun, useRunModel } from '../data.tsx'
import { notePatchAnswer, patchButtonLabel, usePatchInFlight } from '../patch-inflight.ts'
import { cap, fmtDate, operatorErrorCopy } from '../format.ts'
import { CopyMorphIcon, StatusGlyph, useCopyFlash } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import type { IconName } from '../icons.tsx'
import { useShortcuts } from '../keyboard.tsx'
import { normFStatus, SEV_LABEL, stLabel } from '../meta.ts'
import type { Detail, FindingRow } from '../model.ts'
import { PaneFooter } from '../pane.tsx'
import { useToast } from '../toast.tsx'
import { cn, runBtn, runDdItem } from '../tw.ts'
import {
  CLIPBOARD_ERROR,
  CLIPBOARD_ERROR_SUB,
  RECEIPT_TARGET_NOTE,
  receiptTargetCurl,
  writeClipboard,
} from './finding-proof-cards.tsx'
import { findingCurl, findingFixPrompt, findingLink } from './finding-fix-prompt.ts'
import { KOVO_MCP_CONFIG_SNIPPET } from './finding-proof-model.ts'
import type { ReproTarget } from './finding-proof-model.ts'
import {
  canGeneratePatch,
  canVerifyFix,
  RETEST_L,
  RETEST_ST,
  RETEST_TONE,
} from './finding-verify-dag.tsx'
import { PatchProposalCard } from './finding-patch-proposals.tsx'

/** 12px spinner for in-flight actions; static under reduced motion. */
function BusySpinner() {
  return (
    <svg
      className="block flex-none motion-safe:animate-spin motion-safe:[animation-duration:800ms]"
      viewBox="0 0 12 12"
      width="12"
      height="12"
      aria-hidden="true"
      data-slot="busy-spinner"
    >
      <circle
        cx="6"
        cy="6"
        r="4.5"
        fill="none"
        stroke="currentColor"
        strokeOpacity=".25"
        strokeWidth="1.5"
      />
      <path
        d="M6 1.5A4.5 4.5 0 0 1 10.5 6"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  )
}

const WARN_STRIP =
  'flex items-start gap-2 rounded-[7px] bg-warn-soft px-2.5 py-2 text-[12px] leading-[17px] text-fg-muted shadow-[inset_0_0_0_1px_var(--warn-line)]'

/** Inline Verify Fix failure under the action row (replaces the far-away toast-only failure). */
function VerifyFixError({ reason, onRetry }: { reason: string; onRetry: () => void }) {
  return (
    <div role="alert" data-testid="verify-fix-error" className={cn(WARN_STRIP, 'mb-2.5')}>
      <Icon name="alert" className="mt-0.5 flex-none text-warn" />
      <p className="m-0! min-w-0 flex-1 break-words text-[12px]! leading-[17px]! text-fg-muted!">
        <b className="font-medium text-fg">Couldn&rsquo;t queue Verify Fix</b> — {reason}
      </p>
      <button
        type="button"
        className={cn(runBtn({ variant: 'ghost', size: 'sm' }), 'flex-none')}
        onClick={onRetry}
      >
        Retry
      </button>
    </div>
  )
}

const COPY_ERROR = 'Kovo could not prepare this copy.'

/** The budget pays for no patch: why, and the way to a fix that costs the scan nothing. */
export function PatchOverBudgetNotice({ f, reason }: { f: FindingRow; reason: string }) {
  const model = useRunModel()
  const toast = useToast()
  const [copied, flash] = useCopyFlash()
  const copy = async () => {
    let prompt: string
    try {
      prompt = await findingFixPrompt(f, model)
    } catch (e) {
      toast.show(COPY_ERROR, { tone: 'error', sub: operatorErrorCopy(e) })
      return
    }
    try {
      await writeClipboard(prompt)
      flash()
    } catch {
      toast.show(CLIPBOARD_ERROR, { tone: 'error', sub: CLIPBOARD_ERROR_SUB })
    }
  }
  return (
    <div role="status" data-slot="patch-over-budget" className={cn(WARN_STRIP, 'flex-wrap')}>
      <Icon name="alert" className="mt-0.5 flex-none text-warn" />
      <p className="m-0! min-w-0 flex-1 basis-[200px] text-[12px]! leading-[17px]! text-fg-muted!">
        <b className="font-medium text-fg">{reason}</b> Copy the fix prompt for your own coding
        agent
        {canVerifyFix(f) ? ', then run Verify Fix.' : '.'}
      </p>
      <button
        type="button"
        className={cn(runBtn({ size: 'sm' }), 'flex-none')}
        title={COPY_TITLE.prompt}
        onClick={() => void copy()}
      >
        <CopyMorphIcon copied={copied} />
        {copied ? 'Copied!' : COPY_LABEL.prompt}
      </button>
    </div>
  )
}

/** Close an open popover on outside pointer-down or Escape (Escape outranks inspector bindings). */
export function useDismiss(open: boolean, close: () => void) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const down = (e: PointerEvent) => {
      if (!ref.current?.contains(e.target as Node)) close()
    }
    window.addEventListener('pointerdown', down)
    return () => window.removeEventListener('pointerdown', down)
  }, [open, close])
  useShortcuts(
    [
      {
        key: 'Escape',
        allowInInput: true,
        run: () => {
          if (!open) return false
          close()
        },
      },
    ],
    { priority: 90, enabled: open },
  )
  return ref
}

/** Code-split proof viewers chunk: Markdown export here, lazy receipt / DAG viewers in FindingInspector. */
export const loadProof = () => import('./proof-viewers.tsx')

export type ReplayRow = Detail['replaySpecs'][number]

/**
 * Verify Fix button: the footer's secondary action beside "Copy fix prompt". Reads busy (spinner, full
 * opacity, progress cursor) rather than disabled while a retest is in flight and reserves the longest label.
 */
function VerifyFixButton({
  busy,
  disabled,
  onClick,
}: {
  busy: boolean
  disabled: boolean
  onClick: () => void
}) {
  return (
    <button
      type="button"
      data-testid="verify-fix"
      className={cn(
        runBtn(),
        'min-w-[118px] flex-none',
        busy && 'disabled:cursor-progress disabled:opacity-100',
      )}
      disabled={disabled}
      aria-busy={busy || undefined}
      onClick={onClick}
      title="Re-run automated replay after shipping a fix"
    >
      {busy ? <BusySpinner /> : <Icon name="replay" />}
      <span className="grid">
        <span aria-hidden="true" className="invisible col-start-1 row-start-1">
          Verifying fix…
        </span>
        <span className="col-start-1 row-start-1">{busy ? 'Verifying fix…' : 'Verify Fix'}</span>
      </span>
    </button>
  )
}

type CopyKind = 'prompt' | 'curl' | 'mcp' | 'receipt' | 'link' | 'export'
const COPY_LABEL: Record<CopyKind, string> = {
  prompt: 'Copy fix prompt',
  curl: 'Copy as cURL',
  mcp: 'Copy MCP config',
  receipt: 'Copy receipt JSON (redacted)',
  link: 'Copy finding link',
  export: 'Export finding (redacted)',
}
const COPY_ICON: Record<CopyKind, IconName> = {
  prompt: 'sparkle',
  curl: 'copy',
  mcp: 'sliders',
  receipt: 'fact',
  link: 'ext',
  export: 'download',
}
const COPY_TITLE: Partial<Record<CopyKind, string>> = {
  prompt: 'Copy a redacted Markdown fix prompt for Claude Code, Cursor, Antigravity or Codex',
  mcp: 'Copy the MCP server config that connects your coding agent to Kovo',
}

/**
 * Split primary CTA: "Copy fix prompt" (redacted Markdown for a coding agent) + `▾` menu (cURL, MCP
 * config, redacted receipt JSON, link, redacted export) with in-button copy → check feedback.
 */
function FindingCopyMenu({
  f,
  replay,
  primaryExchangeId,
  fixLabel,
  reproFallback,
}: {
  f: FindingRow
  replay: ReplayRow | null
  primaryExchangeId: string | null
  fixLabel: string | null
  reproFallback: ReproTarget | null
}) {
  const { detail } = useRun()
  const model = useRunModel()
  const toast = useToast()
  const [copied, flash] = useCopyFlash()
  const [last, setLast] = useState<CopyKind | null>(null)
  const [open, setOpen] = useState(false)
  const close = useCallback(() => setOpen(false), [])
  const ref = useDismiss(open, close)
  const runId = detail.run.id
  const receiptCurl = receiptTargetCurl(reproFallback)
  const produce: Record<CopyKind, () => Promise<string | null>> = {
    prompt: () => findingFixPrompt(f, model),
    curl: () => findingCurl(f, model, { reproId: primaryExchangeId, reproFallback }),
    mcp: async () => KOVO_MCP_CONFIG_SNIPPET,
    receipt: async () => {
      const { redactForClipboard } = await loadProof()
      const payload = {
        findingId: f.id,
        replaySpecId: replay?.id ?? null,
        proofVerdict: replay?.proofVerdict ?? null,
        proofReceipt: replay?.proofReceipt ?? null,
        lastVerificationDiff: replay?.lastVerificationDiff ?? null,
      }
      return JSON.stringify(redactForClipboard(payload), null, 2)
    },
    link: async () => findingLink(runId, f.id),
    export: async () => {
      const { formatFindingMarkdown } = await loadProof()
      const md = formatFindingMarkdown(f, {
        status: stLabel(normFStatus(f.status)),
        severity: SEV_LABEL[f.severity] ?? (f.severity || 'Unrated'),
        fix: fixLabel,
        link: findingLink(runId, f.id),
      })
      const url = URL.createObjectURL(new Blob([md], { type: 'text/markdown; charset=utf-8' }))
      const a = document.createElement('a')
      a.href = url
      a.download = `kovo-finding-${f.id.slice(0, 12)}.md`
      a.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
      return null
    },
  }
  const run = async (k: CopyKind) => {
    setOpen(false)
    let text: string | null
    try {
      text = await produce[k]()
    } catch (e) {
      toast.show(k === 'export' ? 'Kovo could not export this finding.' : COPY_ERROR, {
        tone: 'error',
        sub: operatorErrorCopy(e),
      })
      return
    }
    if (k !== 'export') {
      if (text == null) {
        toast.show('Exchange details unavailable', { tone: 'error' })
        return
      }
      try {
        await writeClipboard(text)
      } catch {
        toast.show(CLIPBOARD_ERROR, { tone: 'error', sub: CLIPBOARD_ERROR_SUB })
        return
      }
    }
    setLast(k)
    flash()
  }
  const curlNote = primaryExchangeId
    ? null
    : receiptCurl
      ? `Uses the ${RECEIPT_TARGET_NOTE}`
      : 'No cited request or receipt target'
  const items: [CopyKind, boolean, string | null][] = [
    ['curl', !primaryExchangeId && !receiptCurl, curlNote],
    ['mcp', false, null],
    ['receipt', !replay, null],
    ['link', false, null],
    ['export', false, null],
  ]
  const done = copied ? (last === 'export' ? 'Exported' : 'Copied!') : null
  return (
    <div ref={ref} data-slot="fix-prompt-split" className="relative flex flex-none items-center">
      <button
        type="button"
        data-testid="copy-primary"
        className={cn(runBtn({ variant: 'primary' }), 'rounded-r-none')}
        title={COPY_TITLE.prompt}
        onClick={() => void run('prompt')}
      >
        <CopyMorphIcon copied={copied} />
        <span className="grid">
          <span aria-hidden="true" className="invisible col-start-1 row-start-1">
            {COPY_LABEL.prompt}
          </span>
          <span className="col-start-1 row-start-1" aria-live="polite">
            {done ?? COPY_LABEL.prompt}
          </span>
        </span>
      </button>
      <button
        type="button"
        data-testid="copy-menu"
        className={cn(
          runBtn({ variant: 'primary' }),
          'rounded-l-none px-1.5 shadow-[inset_1px_0_0_color-mix(in_oklab,var(--accent-fg)_30%,transparent)]',
        )}
        aria-label="More copy and export actions"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen(o => !o)}
      >
        <Icon name="chev" />
      </button>
      {open && (
        <div
          role="menu"
          data-slot="copy-menu"
          className="absolute bottom-[calc(100%+6px)] left-0 z-30 w-[240px] rounded-card bg-raise p-1.5 shadow-[0_0_0_1px_var(--line-2),var(--shadow-pop)]"
        >
          {items.map(([k, disabled, note]) => (
            <button
              key={k}
              type="button"
              role="menuitem"
              data-copy-kind={k}
              className={cn(
                runDdItem(),
                note &&
                  'h-auto min-h-[30px] items-start whitespace-normal py-1.5 disabled:pointer-events-auto',
              )}
              disabled={disabled}
              aria-disabled={disabled || undefined}
              title={note ?? COPY_TITLE[k]}
              onClick={() => void run(k)}
            >
              <Icon
                name={COPY_ICON[k]}
                className={cn('flex-none text-fg-subtle', note && 'mt-0.5')}
              />
              {note ? (
                <span className="flex min-w-0 flex-col">
                  <span>{COPY_LABEL[k]}</span>
                  <span
                    data-slot="copy-item-note"
                    className="text-[11px] leading-[15px] text-fg-subtle"
                  >
                    {note}
                  </span>
                </span>
              ) : (
                COPY_LABEL[k]
              )}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

/** Why Verify Fix is unavailable, worded for the footer (never empty). */
function verifyFixReason(f: FindingRow): string {
  if (f.status === 'static_verified') return 'Static advisories skip Verify Fix'
  if (normFStatus(f.status) !== 'confirmed') return 'Verify Fix needs replay confirmation'
  return 'No replay recorded for Verify Fix'
}

/** Sticky inspector footer: "Copy fix prompt" split (primary) + Verify Fix (secondary); inline failure strip above. */
export function FindingFooter({
  f,
  replay,
  primaryExchangeId,
  fix,
  fixLabel,
  reproFallback,
}: {
  f: FindingRow
  replay: ReplayRow | null
  primaryExchangeId: string | null
  fix: FindingFixInfo
  fixLabel: string | null
  reproFallback: ReproTarget | null
}) {
  const { send, pending } = useRun()
  const toast = useToast()
  const [verifying, setVerifying] = useState(false)
  const [verifyError, setVerifyError] = useState<string | null>(null)
  useEffect(() => {
    setVerifyError(null)
  }, [f.id])
  const canRetest = canVerifyFix(f)
  const active = fix.state === 'verifying'
  const runVerifyFix = async () => {
    setVerifying(true)
    setVerifyError(null)
    try {
      await send({ action: 'retest_finding', findingId: f.id }, { showsDenialInline: true })
      toast.show('Verify Fix queued', { icon: 'replay', sub: f.title || 'Untitled finding' })
    } catch (e) {
      // The strip keeps the failure next to the button. `send` also raises a toast, except for a permission denial.
      setVerifyError(operatorErrorCopy(e))
    } finally {
      setVerifying(false)
    }
  }
  return (
    <>
      {verifyError && (
        <div className="flex-none border-t border-line bg-panel px-3 pt-2.5">
          <VerifyFixError reason={verifyError} onRetry={() => void runVerifyFix()} />
        </div>
      )}
      <PaneFooter>
        <FindingCopyMenu
          f={f}
          replay={replay}
          primaryExchangeId={primaryExchangeId}
          fixLabel={fixLabel}
          reproFallback={reproFallback}
        />
        {canRetest ? (
          <VerifyFixButton
            busy={active || verifying}
            disabled={active || verifying || pending > 0}
            onClick={() => void runVerifyFix()}
          />
        ) : (
          <span
            className="min-w-0 flex-1 truncate text-[12px] text-fg-subtle"
            title={verifyFixReason(f)}
          >
            {verifyFixReason(f)}
          </span>
        )}
      </PaneFooter>
    </>
  )
}

// ---------------------------------------------------------------- fix beat

/** Beat 3 body: Generate patch proposal, retest history and patch proposals. */
export function FixHistory({ f }: { f: FindingRow }) {
  const { detail, refresh } = useRun()
  const toast = useToast()
  const patchInFlight = usePatchInFlight(detail.run)
  const patching = patchInFlight.isPatching(f.id)
  const { overBudgetReason } = patchInFlight
  const retests = detail.retestRuns
    .filter(r => r.findingId === f.id)
    .slice()
    .sort((a, b) => b.createdAt - a.createdAt)
  const patches = (detail.patchProposals ?? []).filter(p => p.findingId === f.id)
  const canPatch = canGeneratePatch(f)
  if (!canPatch && !retests.length && !patches.length) return null

  const runGeneratePatch = () =>
    patchInFlight.run(f.id, async () => {
      try {
        const repo = f.codeLocations?.[0]?.repo
        const answer = await generatePatchAction({
          data: { runId: detail.run.id, findingId: f.id, ...(repo !== undefined ? { repo } : {}) },
        })
        notePatchAnswer(detail.run.id, answer)
        await refresh()
        if (answer.kind === 'over_budget') return
        toast.show('Patch proposal saved', {
          icon: 'check',
          sub: f.title || 'Untitled finding',
        })
      } catch (e) {
        toast.show(
          e instanceof Error ? operatorErrorCopy(e) : 'Kovo could not generate a patch proposal.',
          { tone: 'error' },
        )
      }
    })

  return (
    <>
      {canPatch && (
        <div className="mb-2.5 mt-2 flex flex-wrap items-center gap-2">
          <button
            type="button"
            className={runBtn()}
            disabled={patching}
            onClick={() => void runGeneratePatch()}
            title={overBudgetReason ?? 'Generate and verify a code patch for this finding'}
          >
            <Icon name="edit" />
            {patchButtonLabel(patching, overBudgetReason)}
          </button>
          {overBudgetReason && <PatchOverBudgetNotice f={f} reason={overBudgetReason} />}
        </div>
      )}
      {retests.length > 0 && (
        <div className="divide-y divide-dashed divide-line">
          {retests.map(r => (
            <div
              key={r.id}
              data-slot="retest-row"
              data-verdict={r.verdict}
              className="grid grid-cols-[14px_minmax(0,1fr)] gap-2 py-1.5 text-[12px] leading-[18px] text-fg-muted"
            >
              <StatusGlyph status={RETEST_ST[r.verdict] ?? r.verdict} />
              <div className="min-w-0">
                <b className={cn('font-medium', RETEST_TONE[r.verdict] ?? 'text-fg')}>
                  {RETEST_L[r.verdict] ?? cap(r.verdict)}
                </b>{' '}
                <span className="text-fg-subtle">
                  · <span className="num">{fmtDate(r.createdAt)}</span>
                </span>
                {r.summary && (
                  <div className="break-words text-fg-subtle [overflow-wrap:anywhere]">
                    {r.summary}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
      {patches.length > 0 && (
        <div className="mt-2 divide-y divide-dashed divide-line">
          {patches.map(p => (
            <PatchProposalCard
              key={p.id}
              runId={detail.run.id}
              proposal={p}
              onReviewed={refresh}
              compact
            />
          ))}
        </div>
      )}
    </>
  )
}
