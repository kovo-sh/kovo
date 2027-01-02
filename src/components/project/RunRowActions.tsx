import { useNavigate, useRouter } from '@tanstack/react-router'
import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { createRun, removeRun } from '../../actions.ts'
import { getRunRerunPresetAction, listProjectRunLabelsAction } from '../../actions-run-controls.ts'
import { confirmedLeadsLabel, runLeadsCount } from '../../report-summary.ts'
import { isRunDeleteBlocked } from '../../shared/run-status.ts'
import { leftOnDiskMessage } from '../left-on-disk.ts'
import { runLabel } from '../run/format.ts'
import { Icon } from '../run/icons.tsx'
import { cn } from '../../lib/cn.ts'
import { formatCount, formatUsd, runLifecycleMeta, runLifecycleOf } from '../run-state.ts'
import { useQuickAddModel } from '../settings/ModelRequiredGate.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../ui/dialog.tsx'
import { SOURCE_REQUIRED_TITLE, useProjectSourceStatus } from './project-source-status.ts'
import type { ProjectLoaderData } from './types.ts'

type ProjectRun = ProjectLoaderData['runs'][number]

/** Canonical lifecycle badge (label, tone and dot from `runLifecycleMeta`) shared by both project tabs. */
export function RunLifecycleBadge({
  status,
  className,
  dot = true,
}: {
  status: string
  className?: string
  dot?: boolean
}) {
  const meta = runLifecycleMeta[runLifecycleOf(status)]
  return (
    <Badge variant={meta.tone} className={className} data-lifecycle={runLifecycleOf(status)}>
      {dot && (
        <span
          className={cn('inline-block size-[7px] flex-none rounded-full', meta.dot)}
          aria-hidden="true"
        />
      )}
      {meta.label}
    </Badge>
  )
}

/**
 * Re-run, delete-run and run-label state shared by the project Overview and Runs tabs. `overlays`
 * (quick-add model sheet + delete dialog) must be rendered once by the calling tab.
 */
export function useProjectRunActions(
  data: Pick<ProjectLoaderData, 'project' | 'runs' | 'hasModel'>,
) {
  const { project, runs, hasModel } = data
  const navigate = useNavigate()
  const router = useRouter()
  const [runToDelete, setRunToDelete] = useState<ProjectRun | null>(null)
  const [rerunningRunId, setRerunningRunId] = useState<string | null>(null)
  const [actionError, setActionError] = useState('')
  const [runLabels, setRunLabels] = useState<Record<string, string | null>>({})
  const runIdsKey = runs.map(r => r.id).join(',')

  useEffect(() => {
    let active = true
    listProjectRunLabelsAction({ data: { projectId: project.id } }).then(
      labels => {
        if (active) setRunLabels(labels)
      },
      err => {
        if (active)
          setActionError(
            err instanceof Error
              ? `Could not load run labels: ${err.message}`
              : 'Could not load run labels.',
          )
      },
    )
    return () => {
      active = false
    }
  }, [project.id, runIdsKey])

  const source = useProjectSourceStatus(project.id)

  const displayRunLabel = (run: ProjectRun): string => runLabel(run.goal, runLabels[run.id])

  // No enabled model profile: Re-run opens the in-place quick-add sheet, then re-runs once saved.
  const pendingRerunRef = useRef<ProjectRun | null>(null)
  const quickAddModel = useQuickAddModel(async () => {
    await router.invalidate()
    const pending = pendingRerunRef.current
    pendingRerunRef.current = null
    if (pending) await startRerun(pending)
  })

  async function startRerun(run: ProjectRun) {
    if (rerunningRunId) return
    setRerunningRunId(run.id)
    setActionError('')
    try {
      const preset = await getRunRerunPresetAction({ data: { runId: run.id } })
      const created = await createRun({ data: { requestId: crypto.randomUUID(), ...preset } })
      await navigate({
        to: '/runs/$runId',
        params: { runId: created.id },
        state: { reviewError: created.reviewError },
      })
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Could not start a re-run.')
      setRerunningRunId(null)
    }
  }

  function handleRerun(run: ProjectRun) {
    if (rerunningRunId) return
    if (!hasModel) {
      setActionError('')
      pendingRerunRef.current = run
      quickAddModel.openSheet()
      return
    }
    void startRerun(run)
  }

  const overlays: ReactNode = (
    <>
      {quickAddModel.sheet}
      <DeleteRunDialog
        run={runToDelete}
        title={runToDelete ? displayRunLabel(runToDelete) : ''}
        onClose={() => setRunToDelete(null)}
        onDeleted={() => router.invalidate()}
      />
    </>
  )

  return {
    runLabels,
    displayRunLabel,
    actionError,
    rerunningRunId,
    source,
    rerunDisabled: rerunningRunId !== null || quickAddModel.opening || source.kind === 'missing',
    /** Why Re-run is not available as is, or undefined. */
    rerunHint:
      source.kind === 'missing'
        ? `${SOURCE_REQUIRED_TITLE}.`
        : hasModel
          ? undefined
          : 'Configure an AI model provider to re-run this scan.',
    handleRerun,
    requestDelete: setRunToDelete,
    overlays,
  }
}

function DeleteRunDialog({
  run,
  title,
  onClose,
  onDeleted,
}: {
  run: ProjectRun | null
  title: string
  onClose: () => void
  onDeleted: () => Promise<void>
}) {
  const [deleting, setDeleting] = useState(false)
  const [error, setError] = useState('')
  const [leftOnDisk, setLeftOnDisk] = useState<readonly string[]>([])
  const needsStop = run !== null && isRunDeleteBlocked(run.activity)
  const parkedOnly = run !== null && !run.activity.hasLiveWork && run.activity.hasParkedApprovals

  function close() {
    if (deleting) return
    setError('')
    setLeftOnDisk([])
    onClose()
  }

  async function confirmDelete() {
    if (!run || deleting) return
    setDeleting(true)
    setError('')
    try {
      const result = await removeRun({ data: { runId: run.id, stopActive: needsStop } })
      setLeftOnDisk(result.leftOnDisk)
      if (result.leftOnDisk.length === 0) onClose()
      await onDeleted()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete the run.')
    } finally {
      setDeleting(false)
    }
  }

  const actionLabel = needsStop ? 'Stop & delete run' : 'Delete run'
  return (
    <Dialog
      open={run !== null}
      closeOnEscape={!deleting}
      onOpenChange={nextOpen => {
        if (!nextOpen) close()
      }}
    >
      <DialogContent
        role="alertdialog"
        className="flex max-h-[calc(100vh-56px)] max-w-[460px] flex-col overflow-hidden p-0"
      >
        {run && (
          <>
            <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
              <DialogTitle className="inline-flex items-center gap-2 text-[13px] font-semibold text-fg">
                <Icon name="trash" size={15} className="text-danger" />
                <span>{actionLabel}</span>
              </DialogTitle>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="size-[26px]"
                disabled={deleting}
                onClick={close}
                aria-label="Close"
              >
                <Icon name="close" size={14} />
              </Button>
            </DialogHeader>
            <DialogBody className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto p-4">
              <DialogDescription className="text-[12.5px] leading-5 text-fg-muted">
                Permanently remove this run and all of its findings, HTTP traffic, reports, and
                artifacts. This cannot be undone.
              </DialogDescription>
              <div className="flex flex-col gap-2 rounded-lg border border-line bg-sunk px-3 py-2.5">
                <div className="line-clamp-2 text-[13px] font-medium text-fg" title={run.goal}>
                  {title}
                </div>
                <div className="flex flex-wrap items-center gap-1.5 tabular-nums">
                  <RunLifecycleBadge status={run.status} />
                  <Badge variant="neutral" className="bg-panel">
                    {confirmedLeadsLabel(run.confirmedCount, runLeadsCount(run))}
                  </Badge>
                  <Badge variant="neutral" className="bg-panel">
                    {formatCount(run.spentRequests)} req · {formatUsd(run.spentUsd)}
                  </Badge>
                </div>
              </div>
              {needsStop && (
                <div
                  className={cn(
                    'flex items-start gap-2 rounded-lg border border-warn-line bg-warn-soft',
                    'px-3 py-2 text-[12px] leading-[17px] text-fg',
                  )}
                  role="status"
                >
                  <Icon name="alert" size={14} className="mt-0.5 flex-none text-warn" />
                  <span>
                    {parkedOnly
                      ? 'This paused run has parked approval requests awaiting decision. ' +
                        'Confirming will cancel parked approvals before deleting.'
                      : 'This run is currently running. ' +
                        'Confirming will stop active workers and clean up containers before deleting.'}
                  </span>
                </div>
              )}
              {(error || leftOnDisk.length > 0) && (
                <p className="m-0 text-[12px] text-danger [overflow-wrap:anywhere]" role="alert">
                  {error || leftOnDiskMessage('run', leftOnDisk)}
                </p>
              )}
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="ghost" disabled={deleting} onClick={close}>
                {leftOnDisk.length > 0 ? 'Close' : 'Cancel'}
              </Button>
              <Button
                type="button"
                variant="default"
                className={cn(
                  'data-[slot=button]:bg-danger data-[slot=button]:text-white',
                  'data-[slot=button]:hover:bg-danger hover:brightness-[1.08]',
                )}
                disabled={deleting || leftOnDisk.length > 0}
                onClick={() => void confirmDelete()}
              >
                <Icon name="trash" size={13} />
                {deleting ? (needsStop ? 'Stopping & deleting…' : 'Deleting…') : actionLabel}
              </Button>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}
