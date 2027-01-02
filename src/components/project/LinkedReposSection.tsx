import type { Dispatch, SetStateAction } from 'react'
import { resyncProjectRepoAction, unlinkProjectRepoAction } from '../../actions-sources.ts'
import type { ProjectMountedRepo } from '../../shared/github-types.ts'
import { FormError, useAction } from '../common.tsx'
import { formatFullDateTime, formatRelativeTime } from '../shell/AppShell.tsx'
import { Icon } from '../run/icons.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Card, CardBody, CardHeader } from '../ui/card.tsx'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../ui/dialog.tsx'
import type { ProjectLoaderData } from './types.ts'

type RepoAction = ReturnType<typeof useAction>

interface LinkedReposCardProps {
  project: ProjectLoaderData['project']
  liveGithubStatus: ProjectLoaderData['githubPatStatus']
  linkedRepos: ProjectMountedRepo[]
  reposLoadingMounted: boolean
  reposLoadError: string
  showRepoSheet: boolean
  openRepoPicker: () => void
  refreshLinkedRepos: (showSpinner?: boolean) => Promise<void>
  repoAction: RepoAction
  resyncingRepoSlug: string | null
  setResyncingRepoSlug: Dispatch<SetStateAction<string | null>>
  repoToUnlink: ProjectMountedRepo | null
  setRepoToUnlink: Dispatch<SetStateAction<ProjectMountedRepo | null>>
  setGithubNotice: Dispatch<SetStateAction<string>>
}

/** Linked (synced) repository list with per-row re-sync and unlink actions. */
export function LinkedReposCard({
  project,
  liveGithubStatus,
  linkedRepos,
  reposLoadingMounted,
  reposLoadError,
  showRepoSheet,
  openRepoPicker,
  refreshLinkedRepos,
  repoAction,
  resyncingRepoSlug,
  setResyncingRepoSlug,
  repoToUnlink,
  setRepoToUnlink,
  setGithubNotice,
}: LinkedReposCardProps) {
  return (
    <Card className="mb-4 overflow-hidden border-line">
      <CardHeader className="flex-wrap items-center gap-y-1.5 py-2.5">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className="text-[13px] font-semibold text-fg">
            Linked repositories{' '}
            <span className="font-normal tabular-nums text-fg-subtle">({linkedRepos.length})</span>
          </span>
          <Badge variant="neutral" className="bg-sunk">
            Read-only checkout
          </Badge>
        </div>
        <Button
          type="button"
          variant="ghost"
          disabled={reposLoadingMounted || repoAction.pending}
          onClick={() => void refreshLinkedRepos(true)}
        >
          <Icon name="replay" size={12} />
          Refresh
        </Button>
      </CardHeader>
      <CardBody className="p-0">
        {reposLoadingMounted ? (
          <div className="px-4 py-3 text-[12.5px] text-fg-subtle">Loading linked repositories…</div>
        ) : reposLoadError ? (
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-[12.5px]">
            <span role="alert" className="text-danger">
              {reposLoadError}
            </span>
            <Button type="button" variant="outline" onClick={() => void refreshLinkedRepos(true)}>
              Retry
            </Button>
          </div>
        ) : linkedRepos.length === 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-[12.5px] text-fg-subtle">
            <span>No repositories synced to this project yet.</span>
            {/* The open picker already offers Refresh; don't stack a third discover/refresh action. */}
            {liveGithubStatus.configured && !showRepoSheet && (
              <Button type="button" variant="outline" onClick={openRepoPicker}>
                Discover repositories
              </Button>
            )}
          </div>
        ) : (
          <div>
            {linkedRepos.map(repo => {
              const updated = formatRelativeTime(repo.updatedAt)
              const isResyncing = repoAction.pending && resyncingRepoSlug === repo.fullName
              return (
                <div
                  key={repo.fullName}
                  className="flex min-h-[48px] flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-2.5 last:border-b-0 transition-colors hover:bg-hover"
                >
                  <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <strong className="font-mono text-[12px] font-semibold text-fg">
                        {repo.fullName}
                      </strong>
                      {repo.branch && (
                        <Badge variant="neutral" className="bg-sunk">
                          {repo.branch}
                        </Badge>
                      )}
                      {repo.commitSha && (
                        <Badge variant="neutral" className="bg-sunk font-mono">
                          {repo.commitSha}
                        </Badge>
                      )}
                    </div>
                    <div className="text-[12px] tabular-nums text-fg-subtle">
                      {Math.max(1, Math.round(repo.sizeBytes / 1024))} KiB
                      {updated && (
                        <>
                          {' · '}
                          <span title={formatFullDateTime(repo.updatedAt)} suppressHydrationWarning>
                            Updated {updated}
                          </span>
                        </>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-none items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      disabled={repoAction.pending || !liveGithubStatus.configured}
                      title={
                        !liveGithubStatus.configured
                          ? 'Connect GitHub in Settings to re-sync'
                          : undefined
                      }
                      onClick={() => {
                        setGithubNotice('')
                        setResyncingRepoSlug(repo.fullName)
                        void repoAction
                          .submit(
                            () =>
                              resyncProjectRepoAction({
                                data: { projectId: project.id, repoSlug: repo.fullName },
                              }),
                            async result => {
                              setResyncingRepoSlug(null)
                              await refreshLinkedRepos()
                              const warnText = result.warnings.length
                                ? ` Warnings: ${result.warnings.join('; ')}`
                                : ''
                              setGithubNotice(
                                `Re-synced ${result.fullName}: ${result.specsImported} specs updated.${warnText}`,
                              )
                            },
                          )
                          .finally(() => setResyncingRepoSlug(null))
                      }}
                    >
                      <Icon name="replay" size={12} />
                      {isResyncing ? 'Re-syncing…' : 'Re-sync'}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      className="data-[slot=button]:text-danger data-[slot=button]:hover:bg-danger-soft data-[slot=button]:hover:text-danger"
                      disabled={repoAction.pending}
                      onClick={() => setRepoToUnlink(repo)}
                    >
                      Unlink
                    </Button>
                  </div>
                </div>
              )
            })}
          </div>
        )}
        {repoAction.error && !repoToUnlink && (
          <div className="border-t border-line px-4 py-2.5">
            <FormError error={repoAction.error} />
          </div>
        )}
      </CardBody>
    </Card>
  )
}

interface UnlinkRepoDialogProps {
  project: ProjectLoaderData['project']
  refreshLinkedRepos: (showSpinner?: boolean) => Promise<void>
  repoAction: RepoAction
  repoToUnlink: ProjectMountedRepo | null
  setRepoToUnlink: Dispatch<SetStateAction<ProjectMountedRepo | null>>
  setGithubNotice: Dispatch<SetStateAction<string>>
}

/** Confirmation dialog that removes a linked repository checkout from the project. */
export function UnlinkRepoDialog({
  project,
  refreshLinkedRepos,
  repoAction,
  repoToUnlink,
  setRepoToUnlink,
  setGithubNotice,
}: UnlinkRepoDialogProps) {
  return (
    <Dialog
      open={Boolean(repoToUnlink)}
      closeOnEscape={!repoAction.pending}
      onOpenChange={nextOpen => {
        if (!nextOpen && !repoAction.pending) setRepoToUnlink(null)
      }}
    >
      <DialogContent
        role="alertdialog"
        className="flex max-h-[calc(100vh-56px)] max-w-[440px] flex-col overflow-hidden p-0"
      >
        {repoToUnlink && (
          <>
            <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
              <DialogTitle className="inline-flex items-center gap-2 text-[13px] font-semibold text-fg">
                <Icon name="trash" size={15} className="text-danger" />
                <span>Unlink repository</span>
              </DialogTitle>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="size-[26px]"
                disabled={repoAction.pending}
                onClick={() => setRepoToUnlink(null)}
                aria-label="Close"
              >
                <Icon name="close" size={14} />
              </Button>
            </DialogHeader>
            <DialogBody className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto p-4">
              <DialogDescription className="text-[12.5px] leading-5 text-fg-muted">
                Remove the local checkout of{' '}
                <strong className="font-mono font-semibold text-fg">{repoToUnlink.fullName}</strong>{' '}
                from this project. Specs imported from this repository are deleted too, including
                any edits you made to them. Specs you added manually stay. Syncing the repository
                again restores only its own version of the specs.
              </DialogDescription>
              <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-line bg-sunk px-3 py-2.5 tabular-nums">
                {repoToUnlink.branch && (
                  <Badge variant="neutral" className="bg-panel">
                    {repoToUnlink.branch}
                  </Badge>
                )}
                {repoToUnlink.commitSha && (
                  <Badge variant="neutral" className="bg-panel font-mono">
                    {repoToUnlink.commitSha}
                  </Badge>
                )}
                <Badge variant="neutral" className="bg-panel">
                  {Math.max(1, Math.round(repoToUnlink.sizeBytes / 1024))} KiB
                </Badge>
              </div>
              {repoAction.error && (
                <p className="m-0 text-[12px] text-danger" role="alert">
                  {repoAction.error}
                </p>
              )}
            </DialogBody>
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                disabled={repoAction.pending}
                onClick={() => setRepoToUnlink(null)}
              >
                Cancel
              </Button>
              <Button
                type="button"
                variant="default"
                className="data-[slot=button]:bg-danger data-[slot=button]:text-white data-[slot=button]:hover:bg-danger hover:brightness-[1.08]"
                disabled={repoAction.pending}
                onClick={() => {
                  const target = repoToUnlink
                  setGithubNotice('')
                  void repoAction.submit(
                    () =>
                      unlinkProjectRepoAction({
                        data: { projectId: project.id, repoSlug: target.fullName },
                      }),
                    async () => {
                      setRepoToUnlink(null)
                      await refreshLinkedRepos()
                      setGithubNotice(
                        `Unlinked repository "${target.fullName}" and deleted the specs imported from it.`,
                      )
                    },
                  )
                }}
              >
                <Icon name="trash" size={13} />
                {repoAction.pending ? 'Unlinking…' : 'Unlink repository'}
              </Button>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}
