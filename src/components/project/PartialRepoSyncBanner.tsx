import { Link } from '@tanstack/react-router'
import { cn } from '../../lib/cn.ts'
import { Icon } from '../run/icons.tsx'
import { Button, buttonVariants } from '../ui/button.tsx'
import type { PartialRepoSync } from './github-sync-outcome.ts'

/** Projects page: a new project was created, but some of its selected repositories failed to sync. */
export function PartialRepoSyncBanner({
  sync,
  onDismiss,
}: {
  sync: PartialRepoSync
  onDismiss: () => void
}) {
  return (
    <div
      role="alert"
      data-slot="partial-repo-sync-banner"
      className="flex flex-none flex-wrap items-start gap-x-2.5 gap-y-2 border-b border-warn-line bg-warn-soft py-2 pl-[18px] pr-3.5 text-[12.5px] text-fg-muted"
    >
      <Icon name="alert" className="mt-1 flex-none text-warn" />
      <div className="min-w-0 grow basis-[min(100%,320px)] pt-0.5">
        <b className="font-medium text-fg [overflow-wrap:anywhere]">
          {`${sync.projectName} was created, but ${sync.failed.length} of ${sync.requested} repositories failed to sync.`}
        </b>
        <ul className="m-0 mt-1 max-h-24 list-none overflow-y-auto p-0 text-[12px] leading-[18px]">
          {sync.failed.map(line => (
            <li key={line} className="[overflow-wrap:anywhere]">
              {line}
            </li>
          ))}
        </ul>
      </div>
      <div className="ml-auto flex flex-none items-center gap-1.5">
        <Link
          className={cn(buttonVariants({ variant: 'outline' }), 'no-underline')}
          to="/projects/$projectId"
          params={{ projectId: sync.projectId }}
          search={{ tab: 'sources' }}
        >
          Retry in Source &amp; Specs
        </Link>
        <Button type="button" variant="ghost" onClick={onDismiss}>
          Dismiss
        </Button>
      </div>
    </div>
  )
}
