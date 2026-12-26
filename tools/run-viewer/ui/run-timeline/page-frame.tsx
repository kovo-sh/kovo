import { Link } from '@tanstack/react-router'
import type { ReactNode } from 'react'
import { StatePanel } from '../../../../src/components/ui/state-panel.tsx'
import type { LiveJson } from './use-live-json.ts'

/** Full-page frame shared by the timeline and its step pages. */
export function TimelineFrame({
  back,
  runId,
  runName,
  trail,
  children,
}: {
  /** The way out of the run, at the top left; null where the app around the page has its own. */
  back: ReactNode
  runId: string
  runName: string
  /** What follows the run's name in the breadcrumb. */
  trail: ReactNode
  children: ReactNode
}) {
  return (
    <main className="flex h-screen min-w-0 flex-col overflow-clip bg-panel text-fg">
      <nav
        aria-label="Breadcrumb"
        className="flex h-11 flex-none items-center gap-2 border-b border-line px-[18px] text-[13px]"
      >
        {back !== null && (
          <>
            {back}
            <span aria-hidden="true" className="mx-1 h-4 w-px flex-none bg-line-2" />
          </>
        )}
        <Link
          to="/runs/$runId"
          params={{ runId }}
          title={runName}
          className="min-w-0 truncate text-fg-subtle hover:text-fg"
        >
          {runName}
        </Link>
        <span className="flex-none text-fg-faint">/</span>
        {trail}
      </nav>
      {children}
    </main>
  )
}

/** Loading, missing and failed states; the page itself renders only `ready` data. */
export function LiveContent<T>({
  state,
  missing,
  children,
}: {
  state: LiveJson<T>
  missing: string
  children: (data: T) => ReactNode
}) {
  if (state.kind === 'loading')
    return <p className="m-0 px-[18px] py-4 text-[12.5px] text-fg-subtle">Loading…</p>
  if (state.kind !== 'ready')
    return (
      <div className="flex flex-1 items-center justify-center p-6">
        {state.kind === 'not_found' ? (
          <StatePanel kind="not-found" variant="page" title={missing} />
        ) : (
          <StatePanel
            kind="error"
            variant="page"
            title="Kovo couldn’t load this timeline"
            description={state.message}
          />
        )}
      </div>
    )
  return (
    <>
      {state.staleReason && (
        <Notice>
          Showing the last loaded state. The latest refresh failed: {state.staleReason}
        </Notice>
      )}
      {children(state.data)}
    </>
  )
}

export function Notice({ children }: { children: ReactNode }) {
  return (
    <p
      role="status"
      className="m-0 flex-none border-b border-line bg-warn-soft px-[18px] py-1.5 text-[12.5px] text-warn-text"
    >
      {children}
    </p>
  )
}
