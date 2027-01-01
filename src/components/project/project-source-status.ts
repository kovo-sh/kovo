import { useEffect, useState } from 'react'
import { listProjectReposAction } from '../../actions-sources.ts'

/** Whether the project has the source code a run needs. The server checks again when a run is created. */
export type ProjectSourceStatus =
  | { kind: 'loading' }
  | { kind: 'linked'; repoCount: number }
  | { kind: 'missing' }
  | { kind: 'unavailable'; error: string }

export const SOURCE_REQUIRED_TITLE = 'Link the app’s source code to start a scan'

/** Reads the linked repositories while `enabled`, and again when the window gets focus: the CLI can link one too. */
export function useProjectSourceStatus(projectId: string, enabled = true): ProjectSourceStatus {
  const [status, setStatus] = useState<ProjectSourceStatus>({ kind: 'loading' })
  useEffect(() => {
    if (!enabled) return
    let active = true
    const load = () => {
      listProjectReposAction({ data: { projectId } }).then(
        repos => {
          if (active)
            setStatus(
              repos.length > 0 ? { kind: 'linked', repoCount: repos.length } : { kind: 'missing' },
            )
        },
        (err: unknown) => {
          if (active)
            setStatus({
              kind: 'unavailable',
              error: err instanceof Error ? err.message : 'Could not load linked repositories.',
            })
        },
      )
    }
    setStatus({ kind: 'loading' })
    load()
    window.addEventListener('focus', load)
    return () => {
      active = false
      window.removeEventListener('focus', load)
    }
  }, [projectId, enabled])
  return status
}
