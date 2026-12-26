import { useEffect, useState } from 'react'
import { GLOBAL_TIMERS } from '../retry-backoff.ts'
import { createSseRefreshCoalescer } from '../run/data.tsx'
import type { AgentTurns, RunTimeline, TurnSteps } from '../../actions/run-timeline.ts'
import { watchRunEvents } from './feed.ts'
import { loopRequests, NO_LOOP_ROWS, type Fetched, type LoopRows } from './model.ts'

export type LiveJson<T> =
  | { readonly kind: 'loading' }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'failed'; readonly message: string }
  /** `staleReason` is set while the newest refresh has failed and older data is still shown. */
  | { readonly kind: 'ready'; readonly data: T; readonly staleReason: string | null }

/** One timeline API resource, fetched again whenever the run records an event. */
export function useLiveJson<T>(runId: string, path: string, since: number): LiveJson<T> {
  const [state, setState] = useState<LiveJson<T>>({ kind: 'loading' })
  useEffect(() => {
    const abort = new AbortController()
    const load = async () => {
      let next: (previous: LiveJson<T>) => LiveJson<T>
      try {
        const response = await fetch(path, { signal: abort.signal })
        if (response.status === 404) next = () => ({ kind: 'not_found' })
        else if (!response.ok) throw new Error(`The server answered ${response.status}.`)
        else {
          const data = (await response.json()) as T
          next = () => ({ kind: 'ready', data, staleReason: null })
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        next = previous =>
          previous.kind === 'ready'
            ? { ...previous, staleReason: message }
            : { kind: 'failed', message }
      }
      if (!abort.signal.aborted) setState(next)
    }
    const refresh = createSseRefreshCoalescer({
      refreshDetail: load,
      refreshShell: () => Promise.resolve(),
    })
    setState({ kind: 'loading' })
    refresh.forceSync(false)
    const watch = watchRunEvents({
      runId,
      since,
      openStream: url => new EventSource(url),
      timers: GLOBAL_TIMERS,
      onRecorded: () => refresh.schedule(false),
    })
    return () => {
      abort.abort()
      refresh.dispose()
      watch.dispose()
    }
  }, [runId, path, since])
  return state
}

async function fetchRows<T>(url: string, signal: AbortSignal): Promise<Fetched<T>> {
  try {
    const response = await fetch(url, { signal })
    if (!response.ok) throw new Error(`The server answered ${response.status}.`)
    return { kind: 'ready', data: (await response.json()) as T }
  } catch (error) {
    return { kind: 'failed', message: error instanceof Error ? error.message : String(error) }
  }
}

async function fetchAll<T>(
  ids: readonly string[],
  urlOf: (id: string) => string,
  signal: AbortSignal,
) {
  const load = async (id: string) => [id, await fetchRows<T>(urlOf(id), signal)] as const
  return new Map(await Promise.all(ids.map(load)))
}

/** The rows under the open agents and turns, fetched when one is opened and again whenever `timeline` is refreshed. */
export function useLoopRows(
  runId: string,
  timeline: RunTimeline,
  open: ReadonlySet<string>,
): LoopRows {
  const [rows, setRows] = useState(NO_LOOP_ROWS)
  const openKey = [...open].sort().join('.')
  useEffect(() => {
    const abort = new AbortController()
    const { signal } = abort
    const base = `/api/runs/${runId}/timeline`
    const load = async () => {
      const { agentIds } = loopRequests(timeline.phases, open, NO_LOOP_ROWS)
      const turnsOf = await fetchAll<AgentTurns>(agentIds, id => `${base}/agents/${id}`, signal)
      if (signal.aborted) return
      // Rows already on screen stay until their own refresh arrives.
      setRows(({ stepsOf }) => ({ turnsOf, stepsOf }))
      const { turnIds } = loopRequests(timeline.phases, open, { ...NO_LOOP_ROWS, turnsOf })
      const stepsOf = await fetchAll<TurnSteps>(turnIds, id => `${base}/turns/${id}`, signal)
      if (!signal.aborted) setRows({ turnsOf, stepsOf })
    }
    void load()
    return () => abort.abort()
  }, [runId, timeline, openKey])
  return rows
}

/** The current time, ticking only while something is running. */
export function useTicker(running: boolean): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!running) return
    const tick = () => setNow(Date.now())
    tick()
    const timer = setInterval(tick, 250)
    return () => clearInterval(timer)
  }, [running])
  return now
}
