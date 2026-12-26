import { useEffect, useState } from 'react'
import { GLOBAL_TIMERS } from '../retry-backoff.ts'
import { createSseRefreshCoalescer } from '../run/data.tsx'
import { watchRunEvents } from './feed.ts'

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
