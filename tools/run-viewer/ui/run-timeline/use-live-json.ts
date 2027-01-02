import { useEffect, useRef, useState } from 'react'
import { GLOBAL_TIMERS } from '../../../../src/components/retry-backoff.ts'
import { createSseRefreshCoalescer } from '../../../../src/components/run/data.tsx'
import type { RunTimeline } from '../../../../src/actions/run-timeline.ts'
import type { AgentChat } from './shown-answers.ts'
import { openChatFeed, type ChatFeed, type ChatRequest, type ChatState } from './chat-feed.ts'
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

async function fetchChat(url: string, signal: AbortSignal): Promise<AgentChat> {
  const response = await fetch(url, { signal })
  if (response.status === 404) throw new Error('This run recorded no such agent.')
  if (!response.ok) throw new Error(`The server answered ${response.status}.`)
  return (await response.json()) as AgentChat
}

/**
 * One agent's chat, loaded in pieces around `firstTurn` (null: the newest turns) and brought up to date whenever
 * `timeline` is refreshed. `onBeforeChange` runs while the previous state is still on screen.
 */
export function useAgentChat(opts: {
  readonly runId: string
  readonly agentId: string
  readonly firstTurn: number | null
  readonly timeline: RunTimeline
  readonly onBeforeChange: () => void
}): { readonly state: ChatState; readonly ask: (request: ChatRequest) => void } {
  const { runId, agentId, timeline } = opts
  const [state, setState] = useState<ChatState>({ kind: 'loading' })
  const feed = useRef<ChatFeed | null>(null)
  const seen = useRef(timeline)
  useEffect(() => {
    const abort = new AbortController()
    const path = `/api/runs/${runId}/timeline/agents/${encodeURIComponent(agentId)}`
    feed.current = openChatFeed({
      firstTurn: opts.firstTurn,
      load: (start, end) => {
        const query = new URLSearchParams({ start: String(start) })
        if (end !== null) query.set('end', String(end))
        return fetchChat(`${path}?${query}`, abort.signal)
      },
      onChange: next => {
        if (abort.signal.aborted) return
        opts.onBeforeChange()
        setState(next)
      },
    })
    return () => abort.abort()
  }, [runId, agentId])
  useEffect(() => {
    if (seen.current === timeline) return
    seen.current = timeline
    feed.current?.ask('refresh')
  }, [timeline])
  return { state, ask: request => feed.current?.ask(request) }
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
