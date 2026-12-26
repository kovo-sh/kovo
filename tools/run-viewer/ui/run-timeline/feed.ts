/** Watches a run's event stream and says when something new was recorded. */
import {
  createReconnectScheduler,
  SSE_RECONNECT_BACKOFF,
  type TimerPort,
} from '../../../../src/components/retry-backoff.ts'

type EventStream = Pick<EventSource, 'readyState' | 'close' | 'onopen' | 'onerror' | 'onmessage'>

/** `EventSource.CLOSED`: the browser gave up and will not retry on its own. */
const CLOSED = 2

export function watchRunEvents(opts: {
  readonly runId: string
  /** Event ID the page's data already covers; the stream starts after it. */
  readonly since: number
  readonly openStream: (url: string) => EventStream
  readonly timers: TimerPort
  readonly onRecorded: () => void
}): { dispose(): void } {
  let lastId = opts.since
  let stream: EventStream
  const reconnect = createReconnectScheduler({
    policy: SSE_RECONNECT_BACKOFF,
    timers: opts.timers,
    onReconnect: () => connect(),
  })
  const connect = () => {
    const current = opts.openStream(`/api/runs/${opts.runId}/events?since=${lastId}`)
    stream = current
    current.onopen = () => reconnect.reset()
    current.onerror = () => {
      if (current.readyState === CLOSED) reconnect.schedule()
    }
    current.onmessage = message => {
      const id = Number(message.lastEventId)
      if (!Number.isSafeInteger(id) || id <= lastId) return
      lastId = id
      opts.onRecorded()
    }
  }
  connect()
  return {
    dispose() {
      reconnect.dispose()
      stream.close()
    },
  }
}
