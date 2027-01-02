/**
 * Server-Sent Events stream for a run's event log (`GET /api/runs/$runId/events`).
 *
 * Lives in the `actions` layer so the UI route stays a thin handler binding: the route may import
 * `actions`, and this module reaches the store and kill switch only through the `app` composition root.
 */
import { id } from '../domain.ts'
import { getAppRuntime, store } from '../server/app-runtime.ts'
import { serializeRunEventFrame } from '../shared/run-events.ts'
import { assertNever } from '../shared/run-status.ts'

/** Events read from the store per bounded batch; `desiredSize` is re-checked before each one. */
const SSE_EVENT_BATCH_SIZE = 1000
/** Byte-sized queue high-water mark: past it the stream stops reading the store until the client reads. */
const SSE_QUEUE_HIGH_WATER_BYTES = 256 * 1024
/** Keepalive tick when `KOVO_SSE_KEEPALIVE_MS` is unset. */
const SSE_KEEPALIVE_DEFAULT_MS = 15_000
/**
 * Keepalive tick: each tick re-drains the store (flushing events inserted without an `onRunEvent`
 * notification) and writes a keepalive frame once the stream has been idle this long. A set but
 * invalid `KOVO_SSE_KEEPALIVE_MS` fails server startup instead of silently using the default.
 */
const SSE_KEEPALIVE_MS = parseKeepaliveMs(process.env.KOVO_SSE_KEEPALIVE_MS)

function parseKeepaliveMs(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === '') return SSE_KEEPALIVE_DEFAULT_MS
  const ms = Number(raw.trim())
  if (!Number.isSafeInteger(ms) || ms <= 0)
    throw new Error(
      `KOVO_SSE_KEEPALIVE_MS must be a positive integer (got ${JSON.stringify(raw)}).`,
    )
  return ms
}

const yieldToEventLoop = () => new Promise<void>(resolve => setImmediate(resolve))

/** Stream `runId`'s events after the `Last-Event-ID` / `since` cursor, honoring the tenant kill switch. */
export function eventsResponse(request: Request, runId: string) {
  if (!id.safeParse(runId).success) return new Response('Invalid run ID.', { status: 400 })
  const db = store()
  if (!db.findRun(runId).ok) return new Response('Run not found.', { status: 404 })
  const runtime = getAppRuntime({ dataDir: db.directory })
  // Fail closed: a stream with a null tenant would heed the global kill switch only, so none is built without the tenant.
  const tenant = db.findRunTenant(runId)
  if (!tenant.ok)
    switch (tenant.error.kind) {
      case 'run_not_found':
      case 'run_of_other_tenant': // the same answer, so nobody learns that another tenant has this run
        return new Response('Run not found.', { status: 404 })
      default:
        return assertNever(tenant.error)
    }
  const runTenantId = tenant.value !== 'default' ? tenant.value : null
  if (runtime.killSwitch.isActive(runTenantId)) {
    return new Response(
      JSON.stringify({ error: 'Kill switch active.', code: 'KILL_SWITCH_TRIPPED' }),
      {
        status: 503,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
        },
      },
    )
  }
  const url = new URL(request.url)
  const supplied = request.headers.get('last-event-id') ?? url.searchParams.get('since') ?? '0'
  let cursor = Number(supplied)
  if (!Number.isSafeInteger(cursor) || cursor < 0)
    return new Response('Invalid event cursor.', { status: 400 })
  let closed = false
  let stopped = false
  let stop = () => {}
  let drain: () => Promise<void> = () => Promise.resolve()
  const encoder = new TextEncoder()
  const stream = new ReadableStream<Uint8Array>(
    {
      start(controller) {
        let lastWrite = Date.now()
        const write = (chunk: string) => {
          if (closed) return
          try {
            controller.enqueue(encoder.encode(chunk))
            lastWrite = Date.now()
          } catch {
            stop()
          }
        }
        const fail = () => {
          if (closed) return
          stop()
          try {
            controller.error(new Error('Cannot read run events.'))
          } catch {
            /* already closed */
          }
        }
        // One bounded batch per iteration; `desiredSize` is re-checked before EVERY batch and the
        // loop yields to the event loop between batches, so a large backlog never monopolizes the
        // thread (kill switch, other requests) and a slow reader resumes via `pull()`.
        const drainBatches = async () => {
          while (!closed && (controller.desiredSize ?? 0) > 0) {
            const batch = db.eventsAfter(runId, cursor, SSE_EVENT_BATCH_SIZE)
            if (!batch.length || closed) return
            write(
              batch
                .map(event => serializeRunEventFrame({ type: 'event', id: event.id, data: event }))
                .join(''),
            )
            if (closed) return
            cursor = batch.at(-1)!.id
            if (batch.length < SSE_EVENT_BATCH_SIZE) return
            await yieldToEventLoop()
          }
        }
        let draining: Promise<void> | null = null
        let rerun = false
        // Single-flight drain: a wake-up (new event, `pull()`, keepalive) during an active drain
        // re-runs it once more instead of starting a second concurrent reader of the cursor.
        drain = () => {
          if (draining) {
            rerun = true
            return draining
          }
          draining = (async () => {
            try {
              do {
                rerun = false
                await drainBatches()
              } while (rerun && !closed)
            } catch {
              fail()
            } finally {
              draining = null
            }
          })()
          return draining
        }
        const unsubscribe = db.onRunEvent(runId, () => void drain())
        const keepalive = setInterval(() => {
          if (closed) return
          void drain()
          if (!closed && Date.now() - lastWrite >= SSE_KEEPALIVE_MS)
            write(serializeRunEventFrame({ type: 'keepalive' }))
        }, SSE_KEEPALIVE_MS)
        keepalive.unref?.()
        const abort = () => {
          if (closed) return
          stop()
          try {
            controller.close()
          } catch {
            /* already closed */
          }
        }
        const unsubscribeKillSwitch = runtime.killSwitch.onSseRevocation(state => {
          if (state.tenantId === null || (runTenantId !== null && state.tenantId === runTenantId)) {
            abort()
          }
        })
        stop = () => {
          closed = true
          if (stopped) return
          stopped = true
          unsubscribe()
          unsubscribeKillSwitch()
          clearInterval(keepalive)
          request.signal.removeEventListener('abort', abort)
        }
        request.signal.addEventListener('abort', abort, { once: true })
        if (runtime.killSwitch.isActive(runTenantId)) {
          abort()
          return
        }
        write(serializeRunEventFrame({ type: 'retry', retryMs: 700 }))
        if (request.signal.aborted) abort()
        // Backlog draining starts from the stream's first `pull()`.
      },
      pull() {
        if (closed) return
        return drain()
      },
      cancel() {
        closed = true
        stop()
      },
    },
    { highWaterMark: SSE_QUEUE_HIGH_WATER_BYTES, size: chunk => chunk.byteLength },
  )
  return new Response(stream, {
    headers: {
      'content-type': 'text/event-stream',
      'cache-control': 'no-cache, no-transform',
      'x-accel-buffering': 'no',
    },
  })
}
