/**
 * In-process transport for Synth-LLM: a `fetch` that runs `handleSynthRequest` directly, with no socket and with the
 * caller's clock, so stalls and HTTP-date `Retry-After` follow virtual time. Bytes come from the same `wire.ts`
 * serializer the HTTP listener uses.
 *
 * A TCP reset errors the response body stream the way undici reports a dropped socket (`TypeError: terminated`, cause
 * `UND_ERR_SOCKET`). Over real HTTP the reset can also beat the response head, in which case `fetch` itself rejects.
 */
import {
  handleSynthRequest,
  MAX_BODY_BYTES,
  type SynthClock,
  type SynthRouter,
} from './server.ts'
import type { WireSink } from './wire.ts'

export function createSynthFetch(router: SynthRouter, clock: SynthClock): typeof fetch {
  return async (input, init) => {
    const request = new Request(input, init)
    const { signal } = request
    signal.throwIfAborted()
    const { response, sink, fail } = openExchange()
    const onAbort = (): void => fail(signal.reason)
    signal.addEventListener('abort', onAbort, { once: true })
    void handleSynthRequest(
      router,
      {
        method: request.method,
        url: request.url,
        headers: Object.fromEntries(request.headers),
        readBody: async () => {
          const bytes = Buffer.from(await request.arrayBuffer())
          return bytes.length > MAX_BODY_BYTES ? null : bytes.toString('utf8')
        },
      },
      sink,
      clock,
    )
      .catch(fail)
      .finally(() => signal.removeEventListener('abort', onAbort))
    return response
  }
}

/** One response: `sink` feeds the body of `response`, which settles at `writeHead`; `fail` breaks both. */
function openExchange(): {
  response: Promise<Response>
  sink: WireSink
  fail: (reason: unknown) => void
} {
  const head = Promise.withResolvers<Response>()
  const encoder = new TextEncoder()
  let state: 'open' | 'ended' | 'destroyed' = 'open'
  let headersSent = false
  let controller!: ReadableStreamDefaultController<Uint8Array>
  const body = new ReadableStream<Uint8Array>({
    start: c => {
      controller = c
    },
    cancel: () => {
      state = 'destroyed'
    },
  })
  const fail = (reason: unknown): void => {
    if (state !== 'open') return
    state = 'destroyed'
    head.reject(reason)
    controller.error(reason)
  }
  const write = (chunk: string | Uint8Array): void => {
    if (state !== 'open') return
    controller.enqueue(typeof chunk === 'string' ? encoder.encode(chunk) : Uint8Array.from(chunk))
  }
  const sink: WireSink = {
    get headersSent() {
      return headersSent
    },
    get destroyed() {
      return state === 'destroyed'
    },
    writeHead: (status, headers) => {
      headersSent = true
      head.resolve(new Response(body, { status, headers }))
    },
    write,
    end: chunk => {
      if (chunk !== undefined) write(chunk)
      if (state !== 'open') return
      state = 'ended'
      controller.close()
    },
    reset: () => {
      const cause = Object.assign(new Error('other side closed'), { code: 'UND_ERR_SOCKET' })
      fail(new TypeError('terminated', { cause }))
    },
  }
  return { response: head.promise, sink, fail }
}
