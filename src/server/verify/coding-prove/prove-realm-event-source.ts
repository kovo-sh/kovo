/**
 * The proof realm's standard `EventSource` (`layer: verify`), bound per `kovo.users` entry as `user.EventSource`:
 * `new user.EventSource(url, { withCredentials? })` opens ONE brokered `user.fetch` (`Accept: text/event-stream`, the
 * persona's host-custodied jar) and replays the captured stream with WHATWG `text/event-stream` semantics: `open`, one
 * `message` / named event per blank-line-terminated block (`data` lines joined by `\n`, `id` -> `lastEventId`, comments
 * and `retry` ignored, a block cut off by the end of the stream discarded), then the end of the stream. Listeners are
 * DOM-shaped: a function or a `{ handleEvent }` object (looked up at dispatch), keyed by (listener, capture); every
 * event carries `type`, `target`, `bubbles` / `cancelable` / `composed` (all `false`) and `timeStamp`.
 *
 * The host captures one bounded stream (the broker's event / byte / idle budgets end it; `bodyTruncated` marks a cut),
 * so the end of the stream never reconnects: `readyState` becomes `CLOSED` and one `error` event fires. A non-200 or
 * non-`text/event-stream` response fails the connection the standard way (`CLOSED` + `error`, no events). A host
 * refusal of the request or a listener that throws is never swallowed: it rejects inside the realm, so the round's
 * unhandled-rejection guard reports it.
 *
 * Compiled INSIDE the realm (a host function reaches the realm as a non-constructible arrow); the host side is only the
 * persona's `fetch` it calls.
 */
import { type Context, Script } from 'node:vm'

/**
 * Host marker for one user's `EventSource` constructor: the realm membrane turns it into a realm class bound to
 * `fetch` (that user's brokered `user.fetch`), resolving relative URLs against `baseUrl` (the target origin).
 */
export class RealmEventSourceSpec {
  readonly fetch: (url: string, init: unknown) => Promise<unknown>
  readonly baseUrl: string
  constructor(fetch: (url: string, init: unknown) => Promise<unknown>, baseUrl: string) {
    this.fetch = fetch
    this.baseUrl = baseUrl
  }
}

/** The realm factory: a standard `EventSource` class over a realm-callable `fetch` and its base URL. */
export type RealmEventSourceFactory = (fetch: unknown, baseUrl: string) => unknown

const REALM_EVENT_SOURCE_SOURCE = String.raw`'use strict';
(URL) => (fetchFn, baseUrl) => {
  const CONNECTING = 0, OPEN = 1, CLOSED = 2
  const freeze = Object.freeze
  const timeOrigin = Date.now()
  /** A dispatched event: the standard read-only fields of an event no DOM tree carries (never bubbles / cancels). */
  const eventOf = (fields, target) => freeze({
    ...fields, target, bubbles: false, cancelable: false, composed: false, timeStamp: Date.now() - timeOrigin,
  })
  const captureOf = options => (typeof options === 'boolean' ? options : !!(options != null && options.capture))
  const isListener = l => typeof l === 'function' || (l !== null && typeof l === 'object')
  /** WHATWG text/event-stream blocks of a captured body (a trailing block the stream cut off is discarded). */
  const blocksOf = text => {
    const lines = (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text).split(/\r\n|\r|\n/)
    lines.pop()
    const out = []
    let data = null, type = '', lastEventId = ''
    for (const line of lines) {
      if (line === '') {
        if (data !== null) out.push({ type: type || 'message', data: data.slice(0, -1), lastEventId })
        data = null
        type = ''
        continue
      }
      if (line[0] === ':') continue
      const at = line.indexOf(':')
      const field = at < 0 ? line : line.slice(0, at)
      let value = at < 0 ? '' : line.slice(at + 1)
      if (value[0] === ' ') value = value.slice(1)
      if (field === 'data') data = (data ?? '') + value + '\n'
      else if (field === 'event') type = value
      else if (field === 'id' && !value.includes('\0')) lastEventId = value
    }
    return out
  }
  class EventSource {
    static CONNECTING = CONNECTING
    static OPEN = OPEN
    static CLOSED = CLOSED
    CONNECTING = CONNECTING
    OPEN = OPEN
    CLOSED = CLOSED
    #url
    #withCredentials
    #readyState = CONNECTING
    #listeners = new Map()
    #handlers = { open: null, message: null, error: null }
    constructor(url, init = undefined) {
      let resolved
      try {
        resolved = new URL(String(url), baseUrl)
      } catch {
        throw new SyntaxError('EventSource: invalid URL ' + JSON.stringify(String(url)))
      }
      this.#url = resolved.href
      this.#withCredentials = !!(init != null && init.withCredentials)
      const headers = { accept: 'text/event-stream', 'cache-control': 'no-cache' }
      fetchFn(resolved.href, { headers }).then(res => this.#consume(res, resolved.origin))
    }
    get url() { return this.#url }
    get withCredentials() { return this.#withCredentials }
    get readyState() { return this.#readyState }
    get onopen() { return this.#handlers.open }
    set onopen(fn) { this.#setHandler('open', fn) }
    get onmessage() { return this.#handlers.message }
    set onmessage(fn) { this.#setHandler('message', fn) }
    get onerror() { return this.#handlers.error }
    set onerror(fn) { this.#setHandler('error', fn) }
    /** An event handler holds ONE listener slot, placed where it was first set (DOM event-handler ordering). */
    #setHandler(type, fn) {
      this.#handlers[type] = typeof fn === 'function' ? fn : null
      const list = this.#listeners.get(type) ?? []
      const slot = list.find(l => l.handler)
      if (this.#handlers[type] !== null && !slot) list.push({ handler: true, listener: null, capture: false, once: false })
      if (this.#handlers[type] === null && slot) list.splice(list.indexOf(slot), 1)
      this.#listeners.set(type, list)
    }
    close() { this.#readyState = CLOSED }
    /** DOM semantics: a function or a { handleEvent } object, keyed by (listener, capture); null is ignored. */
    addEventListener(type, listener, options = undefined) {
      if (!isListener(listener)) return
      const capture = captureOf(options)
      const once = typeof options === 'object' && options !== null && !!options.once
      const list = this.#listeners.get(String(type)) ?? []
      if (!list.some(l => l.listener === listener && l.capture === capture)) {
        list.push({ handler: false, listener, capture, once })
      }
      this.#listeners.set(String(type), list)
    }
    removeEventListener(type, listener, options = undefined) {
      const capture = captureOf(options)
      const list = this.#listeners.get(String(type))
      if (list) this.#listeners.set(String(type), list.filter(l => l.listener !== listener || l.capture !== capture))
    }
    #dispatch(event) {
      for (const l of [...(this.#listeners.get(event.type) ?? [])]) {
        if (l.handler) {
          const handler = this.#handlers[event.type]
          if (handler !== null) handler.call(this, event)
          continue
        }
        if (l.once) this.removeEventListener(event.type, l.listener, l.capture)
        if (typeof l.listener === 'function') l.listener.call(this, event)
        else if (typeof l.listener.handleEvent === 'function') l.listener.handleEvent(event)
        else throw new TypeError('EventSource listener object has no handleEvent(event) method')
      }
    }
    #fail() {
      if (this.#readyState === CLOSED) return
      this.#readyState = CLOSED
      this.#dispatch(eventOf({ type: 'error' }, this))
    }
    async #consume(res, origin) {
      if (this.#readyState === CLOSED) return
      const type = String(res.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase()
      if (res.status !== 200 || type !== 'text/event-stream') return this.#fail()
      const blocks = blocksOf(await res.text())
      if (this.#readyState === CLOSED) return
      this.#readyState = OPEN
      this.#dispatch(eventOf({ type: 'open' }, this))
      for (const b of blocks) {
        if (this.#readyState === CLOSED) return
        this.#dispatch(eventOf({ ...b, origin }, this))
      }
      this.#fail()
    }
    get [Symbol.toStringTag]() { return 'EventSource' }
  }
  return freeze(EventSource)
}`

/** Compiled once per process: a `Script` holds no realm state, each round realm evaluates it afresh. */
const REALM_EVENT_SOURCE = new Script(REALM_EVENT_SOURCE_SOURCE, {
  filename: 'kovo-sandbox-event-source.js',
})

/** Evaluate the realm `EventSource` factory once per realm over the realm `URL` class. */
export function installProveEventSourceRealm(
  sandbox: Context,
  realmUrl: unknown,
): RealmEventSourceFactory {
  const factory = REALM_EVENT_SOURCE.runInContext(sandbox) as (
    url: unknown,
  ) => RealmEventSourceFactory
  return factory(realmUrl)
}
