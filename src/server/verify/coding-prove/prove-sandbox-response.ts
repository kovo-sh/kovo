/**
 * The proof realm's standard `Response` global (`layer: verify`): `new Response(body?, { status, statusText, headers })`
 * and `Response.json(data, init?)` with Fetch-standard body / `content-type` defaults (string -> `text/plain;charset=UTF-8`,
 * `URLSearchParams` -> url-encoded, `Blob` -> its `type`, bytes -> none) and single-use async body readers.
 *
 * Compiled INSIDE the realm over the realm `Blob` (`prove-sandbox-binary.ts`): the body bytes are the Blob's host
 * snapshot, and the constructor pushes `{ status, content-type, content-disposition, other header names, body }` to the
 * host on the script's own stack, so a host capability (`kovo.mint('oobCanary', { reply })`) reads a sealed, synchronous snapshot
 * (`realmResponseSnapshotOf`) and never runs script code or awaits a realm promise.
 */
import { type Context, Script } from 'node:vm'

import {
  type ProveRealmMembrane,
  realmBinarySnapshotOf,
  realmGuard,
} from './prove-sandbox-binary.ts'

/** Host snapshot of one realm `Response`, taken at construction (later script mutation cannot reach it). */
export interface RealmResponseSnapshot {
  readonly status: number
  /** The combined `content-type` header value, or null when neither `init.headers` nor the body type set one. */
  readonly contentType: string | null
  /** The combined `content-disposition` header value, or null when `init.headers` set none. */
  readonly contentDisposition: string | null
  /** Lower-cased names of every other header `init.headers` set. */
  readonly otherHeaderNames: readonly string[]
  readonly bodyBytes: Uint8Array
}

const REALM_RESPONSE_OF_SHIM = new WeakMap<object, RealmResponseSnapshot>()

/** The construction-time host snapshot of a realm `Response` (a `WeakMap` read: no script runs), else undefined. */
export const realmResponseSnapshotOf = (v: unknown): RealmResponseSnapshot | undefined =>
  v !== null && typeof v === 'object' ? REALM_RESPONSE_OF_SHIM.get(v) : undefined

const REALM_RESPONSE_SOURCE = String.raw`'use strict';
(bridge, Blob, URLSearchParams, FormData) => {
  const NULL_BODY = [101, 103, 204, 205, 304]
  const TOKEN = /^[!#$%&'*+.^_${'`'}|~0-9a-z-]+$/
  const pairsOf = init => {
    if (init == null) return []
    if (typeof init !== 'object') throw new TypeError('Response init.headers must be an object or [name, value] pairs')
    const raw = typeof init[Symbol.iterator] === 'function'
      ? Array.from(init, p => {
          const a = Array.from(p)
          if (a.length !== 2) throw new TypeError('Response init.headers pairs must be [name, value]')
          return a
        })
      : Object.keys(init).map(k => [k, init[k]])
    return raw.map(([n, v]) => {
      const name = String(n).toLowerCase()
      const value = String(v).replace(/^[\t\n\r ]+|[\t\n\r ]+$/g, '')
      if (!TOKEN.test(name)) throw new TypeError('Invalid header name: ' + JSON.stringify(String(n)))
      if (/[\0\r\n]/.test(value)) throw new TypeError('Invalid header value for ' + name)
      return [name, value]
    })
  }
  const combined = (pairs, name) => {
    const vs = pairs.filter(p => p[0] === name).map(p => p[1])
    return vs.length === 0 ? null : vs.join(', ')
  }
  class Response {
    #status
    #statusText
    #headers
    #body
    #used = false
    constructor(body = null, init = undefined) {
      const o = init == null ? {} : init
      const status = o.status === undefined ? 200 : Number(o.status)
      if (!Number.isInteger(status) || status < 200 || status > 599) {
        throw new RangeError('Response status must be an integer in 200..599, got ' + String(o.status))
      }
      if (body != null && NULL_BODY.includes(status)) throw new TypeError('Response with null body status cannot have body')
      const pairs = pairsOf(o.headers)
      let type = null
      if (body == null) this.#body = new Blob([])
      else if (body instanceof Blob) { this.#body = body; type = body.type || null }
      else if (ArrayBuffer.isView(body) || body instanceof ArrayBuffer) this.#body = new Blob([body])
      else if (body instanceof FormData) throw new TypeError('a FormData Response body is not supported; pass a string, bytes or Blob')
      else if (body instanceof URLSearchParams) {
        this.#body = new Blob([String(body)])
        type = 'application/x-www-form-urlencoded;charset=UTF-8'
      } else { this.#body = new Blob([String(body)]); type = 'text/plain;charset=UTF-8' }
      if (type !== null && combined(pairs, 'content-type') === null) pairs.push(['content-type', type])
      this.#status = status
      this.#statusText = o.statusText === undefined ? '' : String(o.statusText)
      this.#headers = pairs
      const others = [...new Set(pairs.map(p => p[0]).filter(n => n !== 'content-type' && n !== 'content-disposition'))]
      const disposition = combined(pairs, 'content-disposition')
      bridge.snapshotResponse(this, status, combined(pairs, 'content-type'), disposition, others.join(','), this.#body)
    }
    static json(data, init = undefined) {
      const o = init == null ? {} : init
      const text = JSON.stringify(data)
      if (text === undefined) throw new TypeError('Response.json: data is not JSON-serializable')
      const pairs = pairsOf(o.headers)
      if (combined(pairs, 'content-type') === null) pairs.push(['content-type', 'application/json'])
      return new Response(text, { status: o.status, statusText: o.statusText, headers: pairs })
    }
    get status() { return this.#status }
    get ok() { return this.#status >= 200 && this.#status <= 299 }
    get statusText() { return this.#statusText }
    get type() { return 'default' }
    get url() { return '' }
    get redirected() { return false }
    get bodyUsed() { return this.#used }
    get headers() {
      const pairs = this.#headers
      return Object.freeze({
        get: name => combined(pairs, String(name).toLowerCase()),
        has: name => combined(pairs, String(name).toLowerCase()) !== null,
        forEach: (fn, thisArg) => {
          for (const n of [...new Set(pairs.map(p => p[0]))].sort()) fn.call(thisArg, combined(pairs, n), n)
        },
      })
    }
    #take() {
      if (this.#used) throw new TypeError('Response body is already used')
      this.#used = true
      return this.#body
    }
    async text() { return this.#take().text() }
    async arrayBuffer() { return this.#take().arrayBuffer() }
    async bytes() { return this.#take().bytes() }
    async blob() { return this.#take() }
    async json() { return JSON.parse(await this.#take().text()) }
    get [Symbol.toStringTag]() { return 'Response' }
  }
  return { Response }
}`

/** Compiled once per process: a `Script` holds no realm state, each round realm evaluates it afresh. */
const REALM_RESPONSE = new Script(REALM_RESPONSE_SOURCE, {
  filename: 'kovo-sandbox-response.js',
})

/** Evaluate the realm `Response` global over the realm binary classes; every bridge value crosses the membrane. */
export function installProveResponseRealm(
  sandbox: Context,
  membrane: ProveRealmMembrane,
  /** The realm classes installed so far (`Blob`, `URLSearchParams`, `FormData`). */
  classes: Record<string, unknown>,
): Record<string, unknown> {
  const guard = realmGuard(membrane)
  const bridge: Record<string, unknown> = {}
  const factory = REALM_RESPONSE.runInContext(sandbox) as (
    b: object,
    ...classes: unknown[]
  ) => Record<string, unknown>
  const globals = factory(bridge, classes['Blob'], classes['URLSearchParams'], classes['FormData'])
  bridge['snapshotResponse'] = guard(
    (
      shim: object,
      status: unknown,
      contentType: unknown,
      contentDisposition: unknown,
      others: unknown,
      body: unknown,
    ) => {
      const snap = realmBinarySnapshotOf(body as object)
      const typed =
        typeof status === 'number' &&
        (contentType === null || typeof contentType === 'string') &&
        (contentDisposition === null || typeof contentDisposition === 'string') &&
        typeof others === 'string'
      if (!typed || snap === undefined || snap.kind === 'form') {
        throw new TypeError('Response: unreadable body / header snapshot')
      }
      REALM_RESPONSE_OF_SHIM.set(shim, {
        status,
        contentType,
        contentDisposition,
        otherHeaderNames: others === '' ? [] : others.split(','),
        bodyBytes: new Uint8Array(snap.bytes),
      })
    },
  )
  return globals
}
