// One service's proxy in the Kovo compatibility layer: listens on the seed's public port, runs the service's fixes, and
// forwards to Emulate on its internal loopback port. The upstream address is fixed when the proxy is built
// (127.0.0.1:<internal port>); nothing in a request (Host header, absolute-form target) can steer it anywhere else.
// Bodies stream through untouched unless a fix asks to read one. A fix that throws answers 502 (fail closed). Response
// fixes chain: a fix that replaces Emulate's answer hands the replacement to the next fix, and the last one is sent.
import http from 'node:http'
import net from 'node:net'
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib'

/**
 * @typedef {{
 *   method: string,
 *   url: URL,
 *   headers: Headers,
 *   body: () => Promise<Buffer>,
 *   emulate: (path: string, init: SubRequestInit) => Promise<Response>,
 * }} FixRequest the request as the fixes see it: `url` holds only the path and query (its origin is a placeholder),
 *   `body()` buffers on first use, `emulate()` sends a sub-request to this service's Emulate on loopback (a fix that
 *   needs a linked object reads or writes it in Emulate, never anywhere else)
 * @typedef {{ method: string, headers: Headers, body: string | null }} SubRequestInit
 * @typedef {{ status: number, headers: Headers, body: () => Promise<Buffer> }} FixResponse Emulate's answer, or the
 *   previous fix's replacement of it
 * @typedef {{ kind: 'forward' }
 *   | { kind: 'rewrite', url: URL, headers: Headers, body: Buffer, note: string }
 *   | { kind: 'respond', response: Response, note: string }} RequestOutcome
 * @typedef {{ kind: 'pass' } | { kind: 'replace', response: Response, note: string }} ResponseOutcome
 * @typedef {{
 *   id: string,
 *   probe: string,
 *   appliesTo: (req: FixRequest) => boolean,
 *   onRequest?: (req: FixRequest) => Promise<RequestOutcome> | RequestOutcome,
 *   onResponse?: (res: FixResponse, req: FixRequest) => Promise<ResponseOutcome> | ResponseOutcome,
 *   kept?: import('./keep/keeper.mjs').Kept,
 * }} Fix `probe` names the row of docs/emulate-compat.md the fix closes; `note` is a short, secret-free log word; `kept`:
 *   what the fix remembers between requests, if anything, which a restart of the lab puts back
 */

/** Origin used only to parse request targets; never contacted. */
const PARSE_ORIGIN = 'http://emulate.invalid'
/** Hop-by-hop headers (RFC 9110 7.6.1) plus the framing headers the proxy recomputes. */
const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

/**
 * The healthcheck path of every seed port: 200 while Emulate accepts connections, else 503. Compose asks every few seconds,
 * so it is never logged. No vendor has the path (an S3 bucket name cannot start with `_`).
 */
const HEALTH_PATH = '/_kovo/health'

/** Whether something accepts TCP connections on 127.0.0.1:port. @param {number} port */
export function accepts(port) {
  return new Promise(resolve => {
    const socket = net.connect({ host: '127.0.0.1', port })
    socket.once('connect', () => {
      socket.destroy()
      resolve(true)
    })
    socket.once('error', () => resolve(false))
  })
}

/** @param {never} value */
function assertNever(value) {
  throw new Error(`unexpected outcome ${JSON.stringify(value)}`)
}

/**
 * The path and query of a request target, parsed. Absolute-form targets (`GET http://other.host/x`) keep only their
 * path and query: the proxy never forwards to the host they name.
 * @param {string} target
 * @returns {URL | null}
 */
export function parseTarget(target) {
  try {
    if (target.startsWith('/')) return new URL(`${PARSE_ORIGIN}${target}`)
    const url = new URL(target)
    return url.protocol === 'http:' || url.protocol === 'https:' ? new URL(`${PARSE_ORIGIN}${url.pathname}${url.search}`) : null
  } catch {
    return null
  }
}

/** @param {import('node:http').IncomingHttpHeaders} raw @returns {Headers} */
function toHeaders(raw) {
  const out = new Headers()
  for (const [name, value] of Object.entries(raw)) {
    if (value === undefined || HOP_BY_HOP.has(name)) continue
    for (const v of Array.isArray(value) ? value : [value]) out.append(name, v)
  }
  return out
}

/** @param {Headers} headers @returns {Record<string, string | string[]>} */
function toNodeHeaders(headers) {
  /** @type {Record<string, string | string[]>} */
  const out = {}
  for (const [name, value] of headers) out[name] = value
  const cookies = headers.getSetCookie()
  if (cookies.length > 0) out['set-cookie'] = cookies
  return out
}

/**
 * Read a stream only when asked; `started()` tells whether anyone asked (the stream is then consumed).
 * @param {import('node:stream').Readable} stream
 * @returns {{ read: () => Promise<Buffer>, started: () => boolean }}
 */
function lazyBody(stream) {
  /** @type {Promise<Buffer> | null} */
  let read = null
  return {
    read: () => {
      read ??= (async () => {
        const chunks = []
        for await (const chunk of stream) chunks.push(chunk)
        return Buffer.concat(chunks)
      })()
      return read
    },
    started: () => read !== null,
  }
}

/**
 * A response body as plain bytes, undoing the content codings Node can decode. Throws on any other coding, so a fix
 * never parses bytes it cannot read.
 * @param {Headers} headers @param {Buffer} body
 */
export function decodedBody(headers, body) {
  const coding = (headers.get('content-encoding') ?? 'identity').trim().toLowerCase()
  switch (coding) {
    case 'identity':
    case '':
      return body
    case 'gzip':
    case 'x-gzip':
      return gunzipSync(body)
    case 'deflate':
      return inflateSync(body)
    case 'br':
      return brotliDecompressSync(body)
    default:
      throw new Error(`cannot decode content-encoding ${JSON.stringify(coding)}`)
  }
}

/**
 * @param {import('node:http').ServerResponse} res @param {Response} response
 */
async function sendResponse(res, response) {
  const body = Buffer.from(await response.arrayBuffer())
  const headers = toNodeHeaders(response.headers)
  // A HEAD answer keeps the length its GET would have; 204 and 304 carry none.
  if (res.req.method !== 'HEAD' && response.status !== 204 && response.status !== 304) headers['content-length'] = String(body.length)
  res.writeHead(response.status, headers)
  res.end(body)
}

/** @param {import('node:http').ServerResponse} res @param {string} error @param {string} message */
function sendFailure(res, error, message) {
  if (res.headersSent) {
    res.destroy()
    return
  }
  const body = Buffer.from(JSON.stringify({ error, message }))
  res.writeHead(502, { 'content-type': 'application/json', 'content-length': String(body.length) })
  res.end(body)
}

/**
 * Build the proxy for one Emulate service.
 * @param {{ service: string, upstreamPort: number, fixes: readonly Fix[], log: (line: string) => void }} opts
 * @returns {import('node:http').Server}
 */
export function createProxy({ service, upstreamPort, fixes, log }) {
  const note = (fix, req, word) => log(`kovo-compat service=${service} fix=${fix.id} ${word} ${req.method} ${req.url.pathname}`)

  return http.createServer(async (incoming, res) => {
    const url = parseTarget(incoming.url ?? '')
    if (url === null) {
      sendFailure(res, 'kovo_compat_bad_target', 'The Kovo compatibility layer cannot forward this request target.')
      return
    }
    // A connection of the HTTPS front is the app calling the vendor's own host, where any path is the vendor's.
    const ownPort = !('encrypted' in incoming.socket)
    if (ownPort && incoming.method === 'GET' && url.pathname === HEALTH_PATH) {
      res.writeHead((await accepts(upstreamPort)) ? 200 : 503, { 'content-length': '0' }).end()
      return
    }
    let target = url
    const method = incoming.method ?? 'GET'
    let headers = toHeaders(incoming.headers)
    const readIncoming = lazyBody(incoming)
    /** @type {Buffer | null} the body to forward when a fix read or replaced it; null streams the original */
    let replaced = null
    /** @type {FixRequest} */
    const req = {
      method,
      get url() {
        return target
      },
      get headers() {
        return headers
      },
      body: async () => replaced ?? (replaced = await readIncoming.read()),
      emulate: (path, init) => subRequest(upstreamPort, path, init),
    }
    /** @type {Fix | null} */
    let current = null
    try {
      const applicable = fixes.filter(fix => fix.appliesTo(req))
      for (const fix of applicable) {
        if (fix.onRequest === undefined) continue
        current = fix
        const outcome = await fix.onRequest(req)
        switch (outcome.kind) {
          case 'forward':
            break
          case 'rewrite':
            if (outcome.url.origin !== PARSE_ORIGIN) throw new Error('a rewritten target must keep only a path and query')
            target = outcome.url
            headers = new Headers(outcome.headers)
            replaced = outcome.body
            note(fix, req, outcome.note)
            break
          case 'respond':
            note(fix, req, outcome.note)
            incoming.resume()
            await sendResponse(res, outcome.response)
            return
          default:
            assertNever(outcome)
        }
      }
      current = null
      const upstream = await forward(upstreamPort, method, target, headers, replaced ?? incoming)
      const upstreamBody = lazyBody(upstream)
      /** @type {FixResponse} */
      let answer = { status: upstream.statusCode ?? 502, headers: toHeaders(upstream.headers), body: upstreamBody.read }
      /** @type {Buffer | null} the body of the last replacement; null while Emulate's own answer stands */
      let replacement = null
      for (const fix of applicable) {
        if (fix.onResponse === undefined) continue
        current = fix
        const outcome = await fix.onResponse(answer, req)
        switch (outcome.kind) {
          case 'pass':
            break
          case 'replace': {
            note(fix, req, outcome.note)
            const bytes = Buffer.from(await outcome.response.arrayBuffer())
            replacement = bytes
            answer = { status: outcome.response.status, headers: new Headers(outcome.response.headers), body: async () => bytes }
            break
          }
          default:
            assertNever(outcome)
        }
      }
      current = null
      if (replacement !== null) {
        if (!upstreamBody.started()) upstream.resume()
        await sendResponse(res, new Response(replacement, { status: answer.status, headers: answer.headers }))
        return
      }
      if (upstreamBody.started()) {
        // A fix read the body, which consumed the stream: send the buffered bytes as they came.
        const body = await upstreamBody.read()
        const out = toNodeHeaders(answer.headers)
        out['content-length'] = String(body.length)
        res.writeHead(answer.status, out)
        res.end(body)
        return
      }
      res.writeHead(answer.status, toNodeHeaders(answer.headers))
      upstream.pipe(res)
    } catch (error) {
      incoming.resume()
      const why = error instanceof Error ? error.message : String(error)
      if (current !== null) {
        log(`kovo-compat service=${service} fix=${current.id} failed ${method} ${target.pathname}`)
        sendFailure(res, 'kovo_compat_fix_failed', `Kovo compatibility layer fix ${current.id} failed: ${why}`)
      } else {
        log(`kovo-compat service=${service} upstream=unreachable ${method} ${target.pathname}`)
        sendFailure(res, 'kovo_compat_upstream_failed', `Kovo compatibility layer could not reach Emulate's ${service}: ${why}`)
      }
    }
  })
}

/**
 * Send the request to Emulate on loopback. The host is a constant: only the port varies, and it comes from the layer.
 * @param {number} port @param {string} method @param {URL} url @param {Headers} headers
 * @param {Buffer | import('node:stream').Readable} body
 * @returns {Promise<import('node:http').IncomingMessage>}
 */
function forward(port, method, url, headers, body) {
  return new Promise((resolve, reject) => {
    const out = toNodeHeaders(headers)
    if (Buffer.isBuffer(body)) out['content-length'] = String(body.length)
    const req = http.request({ host: '127.0.0.1', port, method, path: `${url.pathname}${url.search}`, headers: out })
    req.on('response', resolve)
    req.on('error', reject)
    if (Buffer.isBuffer(body)) req.end(body)
    else body.pipe(req)
  })
}

/**
 * A fix's own request to Emulate on loopback, as a Web `Response`. Only a path (`/v1/...`) is accepted, so the origin
 * is always 127.0.0.1 and the layer's port; the response body is decoded by `fetch`.
 * @param {number} port @param {string} path @param {SubRequestInit} init
 * @returns {Promise<Response>}
 */
function subRequest(port, path, init) {
  const origin = `http://127.0.0.1:${port}`
  const url = path.startsWith('/') && !path.startsWith('//') ? new URL(path, origin) : null
  if (url === null || url.origin !== origin) throw new Error(`a fix may only request a path on Emulate, not ${JSON.stringify(path)}`)
  return fetch(url, { method: init.method, headers: init.headers, body: init.body, redirect: 'manual' })
}
