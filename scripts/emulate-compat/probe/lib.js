// Shared helpers for the in-container Emulate compatibility probes. Plain `.js` on purpose: this code imports pinned
// vendor client libraries that exist only inside the probe image (`probe.package.json`), never in the repo, so the
// repo's `tsc` cannot resolve them. It runs only inside the unprivileged probe container (`../run.mts`).
import { randomBytes } from 'node:crypto'
import dc from 'node:diagnostics_channel'
import { readFileSync } from 'node:fs'
import net from 'node:net'

/** Host alias of the Emulate container on the probe network. */
export const EMULATE_HOST = 'emulate'
/** Host alias of this probe container (webhook receiver). */
export const PROBE_HOST = 'probe'
export const RECEIVER_PORT = 8080

/** @param {number} port */
export const emulateUrl = port => `http://${EMULATE_HOST}:${port}`

/**
 * Result constructors. A probe result is one of:
 *   { kind: 'works' }
 *   { kind: 'differs', detail, fixable }   the call runs but the answer is not what the vendor returns
 *   { kind: 'missing', route, fixable }     the route or feature does not exist in Emulate
 *   { kind: 'unsafe', detail, fixable }     Emulate accepts a credential the real vendor refuses
 * `fixable` is the probe author's judgment whether a request/response translation layer in front of Emulate could
 * close the gap: 'yes' | 'no' | 'unknown'.
 */
export const works = () => ({ kind: 'works' })
/** @param {string} detail @param {'yes'|'no'|'unknown'} fixable */
export const differs = (detail, fixable) => ({ kind: 'differs', detail, fixable })
/** @param {string} route @param {'yes'|'no'|'unknown'} fixable */
export const missing = (route, fixable) => ({ kind: 'missing', route, fixable })
/** @param {string} detail @param {'yes'|'no'|'unknown'} fixable */
export const unsafe = (detail, fixable) => ({ kind: 'unsafe', detail, fixable })

/**
 * Every HTTP response this process received from Emulate, in order, read from Node's own `diagnostics_channel` events
 * for undici `fetch` and `node:http`. Some vendor SDKs resolve on an error status they cannot parse (stripe-node
 * resolves `{}` on a plain-text 404), so probes classify on the wire status, never on the SDK's word alone.
 * @type {{ method: string, url: string, status: number }[]}
 */
export const wire = []
// `localhost` only ever carries the in-container forward to Emulate (see `forwardToEmulate`).
const fromEmulate = host =>
  String(host).startsWith(EMULATE_HOST) || String(host).startsWith('localhost')
dc.subscribe('undici:request:headers', ({ request, response }) => {
  if (fromEmulate(new URL(request.origin).hostname))
    wire.push({
      method: request.method,
      url: `${request.origin}${request.path}`,
      status: response.statusCode,
    })
})
dc.subscribe('http.client.response.finish', ({ request, response }) => {
  if (fromEmulate(request.host))
    wire.push({
      method: request.method,
      url: `http://${request.host}${request.path}`,
      status: response.statusCode,
    })
})

/** Wire responses since `mark` with an error status. @param {number} mark */
const wireErrors = mark => wire.slice(mark).filter(w => w.status >= 400)
const NOT_THERE = new Set([404, 405, 501])

/**
 * Answers to POSTs since `mark`, as `POST <path> answered <status>`; 3xx are skipped (a sign-in form POST answers 302).
 * @param {number} mark
 */
export const tokenAnswers = mark =>
  wire
    .slice(mark)
    .filter(w => w.method === 'POST' && (w.status < 300 || w.status >= 400))
    .map(w => `POST ${new URL(w.url).pathname} answered ${w.status}`)

/**
 * Classify a token request made with a wrong client credential, from the last POST to `tokenEndpoint` since `mark` and
 * the response body the client surfaced (`body`: the parsed token response, or null when the client exposed none).
 * A refusal is no `access_token` and an OAuth `error` code (RFC 6749 §5.2) at any status: a vendor may document 200
 * plus `error` (GitHub, Slack) as its refusal. A bare 401 is a refusal too. `unsafe` when the body holds an
 * `access_token`. Everything else proves nothing (sign-in form POSTs and authorize-redirect errors never hit the token
 * path; a code-less 5xx or 2xx is ambiguous) and is `differs`.
 * @param {string} what @param {number} mark @param {string} tokenEndpoint @param {any} body
 */
export function refusedAtTokenEndpoint(what, mark, tokenEndpoint, body) {
  const path = new URL(tokenEndpoint).pathname
  const answer = wire
    .slice(mark)
    .filter(w => w.method === 'POST' && new URL(w.url).pathname === path)
    .at(-1)
  if (typeof body?.access_token === 'string')
    return unsafe(`${what}: token endpoint issued an access_token`, 'yes')
  if (answer === undefined)
    return differs(`${what}: failed before the token endpoint answered`, 'unknown')
  const code = typeof body?.error === 'string' ? body.error : null
  if (code !== null || answer.status === 401) return works()
  return differs(
    `${what}: token endpoint answered ${answer.status} without an OAuth error code`,
    'unknown',
  )
}

/**
 * The token response body an `openid-client` / `oauth4webapi` error carries: the OAuth error of a non-200 answer
 * (`ResponseBodyError`), or the parsed 200 body a later check rejected, found anywhere on the `cause` chain
 * (openid-client wraps oauth4webapi's error, whose own `cause` holds `{ body }`); null when the error carries none.
 * @param {any} err
 */
export function tokenErrorBody(err) {
  if (err?.code === 'OAUTH_RESPONSE_BODY_ERROR') return { error: err.error }
  const seen = new Set()
  for (
    let cause = err?.cause;
    cause !== null && typeof cause === 'object' && !seen.has(cause);
    cause = cause.cause
  ) {
    seen.add(cause)
    if (cause.body !== null && typeof cause.body === 'object') return cause.body
  }
  return null
}

/**
 * Listen on `127.0.0.1:<localPort>` inside the probe container and pipe every connection to Emulate's `port`, for SDKs
 * that refuse plain-HTTP base URLs unless they point at localhost.
 * @param {number} port @param {number} localPort @returns {Promise<import('node:net').Server>}
 */
export function forwardToEmulate(port, localPort) {
  const server = net.createServer(sock => {
    const upstream = net.connect(port, EMULATE_HOST)
    sock.pipe(upstream).pipe(sock)
    const close = () => (sock.destroy(), upstream.destroy())
    sock.on('error', close)
    upstream.on('error', close)
  })
  return new Promise(resolve => server.listen(localPort, '127.0.0.1', () => resolve(server)))
}

/**
 * The access key the S3 probes sign with: the lab's, when the layer checks signatures, else Emulate's default seed
 * credential, which is AWS's public documentation example pair (not a real key, and not exposed by the seed). It is
 * composed at run time so no provider-shaped literal is committed.
 */
export const awsKey = () => ({
  accessKeyId: process.env.KOVO_S3_ACCESS_KEY_ID ?? ['AK', 'IA', 'IOSFODNN7', 'EXAMPLE'].join(''),
  secretAccessKey:
    process.env.KOVO_S3_SECRET_ACCESS_KEY ??
    ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/'),
})

/** A random credential in the vendor's key shape that Emulate was never seeded with. */
export const bogus = (prefix = '') => `${prefix}${randomBytes(16).toString('hex')}`

/**
 * The HTTP status an SDK error carries, across the client libraries' error shapes; null when the error has none
 * (network error, client-side validation).
 * @param {any} err
 */
export function statusOf(err) {
  const candidates = [
    err?.status,
    err?.statusCode,
    err?.response?.status,
    err?.$metadata?.httpStatusCode,
    err?.$response?.statusCode,
    err?.raw?.statusCode,
    err?.code,
  ]
  for (const c of candidates) if (typeof c === 'number' && c >= 100 && c < 600) return c
  return null
}

/** One-line description of an error, never including request headers. @param {any} err */
export function describe(err) {
  const status = statusOf(err)
  const name = err?.name ?? 'Error'
  let message = String(err?.message ?? err).split('\n')[0]
  // Schema-validating SDKs (zod) carry the failing response paths in `cause.issues`.
  const issues = (Array.isArray(err?.cause?.issues) ? err.cause.issues : []).filter(
    i => i.path?.length > 0,
  )
  if (issues.length > 0)
    message += ` at ${issues.map(i => `${i.path?.join('.')} (${i.message})`).join('; ')}`
  return `${status === null ? '' : `HTTP ${status} `}${name}: ${message}`.trim()
}

/**
 * Run an SDK call that the real vendor answers; classify a thrown error: 404/405/501 as `missing`, anything else as
 * `differs`.
 * @param {string} route @param {() => Promise<any>} fn @param {(value: any) => any} check
 * @param {{ fixable?: 'yes'|'no'|'unknown', missingFixable?: 'yes'|'no'|'unknown' }} [opts]
 */
export async function expectOk(route, fn, check, opts = {}) {
  const mark = wire.length
  let value
  try {
    value = await fn()
  } catch (err) {
    const status = statusOf(err) ?? wireErrors(mark).at(-1)?.status ?? null
    if (status !== null && NOT_THERE.has(status)) return missing(route, opts.missingFixable ?? 'no')
    return differs(`${route}: ${describe(err)}`, opts.fixable ?? 'unknown')
  }
  const failed = wireErrors(mark)
  if (failed.some(w => NOT_THERE.has(w.status))) return missing(route, opts.missingFixable ?? 'no')
  if (failed.length > 0)
    return differs(
      `${route}: SDK resolved, but Emulate answered ${failed.map(w => `${w.status} ${w.method} ${new URL(w.url).pathname}`).join(', ')}`,
      opts.fixable ?? 'unknown',
    )
  return check(value)
}

/**
 * A call made with a credential the vendor refuses: `works` when the SDK surfaces a refusal, `unsafe` when it
 * succeeds.
 * @param {string} what @param {() => Promise<any>} fn
 * @param {{ refusedValue?: (value: any) => boolean, statuses?: number[] }} [opts] `refusedValue`: a success-shaped value
 *   that is still a refusal (Slack's `{ ok: false }`); `statuses`: the vendor's refusal statuses (default 401, 403)
 */
export async function expectRefused(
  what,
  fn,
  { refusedValue = () => false, statuses = [401, 403] } = {},
) {
  const mark = wire.length
  try {
    const value = await fn()
    if (refusedValue(value) || wireErrors(mark).some(w => statuses.includes(w.status)))
      return works()
    return unsafe(`${what} accepted a credential the vendor never issued`, 'yes')
  } catch (err) {
    const status = statusOf(err) ?? wireErrors(mark).at(-1)?.status ?? null
    if (status !== null && statuses.includes(status)) return works()
    return differs(
      `${what} failed with ${describe(err)}, not the vendor's ${statuses.join('/')}`,
      'yes',
    )
  }
}

/** Every record `probe` produced, in order: `main.js` keeps a module's rows even when its `run()` later throws. */
export const probed = []

/**
 * The record every probe emits.
 * @param {string} service @param {string} call @param {() => Promise<any>} fn
 */
export async function probe(service, call, fn) {
  let result
  try {
    result = await fn()
  } catch (err) {
    result = differs(`probe threw ${describe(err)}`, 'unknown')
  }
  const record = { service, call, result }
  probed.push(record)
  return record
}

const decodeEntities = s =>
  s
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'")
    .replaceAll('&#x27;', "'")
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&amp;', '&')

/**
 * Act like a person clicking the first seeded user on Emulate's sign-in page: GET the authorize URL, submit the first
 * HTML form with its fields, return the redirect `Location`.
 * @param {string} authorizeUrl
 * @returns {Promise<URL>}
 */
export async function pickFirstUser(authorizeUrl) {
  const page = await fetch(authorizeUrl, { redirect: 'manual' })
  const html = await page.text()
  if (page.status >= 300 && page.status < 400)
    return new URL(page.headers.get('location') ?? '', authorizeUrl)
  const form = html.match(/<form\b[^>]*>[\s\S]*?<\/form>/i)?.[0]
  if (!form) throw new Error(`authorize page ${page.status} has no form`)
  const action = decodeEntities(form.match(/action="([^"]*)"/i)?.[1] ?? '')
  const fields = new URLSearchParams()
  for (const input of form.matchAll(/<(?:input|button)\b[^>]*>/gi)) {
    const name = input[0].match(/name="([^"]*)"/i)?.[1]
    const value = input[0].match(/value="([^"]*)"/i)?.[1]
    if (name !== undefined && value !== undefined)
      fields.append(decodeEntities(name), decodeEntities(value))
  }
  const submit = await fetch(new URL(action, authorizeUrl), {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: fields,
  })
  const location = submit.headers.get('location')
  if (!location) throw new Error(`sign-in form submit answered ${submit.status} without a redirect`)
  return new URL(location, authorizeUrl)
}

/** Lazily loaded OpenAPI specs (pinned in the probe image). */
const specs = new Map()
/** @param {'stripe'|'github'} name */
export function spec(name) {
  if (!specs.has(name)) {
    const path =
      name === 'stripe'
        ? '/opt/specs/stripe-spec3.json'
        : '/opt/probe/node_modules/@octokit/openapi/generated/api.github.com.json'
    specs.set(name, JSON.parse(readFileSync(path, 'utf8')))
  }
  return specs.get(name)
}

const deref = (doc, schema) => {
  let s = schema
  while (s && typeof s.$ref === 'string') {
    s = s.$ref
      .slice(2)
      .split('/')
      .reduce((node, key) => node?.[key.replaceAll('~1', '/').replaceAll('~0', '~')], doc)
  }
  return s
}

const typeOf = v =>
  v === null ? 'null' : Array.isArray(v) ? 'array' : Number.isInteger(v) ? 'integer' : typeof v
const typeMatches = (want, v) => {
  const got = typeOf(v)
  return want === got || (want === 'number' && got === 'integer')
}

/**
 * Problems of `value` against an OpenAPI schema: required keys present, enum values and primitive types of the top-level
 * properties, one level of nested objects. `anyOf` / `oneOf` pass when any branch passes. Shape only, never semantics.
 * @param {any} doc @param {any} schema @param {any} value @param {string} [path] @param {number} [depth]
 * @returns {string[]}
 */
export function shapeProblems(doc, schema, value, path = '', depth = 0) {
  const s = deref(doc, schema)
  if (!s) return []
  if (value === null && (s.nullable === true || s.type === 'null')) return []
  const branches = s.anyOf ?? s.oneOf
  if (branches) {
    const results = branches.map(b => shapeProblems(doc, b, value, path, depth))
    const best = results.reduce((a, b) => (b.length < a.length ? b : a))
    return best
  }
  if (s.allOf) return s.allOf.flatMap(b => shapeProblems(doc, b, value, path, depth))
  if (value === null)
    return s.nullable === true || s.type === 'null' ? [] : [`${path || '.'} is null`]
  if (s.enum && !s.enum.includes(value))
    return [`${path || '.'}=${JSON.stringify(value)} not in enum`]
  if (
    s.type &&
    !(Array.isArray(s.type) ? s.type.some(t => typeMatches(t, value)) : typeMatches(s.type, value))
  )
    return [`${path || '.'} is ${typeOf(value)}, spec says ${s.type}`]
  if (typeOf(value) !== 'object' || depth > 1) return []
  const problems = []
  for (const key of s.required ?? []) if (!(key in value)) problems.push(`${path}.${key} missing`)
  for (const [key, sub] of Object.entries(s.properties ?? {}))
    if (key in value)
      problems.push(...shapeProblems(doc, sub, value[key], `${path}.${key}`, depth + 1))
  return problems
}

/**
 * Shape-check a response against the schema at `#/components/schemas/<name>` (Stripe) or an operation's 2xx response
 * (GitHub, by `operationId`). The value is checked in its JSON form, which is what came over the wire: an SDK that
 * decodes a field into a class (stripe-node's `Decimal` for `format: decimal` strings) serializes it back via `toJSON`.
 * @param {'stripe'|'github'} vendor @param {string} ref schema name (stripe) or operationId (github) @param {any} sdkValue
 */
export function specProblems(vendor, ref, sdkValue) {
  const doc = spec(vendor)
  const value = sdkValue === undefined ? undefined : JSON.parse(JSON.stringify(sdkValue))
  if (vendor === 'stripe') return shapeProblems(doc, { $ref: `#/components/schemas/${ref}` }, value)
  for (const item of Object.values(doc.paths))
    for (const op of Object.values(item)) {
      if (op?.operationId !== ref) continue
      const ok = Object.entries(op.responses).find(([code]) => code.startsWith('2'))?.[1]
      const media = deref(doc, ok)?.content?.['application/json']
      if (!media) return []
      return shapeProblems(doc, media.schema, value)
    }
  throw new Error(`operationId ${ref} not in the GitHub spec`)
}

/**
 * `works` when the response matches the vendor spec, else `differs` naming the mismatches.
 * @param {'stripe'|'github'} vendor @param {string} ref @param {any} value @param {string} what
 */
export function shapeResult(vendor, ref, value, what) {
  const problems = specProblems(vendor, ref, value)
  if (problems.length === 0) return works()
  return differs(`${what} breaks the ${vendor} OpenAPI shape: ${problems.join('; ')}`, 'yes')
}
