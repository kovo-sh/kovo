/**
 * Operation IR request view + argument metadata (split from `operation-ir.ts`): the normalized
 * {@link ProtocolRequestView} every codec decodes, and the fail-closed argument walks the confirmation kernel reads
 * (`decodeRequestArgsMeta`, `extractSelectorValues`, `canonicalArgShape`, `graphqlCollectionSelectionMatches`).
 * Every walk bound fails closed (`null` / `false`), never a silently truncated prefix.
 * Pure, synchronous, zero I/O — importable by the confirmation kernel; `operation-ir.ts` is the public surface.
 */
import { parseWireJsonText } from '../core/json/wire-json.ts'
import { normalizePathTemplate } from '../core/url/path-shape.ts'
import { inspectGraphqlRequestView, parseGraphqlOperationSelection } from './codecs/graphql.ts'
import {
  decodeFormFields,
  decodeMultipartEnvelope,
  hasMediaType,
  headerCI,
  isOversizedJsonText,
  isRecord,
  MAX_JSON_PARSE_CHARS,
  multipartJsonField,
  parseJsonLoose,
  setArg,
} from './codecs/rest.ts'
import { jsonRpcArgsDecodable, wsJsonRpcArgsDecodable } from './codecs/jsonrpc-ws.ts'
import { nextActionArgsDecodable } from './codecs/next-action.ts'
import { isSocketIoDecodeFailure, isSocketIoOverflow } from './codecs/socketio.ts'
import type {
  DecodedRequest,
  ProtocolRequestInput,
  ProtocolRequestView,
} from './operation-types.ts'

const hasOwn = Object.prototype.hasOwnProperty
const ABSOLUTE_URL_PREFIX_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i

function normalizeOrigin(origin: string | undefined): string {
  let o = (origin ?? '').trim().toLowerCase()
  while (o.length > 1 && o.endsWith('/')) o = o.slice(0, -1)
  return o
}

/** Lowercased header bag; case-variant duplicates with differing values are comma-joined (RFC 9110), never last-wins. */
export function lowerHeaders(
  headers: Readonly<Record<string, string>> | undefined,
): Record<string, string> {
  // A null-prototype accumulator: a wire header named `__proto__` / `constructor` stays an own key and never reads
  // as an inherited prior value; the spread copies it (CreateDataProperty) onto a plain record.
  const out: Record<string, string> = Object.create(null)
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (typeof v !== 'string') continue
    const lk = k.trim().toLowerCase(),
      prev = hasOwn.call(out, lk) ? out[lk] : undefined
    setArg(out, lk, prev === undefined || prev.trim() === v.trim() ? v : `${prev}, ${v}`)
  }
  return { ...out }
}

export function toRequestView(req: ProtocolRequestInput): ProtocolRequestView {
  const hasTarget = typeof req.path === 'string'
  const rawPath = (hasTarget ? req.path : '/').replace(ABSOLUTE_URL_PREFIX_RE, '') || '/'
  const qIdx = rawPath.indexOf('?'),
    query = new Map<string, string>()
  // c60-7b04425a97: a body-carrying request with no recorded target has an unseen URL query plane (a `?query=` /
  // `?extensions=` carrier may ride beside the body), so its query plane has no single reading: fail closed like a
  // repeated query key instead of reading the target as a bare `/`.
  let dup = !hasTarget && req.body !== undefined && req.body !== null && req.body !== ''
  const conflicting = new Set<string>()
  // Every copy of each key in wire order: a codec judges each copy (first-wins servers run an earlier one).
  const copies = new Map<string, string[]>()
  const add = (k: string, v: string) => {
    if (query.has(k) && query.get(k) !== v) conflicting.add(k)
    const prior = copies.get(k)
    if (prior) prior.push(v)
    else copies.set(k, [v])
    query.set(k, v)
  }
  if (qIdx >= 0) {
    for (const [k, v] of new URLSearchParams(rawPath.slice(qIdx + 1).split('#')[0])) {
      if (query.has(k)) dup = true
      add(k, v)
    }
  }
  for (const [k, v] of Object.entries(req.query ?? {})) {
    if (typeof v !== 'string') continue
    if (query.has(k) && query.get(k) !== v) dup = true
    add(k, v)
  }
  const bodyText = typeof req.body === 'string' ? req.body : undefined
  const bodyJson =
    req.body !== undefined && req.body !== null && typeof req.body !== 'string'
      ? req.body
      : parseJsonLoose(bodyText)
  return {
    origin: normalizeOrigin(req.origin),
    method: (req.method ?? 'GET').trim().toUpperCase() || 'GET',
    pathTemplate: normalizePathTemplate(rawPath),
    query: Object.fromEntries(query),
    headers: lowerHeaders(req.headers),
    ...(dup ? { hasDuplicateQueryKey: true } : {}),
    ...(conflicting.size > 0
      ? {
          conflictingQueryCopies: Object.fromEntries(
            [...conflicting].sort().map(k => [k, copies.get(k) ?? []] as const),
          ),
        }
      : {}),
    ...(bodyJson === undefined && isOversizedJsonText(bodyText) ? { oversizedBody: true } : {}),
    ...(bodyText !== undefined ? { bodyText } : {}),
    ...(bodyJson !== undefined ? { bodyJson } : {}),
  }
}

const GQL_ENV_ALLOWED: ReadonlySet<string> = new Set([
  'query',
  'operationName',
  'variables',
  'extensions',
])
/** The only query keys a tRPC request carries (`input`, `batch`): shared by the args walk and the custom-mount response fold. */
export const TRPC_QUERY_ALLOWED: ReadonlySet<string> = new Set(['input', 'batch'])
const GQL_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const BAD_PERCENT_RE = /%(?![0-9a-fA-F]{2})/
const MAX_IR_ARG_DEPTH = 6 // kovo-cap: physical:IR_ARG_WALK_DOS_GUARD
const MAX_IR_ARG_LEAVES = 256 // kovo-cap: physical:IR_ARG_WALK_DOS_GUARD
const MAX_IR_ARG_ARRAY_ITEMS = 64 // kovo-cap: physical:IR_ARG_WALK_DOS_GUARD
const MAX_IR_BATCH_OPS = 32 // kovo-cap: physical:IR_ARG_WALK_DOS_GUARD
const isActionKey = (k: string): boolean => k.trim().toLowerCase().startsWith('$action_id_')

export function graphqlCollectionSelectionMatches(
  vReq: ProtocolRequestInput,
  aReq: ProtocolRequestInput,
): boolean {
  const vv = toRequestView(vReq),
    av = toRequestView(aReq)
  const vs = inspectGraphqlRequestView(vv),
    as = inspectGraphqlRequestView(av),
    ve = rawGqlEnvs(vv),
    ae = rawGqlEnvs(av)
  if (
    !vs?.length ||
    !as ||
    !ve ||
    !ae ||
    vs.length !== as.length ||
    ve.length !== vs.length ||
    ae.length !== as.length
  )
    return false
  if (vs.some(s => s.truncated) || as.some(s => s.truncated)) return false
  const strOf = (x: unknown, k: string): string | undefined =>
    isRecord(x) && typeof x[k] === 'string' ? (x[k] as string) : undefined
  for (let i = 0; i < vs.length; i += 1) {
    const v = vs[i]!,
      a = as[i]!,
      vq = strOf(ve[i], 'query'),
      aq = strOf(ae[i], 'query')
    if (vq === undefined || aq === undefined) {
      if (vq !== aq || !v.persistedHash || v.persistedHash !== a.persistedHash) return false
      continue
    }
    const vp = parseGraphqlOperationSelection(vq, strOf(ve[i], 'operationName'))
    const ap = parseGraphqlOperationSelection(aq, strOf(ae[i], 'operationName'))
    if (!vp?.hasDirectId || !ap?.hasDirectId || vp.sig !== ap.sig) return false
  }
  return true
}
function rawGqlEnvs(v: ProtocolRequestView): unknown[] | null {
  if (v.hasDuplicateQueryKey) return null
  const qk = Object.keys(v.query)
  if (qk.some(k => !GQL_ENV_ALLOWED.has(k))) return null
  const hasB =
    v.bodyJson !== undefined || Boolean(typeof v.bodyText === 'string' && v.bodyText.trim())
  const qEnv = () =>
    typeof v.query.query === 'string' || typeof v.query.extensions === 'string' ? [v.query] : []
  if (v.method === 'GET') return hasB ? null : qEnv()
  if (
    hasMediaType(v.headers, 'application/graphql') &&
    typeof v.bodyText === 'string' &&
    v.bodyText.trim()
  ) {
    return hasOwn.call(v.query, 'query') ? null : [{ ...v.query, query: v.bodyText }]
  }
  if (!hasB) return qEnv()
  const body = v.bodyJson ?? multipartJsonField(v, 'operations') // multipart `operations`
  return qk.length
    ? null
    : Array.isArray(body)
      ? body.length > MAX_IR_BATCH_OPS
        ? null
        : body
      : isRecord(body)
        ? [body]
        : null
}
/** Whether JSON wire text repeats an object key (lossless lexer); malformed text is left to the caller's own decode. */
const repeatsWireJsonKey = (text: string): boolean =>
  parseWireJsonText(text).kind === 'duplicate_key'
/**
 * A REST `multipart/form-data` body decodes to the args `decodeRestRequest` reads only when its envelope is framed by the
 * header-declared boundary, within the parse bound, and carries >= 1 part, every one named, none repeated in the body or
 * shadowing a query arg (two readings, like a repeated form key). Anything else fails closed.
 */
function multipartArgsDecodable(v: ProtocolRequestView): boolean {
  const body = v.bodyText
  if (typeof body !== 'string' || body.length > MAX_JSON_PARSE_CHARS) return false
  const env = decodeMultipartEnvelope(headerCI(v.headers, 'content-type'), body)
  if (env?.boundarySource !== 'header' || env.parts.length === 0) return false
  const named = env.parts.flatMap(p => (p.name === null ? [] : [[p.name, p.rawBody]]))
  return named.length === env.parts.length && !decodeFormFields(named, v.query).dup
}
export function decodeRequestArgsMeta(
  req: ProtocolRequestInput,
  decoded: DecodedRequest,
): { readonly args: Readonly<Record<string, unknown>>; readonly decodeSucceeded: boolean } {
  const v = toRequestView(req),
    raw = typeof req.body === 'string' ? req.body.trim() : ''
  const hasB = req.body != null && (typeof req.body !== 'string' || raw.length > 0),
    out: Record<string, unknown> = { ...decoded.args }
  const ret = (ok: boolean) => ({ args: Object.freeze(out), decodeSucceeded: ok })
  // A JSON body repeating an object key has two readings (first-wins / last-wins), like a repeated form or query key.
  if (
    v.hasDuplicateQueryKey ||
    (hasB && typeof req.body === 'string' && repeatsWireJsonKey(req.body)) ||
    BAD_PERCENT_RE.test(typeof req.path === 'string' ? req.path : '') ||
    (hasB && headerCI(v.headers, 'content-encoding').length > 0)
  )
    return ret(false)
  if (decoded.transport === 'rest') {
    // A JSON body key shadowing a query arg decodes to both readings (`[query, body]`, `decodeRestRequest`): every value
    // stays on the selector plane, and the kernel address surface refuses the collision with its own `duplicate_key` gap.
    if (!hasB || isRecord(v.bodyJson)) return ret(true)
    if (
      typeof req.body === 'string' &&
      hasMediaType(v.headers, 'application/x-www-form-urlencoded')
    ) {
      // A form key repeated in the body (or shadowing a query arg) is ambiguous: flag it instead of picking one value.
      if (decodeFormFields(raw, v.query).dup) return ret(false)
      const s = raw.split('&').filter(Boolean)
      return ret(s.length > 0 && s.every(x => x.includes('=') && !BAD_PERCENT_RE.test(x)))
    }
    if (typeof req.body === 'string' && hasMediaType(v.headers, 'multipart/form-data'))
      return ret(multipartArgsDecodable(v))
    return ret(false)
  }
  if (decoded.transport === 'graphql') {
    const slots = inspectGraphqlRequestView(v),
      envs = rawGqlEnvs(v)
    if (!slots?.length || !envs || slots.some(s => s.truncated) || envs.length !== slots.length)
      return ret(false)
    for (let i = 0; i < envs.length; i += 1) {
      const env = envs[i]
      if (!isRecord(env) || Object.keys(env).some(k => !GQL_ENV_ALLOWED.has(k))) return ret(false)
      let pv: Record<string, unknown> = {}
      if (env.variables != null && env.variables !== '') {
        const p = isRecord(env.variables)
          ? env.variables
          : typeof env.variables === 'string' && !repeatsWireJsonKey(env.variables)
            ? parseJsonLoose(env.variables)
            : undefined
        if (!isRecord(p) || Object.keys(p).some(k => !GQL_VAR_NAME_RE.test(k))) return ret(false)
        pv = p
      }
      if (typeof env.query === 'string') {
        const sel = parseGraphqlOperationSelection(
          env.query,
          typeof env.operationName === 'string' ? env.operationName : undefined,
          pv,
        )
        if (!sel) return ret(false)
        const pfx = decoded.isBatch ? `${i}.` : ''
        for (const [k, val] of Object.entries(sel.inlineArgs)) setArg(out, `${pfx}${k}`, val)
      }
    }
    return ret(true)
  }
  if (decoded.transport === 'trpc') {
    if (Object.keys(v.query).some(k => !TRPC_QUERY_ALLOWED.has(k))) return ret(false)
    const rawN = (v.pathTemplate.split('/').filter(Boolean).pop() ?? '')
      .split(',')
      .map(s => s.trim())
      .filter(Boolean).length
    if (rawN === 0 || rawN > MAX_IR_BATCH_OPS) return ret(false)
    const okBatch = (x: unknown): boolean =>
      isRecord(x) && Object.keys(x).every(k => /^(?:0|[1-9]\d*)$/.test(k) && Number(k) < rawN)
    if (v.method === 'GET') {
      if (hasB) return ret(false)
      if (typeof v.query.input === 'string' && v.query.input.trim()) {
        if (repeatsWireJsonKey(v.query.input)) return ret(false)
        const p = parseJsonLoose(v.query.input)
        if (p === undefined || (decoded.isBatch && !okBatch(p))) return ret(false)
      }
      return ret(true)
    }
    if (hasOwn.call(v.query, 'input')) return ret(false)
    return ret(!hasB || (v.bodyJson !== undefined && (!decoded.isBatch || okBatch(v.bodyJson))))
  }
  if (decoded.transport === 'next-action') return ret(!hasB || nextActionArgsDecodable(v))
  // Packet / call / positional-param overflow keeps only a decoded prefix: never a full (succeeded) argument decode.
  if (decoded.transport === 'socketio')
    return ret(!isSocketIoDecodeFailure(decoded.opId) && !isSocketIoOverflow(decoded.opId))
  if (decoded.transport === 'jsonrpc') {
    if (Object.keys(v.query).length || (hasB && v.bodyJson === undefined)) return ret(false)
    return ret(jsonRpcArgsDecodable(v.bodyJson))
  }
  // WS JSON-RPC call frames (single or in a conversation) fail closed exactly as the same body over HTTP.
  if (decoded.transport === 'ws' && !wsJsonRpcArgsDecodable(v)) return ret(false)
  return ret(decoded.opId !== 'msg:unknown' && (!hasB || isRecord(v.bodyJson)))
}
/**
 * The selector planes of decoded args: every scalar leaf value and every object key (a request may carry a
 * sender-chosen token as a key, e.g. `{ "grants": { "<key>": true } }`). `$ACTION_ID_*` keys and their subtrees are
 * framing. `null` when the decode is ambiguous or any walk bound trips (never a truncated prefix); the leaf bound counts
 * values only, as before (keys are bounded by the decoded body's parse bound).
 */
export function extractSelectorPlanes(
  args: Readonly<Record<string, unknown>>,
  okIn: boolean,
): { readonly values: readonly string[]; readonly keys: readonly string[] } | null {
  if (!okIn) return null
  const values: string[] = [],
    keys: string[] = []
  let ok = true
  const walk = (n: unknown, d: number): void => {
    if (!ok || n == null) return
    if (
      d > MAX_IR_ARG_DEPTH ||
      values.length >= MAX_IR_ARG_LEAVES ||
      typeof n === 'function' ||
      typeof n === 'symbol'
    ) {
      ok = false
      return
    }
    if (typeof n === 'string' || typeof n === 'number' || typeof n === 'boolean') {
      const s = String(n).trim()
      if (s) values.push(s)
      return
    }
    if (Array.isArray(n)) {
      if (n.length > MAX_IR_ARG_ARRAY_ITEMS) {
        ok = false
        return
      }
      for (const it of n) walk(it, d + 1)
      return
    }
    if (typeof n === 'object')
      for (const [k, val] of Object.entries(n as Record<string, unknown>)) {
        if (isActionKey(k)) continue
        if (k.trim()) keys.push(k.trim())
        walk(val, d + 1)
      }
  }
  walk(args, 0)
  return ok ? { values: Object.freeze(values), keys: Object.freeze(keys) } : null
}
export function extractSelectorValues(
  args: Readonly<Record<string, unknown>>,
  okIn: boolean,
): readonly string[] | null {
  return extractSelectorPlanes(args, okIn)?.values ?? null
}
export function canonicalArgShape(args: Readonly<Record<string, unknown>>): string | null {
  let c = 0
  const walk = (v: unknown, d: number): string | null => {
    if (d > MAX_IR_ARG_DEPTH || (c += 1) > MAX_IR_ARG_LEAVES) return null
    if (v == null) return String(v)
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return typeof v
    if (Array.isArray(v)) {
      if (v.length > MAX_IR_ARG_ARRAY_ITEMS) return null
      const sh = new Set<string>()
      for (const it of v) {
        const s = walk(it, d + 1)
        if (s === null) return null
        sh.add(s)
      }
      return `[${[...sh].sort().join(',')}]`
    }
    if (typeof v === 'object') {
      const p: string[] = []
      for (const k of Object.keys(v as Record<string, unknown>).sort()) {
        if (isActionKey(k)) continue
        const x = (v as Record<string, unknown>)[k]
        if (x === undefined) continue
        const s = walk(x, d + 1)
        if (s === null) return null
        p.push(`${JSON.stringify(k)}:${s}`)
      }
      return `{${p.join(',')}}`
    }
    return null
  }
  return walk(args, 0)
}
