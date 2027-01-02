/**
 * Synthetic operation-key wire-target translation (non-kernel, pure).
 *
 * Kovo identifies multiplexed operations with a canonical `#<opId>` suffix on the route template
 * (`POST /graphql#gql:query:viewer`, `POST /page#next-action:<hex id>`, `#trpc:`, `#jsonrpc:`, `#msg:`, `#ns:`, ...; the
 * ONE grammar is `splitOperationSuffix` in `operation-key.ts`). That suffix is an operation IDENTITY, never part of the
 * wire request-target: a URL fragment is never sent, so a request that keeps it silently drops the operation selector
 * (no `Next-Action` header, no GraphQL document) and probes the bare transport.
 *
 * `translateSyntheticWireTarget` is the one shared primitive every wire egress entrypoint runs (option7 `http_send`
 * normalization, the live broker egress, and the verification RPC bridge):
 *   - `#next-action:<id>` -> strip the suffix and inject `Next-Action: <id>` unless the caller set it explicitly;
 *   - `#gql:<opId>` (codec-minted `<kind>:<fields>`, `persisted:<hash>`, `batch:[...]`) -> strip the suffix, optionally re-route to the operation's observed transport mount
 *     (`graphqlMountIndex`, keyed by opId), and fail closed with `SYNTHETIC_OPKEY_NEEDS_GQL_BODY` when a POST carries no
 *     GraphQL document in its URL query or body (the suffix never stands in for one);
 *   - every other canonical opId -> strip the suffix (the transport path / body already selects the operation);
 *   - any other `#fragment` is left untouched so `RequestBroker` admission rejects it fail-closed.
 */
import { parseGraphqlExecutableDocument } from '../core/graphql/lexer.ts'
import { encodeWireMultipart } from '../core/http/multipart-rfc2046.ts'
import { NEXT_ACTION_ID_RE } from '../core/http/next-flight.ts'
import type { RuntimeMultipartPart } from '../core/ports/kovo-scan-runtime-http.ts'
import { inspectGraphqlRequestSlots } from './operation-ir.ts'
import { splitOperationSuffix } from './operation-key.ts'
import { isPlainObj, parseJsonSafe } from './json-path-helpers.ts'

/** Canonical opId family (the `splitOperationSuffix` grammar): the opId text before its first `:`. */
export type SyntheticOpProtocol =
  | 'gql'
  | 'next-action'
  | 'trpc'
  | 'jsonrpc'
  | 'msg'
  | 'ns'
  | 'engineio'
  | 'batch'
  | 'oversized_body'

export interface SyntheticOpSuffix {
  readonly protocol: SyntheticOpProtocol
  /** Operation id after `<protocol>:` (`query:viewer`, a lowercase action id, `user.byId`, ...; `''` when bare). */
  readonly opId: string
}

export type WireTargetErrorCode = 'SYNTHETIC_OPKEY_MALFORMED' | 'SYNTHETIC_OPKEY_NEEDS_GQL_BODY'

export interface WireTargetError {
  readonly ok: false
  readonly errorCode: WireTargetErrorCode
  readonly message: string
  readonly hint: string
}

export type SyntheticFragmentSplit =
  | { readonly ok: true; readonly path: string; readonly suffix: SyntheticOpSuffix | null }
  | WireTargetError

export interface SyntheticWireTargetInput {
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string | null
  /** The structured parts of a multipart body the broker has yet to frame (`undefined`: the request has none). */
  readonly multipartParts: readonly RuntimeMultipartPart[] | undefined
  /** GraphQL opId (`<kind>:<field>` or bare `<field>`) -> observed transport mount (`/metadata`, `/graphql`). */
  readonly graphqlMountIndex?: ReadonlyMap<string, string>
}

export type SyntheticWireTarget =
  | {
      readonly ok: true
      /** Clean wire request-target (no synthetic suffix). */
      readonly path: string
      /** Caller headers plus any protocol header the suffix implies (a fresh object; the input is never mutated). */
      readonly headers: Record<string, string>
      /** The translated suffix, or `null` when the path carried none (unknown fragments stay in `path`). */
      readonly translated: SyntheticOpSuffix | null
    }
  | WireTargetError

/** What may follow a recognized opId: nothing, or a non-standard trailing query (no further fragment). */
const TRAILING_QUERY_RE = /^(?:\?[^#]*)?$/
const SAFE_MOUNT_RE = /^\/(?!\/)[^\s#?]*$/

const malformed = (message: string, hint: string): WireTargetError => ({
  ok: false,
  errorCode: 'SYNTHETIC_OPKEY_MALFORMED',
  message,
  hint,
})

function joinQuery(base: string, trailingQuery: string): string {
  const path = base.length === 0 ? '/' : base
  if (trailingQuery.length <= 1) return path
  return path.includes('?') ? `${path}&${trailingQuery.slice(1)}` : `${path}${trailingQuery}`
}

/**
 * Split a recognized synthetic operation suffix off a wire path. A non-standard query written after the suffix
 * (`/x#trpc:a.b?input=...`) is folded back onto the clean path. Unknown fragments return the path untouched with
 * `suffix: null`; a recognized protocol with a malformed opId fails closed.
 */
export function stripSyntheticOperationFragment(path: string): SyntheticFragmentSplit {
  const hashAt = path.indexOf('#')
  if (hashAt < 0) return { ok: true, path, suffix: null }
  const split = splitOperationSuffix(path)
  const trailing = path.slice(hashAt + 1 + split.opId.length)
  if (!split.opId || split.path.length !== hashAt || !TRAILING_QUERY_RE.test(trailing)) {
    return { ok: true, path, suffix: null }
  }
  const colon = split.opId.indexOf(':')
  // `splitOperationSuffix` admits only canonical opId families, so the prefix is a SyntheticOpProtocol.
  const protocol = (colon < 0 ? split.opId : split.opId.slice(0, colon)) as SyntheticOpProtocol
  const rawOpId = colon < 0 ? '' : split.opId.slice(colon + 1)
  const clean = joinQuery(split.path, trailing)
  if (protocol === 'next-action' && !NEXT_ACTION_ID_RE.test(rawOpId)) {
    return malformed(
      'The #next-action: operation key does not carry a hex Server Action id.',
      `Send POST ${clean} with the Server Action id in the Next-Action header (a hex digest from the page bundle).`,
    )
  }
  const opId = protocol === 'next-action' ? rawOpId.toLowerCase() : rawOpId
  return { ok: true, path: clean, suffix: { protocol, opId } }
}

const hasHeaderCI = (headers: Readonly<Record<string, string>>, lower: string): boolean =>
  Object.keys(headers).some(k => k.toLowerCase() === lower)

/**
 * True when a POST carries a GraphQL document in any carrier the GraphQL codec reads (URL query, form, multipart, JSON or
 * raw body). The URL is also read on its own: a body that holds no document (`{ "variables": {} }`) never hides it.
 */
function hasGraphqlDocument(
  path: string,
  headers: Readonly<Record<string, string>>,
  { body, multipartParts }: SyntheticWireTargetInput,
): boolean {
  return (
    isGraphqlBodyText(body) ||
    inspectGraphqlRequestSlots({ method: 'POST', path, headers, body }) !== null ||
    inspectGraphqlRequestSlots({ method: 'POST', path }) !== null ||
    (multipartParts ?? []).some(partCarriesDocument)
  )
}

const PART_BOUNDARY = '----KovoOperationKeyPart'

/** The codec's reading of one part framed on its own, so a large file part beside the document never hides it. */
function partCarriesDocument(part: RuntimeMultipartPart): boolean {
  const content = part.value ?? Buffer.from(part.contentBase64 ?? '', 'base64').toString('utf8')
  const framed = encodeWireMultipart(
    [{ name: part.name, contentType: part.contentType ?? null, content }],
    PART_BOUNDARY,
  )
  if (framed.kind === 'refused') return false
  const headers = { 'content-type': `multipart/form-data; boundary=${PART_BOUNDARY}` }
  const body = framed.body.toString()
  return inspectGraphqlRequestSlots({ method: 'POST', path: '/', headers, body }) !== null
}

/**
 * Body text that is a GraphQL request whatever its content type says. Looser than the codec on purpose: a JSON `query`
 * string that does not parse as GraphQL is still sendable (a caller may probe the server's own syntax error).
 */
function isGraphqlBodyText(body: string | null | undefined): boolean {
  if (typeof body !== 'string' || body.trim().length === 0) return false
  const parsed = parseJsonSafe(body)
  // Non-JSON bodies count only when they parse as a GraphQL executable document (`application/graphql`).
  if (!parsed.ok) return parseGraphqlExecutableDocument(body, null).ok
  const carries = (v: unknown): boolean =>
    isPlainObj(v) &&
    ((typeof v.query === 'string' && v.query.trim().length > 0) ||
      (isPlainObj(v.extensions) && isPlainObj(v.extensions.persistedQuery)))
  return Array.isArray(parsed.value)
    ? parsed.value.length > 0 && parsed.value.every(carries)
    : carries(parsed.value)
}

function routeGraphqlMount(
  clean: string,
  opId: string,
  index: ReadonlyMap<string, string> | undefined,
): string {
  const field = opId.includes(':') ? opId.slice(opId.indexOf(':') + 1) : opId
  const mount = index?.get(opId) ?? index?.get(field)
  if (!mount || !SAFE_MOUNT_RE.test(mount)) return clean
  const q = clean.indexOf('?')
  return q < 0 ? mount : `${mount}${clean.slice(q)}`
}

/** Pure synthetic operation-key -> wire request-target translation (see the module doc). */
export function translateSyntheticWireTarget(input: SyntheticWireTargetInput): SyntheticWireTarget {
  const headers: Record<string, string> = { ...(input.headers ?? {}) }
  const split = stripSyntheticOperationFragment(input.path)
  if (!split.ok) return split
  const { suffix } = split
  if (!suffix) return { ok: true, path: input.path, headers, translated: null }
  let path = split.path
  if (suffix.protocol === 'next-action') {
    if (!hasHeaderCI(headers, 'next-action')) headers['Next-Action'] = suffix.opId
  } else if (suffix.protocol === 'gql') {
    path = routeGraphqlMount(path, suffix.opId, input.graphqlMountIndex)
    if (input.method.trim().toUpperCase() === 'POST' && !hasGraphqlDocument(path, headers, input)) {
      return {
        ok: false,
        errorCode: 'SYNTHETIC_OPKEY_NEEDS_GQL_BODY',
        message: `POST to the #gql:${suffix.opId} operation key has no GraphQL document in its URL query or body.`,
        hint: `Send POST ${path} with a JSON body { "query": <document selecting ${suffix.opId}>, "variables": {...} }.`,
      }
    }
  }
  return { ok: true, path, headers, translated: suffix }
}

/** Thrown by egress entrypoints that cannot return a structured tool error; the message carries code + hint. */
export class SyntheticWireTargetError extends Error {
  readonly code: WireTargetErrorCode
  readonly hint: string
  constructor(err: WireTargetError) {
    super(`${err.errorCode}: ${err.message} ${err.hint}`)
    this.name = 'SyntheticWireTargetError'
    this.code = err.errorCode
    this.hint = err.hint
  }
}
