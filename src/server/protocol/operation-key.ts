/**
 * C8-S4 Canonical operation identity for dedup / fingerprint / trace-proof control + race matching.
 *
 * `CanonicalOperationKey` is the ONE authoritative serialized identity of a logical operation:
 *
 *   rest         `METHOD /path`                            (byte-identical to the legacy `${method} ${path}` keys)
 *   graphql      `POST /graphql#gql:mutation:deleteUser`
 *   next-action  `POST /settings#next-action:<actionId>`
 *   jsonrpc      `POST /rpc#jsonrpc:<method>`
 *   trpc / ws    `METHOD /path#trpc:<proc>` / `WS /ws#msg:<type>` when the route template carries the suffix
 *   socketio     `socketio:EVENT /socket.io#ns:/admin|event:<name>` (`|` joins intra-opId segments, never `#`)
 *   oversized    `POST /path#oversized_body` (JSON body over the parse bound; never a silent REST key)
 *
 * The protocol opId (`#gql:` / `#trpc:` / `#next-action:` / `#jsonrpc:` / `#msg:` / `#ns:` / `#engineio:` / `#batch:ns:`)
 * is part of the identity, so multiplexed transports never collapse distinct operations into one fingerprint, dedup
 * bucket, control target, or race group. Plain REST keys never carry a suffix, so persisted REST fingerprints do not
 * churn. Serialization is delegated to the shared `serializeOperationKey`, so `mintOperationKey(decoded) ===
 * decoded.operationKey` holds for every transport.
 *
 * Pure leaf: type-only Operation IR imports plus the zero-import serializer leaf, so the dedup leaf
 * (`finding-fingerprint.ts`) can consume it without import cycles. Raw `${method} ${path}` identity keys
 * in dedup / fingerprint / trace-proof code are banned by `scripts/check-operation-identity.ts`.
 */
import type { OperationKey as WireOperationKey, OperationProtocol } from '../core/ports/surface-types.ts'
import type { DecodedRequest, OperationKey } from './operation-ir.ts'
import { operationKeySuffixOf, serializeOperationKey, type CanonicalOperationKey } from './operation-key-serializer.ts'

export type { CanonicalOperationKey }

// Protocol opId shapes carried as a `#<opId>` route suffix (Operation IR opIds; REST `METHOD path` opIds never match).
// Socket.IO: `ns:<ns>|<kind>[:<event>]` (namespaces exclude `|` and `,`), `engineio:<op>[,+overflow]`, `batch:ns:...`.
const PROTOCOL_OP_ID_RE = /^(?:(?:gql|trpc|next-action|jsonrpc|msg):[^\s#?]+|oversized_body(?::[0-9a-f]{64})?)$/
const SOCKETIO_PROTOCOL_OP_ID_RE =
  /^(?:ns:\/[^\s#?|,]*\|[^\s#?|,]+|engineio:[a-z]+(?:,\+overflow)?|batch:ns:\/[^\s#?]+)$/
const isProtocolOpId = (s: string): boolean => PROTOCOL_OP_ID_RE.test(s) || SOCKETIO_PROTOCOL_OP_ID_RE.test(s)
/** One `#<opId>` candidate segment (up to the next `#`, `?`, or whitespace). */
const OP_ID_SEGMENT_RE = /^[^\s#?]*/
/** Socket.IO opId families: their canonical key carries the `socketio:` transport prefix. */
const SOCKETIO_OP_ID_RE = /^(?:ns|engineio|batch):/

/** Raw parts: a method, an endpoint/route template (may carry a `#<opId>` suffix), and/or an explicit protocol opId. */
export interface OperationKeyParts {
  readonly method?: string | null
  readonly endpoint?: string | null
  readonly opId?: string | null
}

/** Anything a key can be minted from: raw parts, a decoded Operation IR request, or its {@link OperationKey}. */
export type OperationKeySource = OperationKeyParts | Pick<DecodedRequest, 'key'> | OperationKey

export interface MintOperationKeyOptions {
  /** Path normalizer applied to the suffix-free endpoint (default: verbatim, `'/'` when empty). */
  readonly normalizePath?: (path: string) => string
  /** Token used when no method is known (default `'*'`, matching the legacy composite dedup keys). */
  readonly anyMethod?: string
}

/** The protocol opId when `opId` is multiplexed-protocol shaped (`gql:…`, `next-action:…`), else `''` (REST opIds). */
export function protocolOpIdOf(opId: string | null | undefined): string {
  const trimmed = typeof opId === 'string' ? opId.trim() : ''
  return isProtocolOpId(trimmed) ? trimmed : ''
}

/**
 * Split a route template into its path and protocol opId suffix. Only recognized protocol suffixes are kept; any
 * other `#fragment` is dropped (browser fragments never reach the server, and REST keys must stay byte-identical).
 */
export function splitOperationSuffix(endpoint: string | null | undefined): { path: string; opId: string } {
  const raw = typeof endpoint === 'string' ? endpoint : ''
  const hIdx = raw.indexOf('#')
  for (let i = hIdx; i >= 0; i = raw.indexOf('#', i + 1)) {
    const opId = OP_ID_SEGMENT_RE.exec(raw.slice(i + 1))?.[0] ?? ''
    if (isProtocolOpId(opId)) return { path: raw.slice(0, i), opId }
  }
  return { path: hIdx >= 0 ? raw.slice(0, hIdx) : raw, opId: '' }
}

/**
 * Attach a decoded protocol opId to a route template as its `#<opId>` suffix, unless the template already carries a
 * suffix, the opId is not protocol shaped (REST), or the path already encodes the operation (tRPC `/api/trpc/<proc>`).
 */
export function withOperationSuffix(endpoint: string, opId: string | null | undefined): string {
  const protocolOpId = protocolOpIdOf(opId)
  const split = splitOperationSuffix(endpoint)
  if (!protocolOpId || split.opId) return endpoint
  if (protocolOpId.startsWith('trpc:')) {
    const procs = protocolOpId.replace(/^trpc:(?:batch:)?/, '').toLowerCase()
    const lastSegment = (split.path.split('?')[0] ?? '').split('/').filter(Boolean).pop() ?? ''
    if (lastSegment.toLowerCase() === procs) return endpoint
  }
  return `${endpoint}#${protocolOpId}`
}

function isOperationKey(source: OperationKeySource): source is OperationKey {
  const s = source as Partial<OperationKey>
  return typeof s.transport === 'string' && typeof s.pathTemplate === 'string' && typeof s.opId === 'string'
}

function keyOf(source: OperationKeySource): OperationKey | null {
  if (isOperationKey(source)) return source
  return 'key' in source && source.key && isOperationKey(source.key) ? source.key : null
}

/**
 * Mint the canonical operation identity. REST: exactly `METHOD path` (legacy byte form). Multiplexed protocols:
 * `METHOD path#<opId>` (Socket.IO `socketio:KIND path#<opId>`); an explicit protocol `opId` wins over a suffix already
 * carried by `endpoint`. A decoded request's opId is taken verbatim, so minting it reproduces `formatOperationKey`
 * (under the identity path normalizer) for every transport.
 */
export function mintOperationKey(source: OperationKeySource, options: MintOperationKeyOptions = {}): CanonicalOperationKey {
  const key = keyOf(source)
  const parts = key ? null : (source as OperationKeyParts)
  const rawMethod = key ? key.method : parts?.method
  const method = (typeof rawMethod === 'string' ? rawMethod.trim().toUpperCase() : '') || options.anyMethod || '*'
  const split = splitOperationSuffix(key ? key.pathTemplate : parts?.endpoint)
  const opId = (key ? operationKeySuffixOf(key.transport, key.opId) : protocolOpIdOf(parts?.opId)) || split.opId
  const path = options.normalizePath ? options.normalizePath(split.path) : (split.path || '/')
  return serializeOperationKey(method, path, opId, key ? key.transport === 'socketio' : SOCKETIO_OP_ID_RE.test(opId))
}

// ---- wire-template identity (framework-agnostic; sole mint site of the ports `OperationKey` brand) -------------

/**
 * Multiplexed-operation opId prefix -> protocol: the canonical prefixes above plus the route-IR static Server Action
 * symbol (`#action:<export>`) and the long-form GraphQL prefix (`#graphql:<op>`).
 */
export const MULTIPLEXED_OP_ID_PROTOCOLS: ReadonlyMap<string, OperationProtocol> = new Map([
  ['next-action', 'next-action'],
  ['action', 'next-action'],
  ['gql', 'graphql'],
  ['graphql', 'graphql'],
  ['trpc', 'trpc'],
  ['jsonrpc', 'jsonrpc'],
])

/** `<prefix>:<id>` when `candidate` is one whitespace-free opId whose prefix is a known multiplexed protocol. */
const multiplexedOpId = (candidate: string): string => {
  const colon = candidate.indexOf(':')
  const ok = colon > 0 && colon < candidate.length - 1 && !/\s/.test(candidate)
  return ok && MULTIPLEXED_OP_ID_PROTOCOLS.has(candidate.slice(0, colon)) ? candidate : ''
}

/** A bare multiplexed opId, else the first `#<prefix>:<id>` fragment (up to the next `#` / `?`) of a key / template. */
function multiplexedFragmentOpId(s: string): string {
  const bare = s.includes('#') ? '' : multiplexedOpId(s.trim())
  if (bare) return bare
  for (const fragment of s.split('#').slice(1)) {
    const id = multiplexedOpId(fragment.split('?', 1)[0] ?? '')
    if (id) return id
  }
  return ''
}

/**
 * The protocol opId (`next-action:<id>`, `action:<export>`, `gql:…`) carried by an operation, read from the explicit
 * `opId` first (full `METHOD /path#<opId>` key or a bare opId), then the template's `#<opId>` suffix; `''` for REST.
 * Canonical opIds ({@link protocolOpIdOf}) win; a non-canonical multiplexed prefix is the fallback.
 */
export function operationProtocolOpId(pathTemplate: string, opId?: string): string {
  for (const s of [opId ?? '', pathTemplate]) {
    const id = splitOperationSuffix(s).opId || protocolOpIdOf(s) || multiplexedFragmentOpId(s)
    if (id) return id
  }
  return ''
}

/** Non-blank `METHOD` token, one space, then the (possibly `#<opId>`-suffixed) path on a single line. */
const WIRE_OPERATION_KEY_RE = /^\S+ [^\r\n]*$/

/**
 * Identity of a runtime wire template for de-duplication: `METHOD path` plus its protocol opId, so distinct
 * multiplexed operations on one URL (Server Actions, GraphQL / tRPC / JSON-RPC ops) never collapse into one row,
 * while REST rows keep their `METHOD path` identity (equal across catalog / vault / seed / browser-wiretap producers).
 * Fail-closed: a malformed key throws instead of being branded.
 */
export function wireTemplateIdentity(t: {
  readonly method: string
  readonly pathTemplate: string
  readonly opId?: string
}): WireOperationKey {
  const opId = operationProtocolOpId(t.pathTemplate, t.opId)
  const path = splitOperationSuffix(t.pathTemplate).path
  const raw = `${t.method.toUpperCase()} ${path}${opId ? `#${opId}` : ''}`
  if (!WIRE_OPERATION_KEY_RE.test(raw)) throw new TypeError('malformed operation key')
  return raw as WireOperationKey
}
