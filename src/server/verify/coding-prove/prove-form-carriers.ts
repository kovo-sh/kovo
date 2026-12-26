/**
 * `kovo.http` carriers of realm form / binary values (`layer: verify`): the ONE place a realm `FormData`, `Blob` /
 * `File` or `URLSearchParams` at a request carrier key becomes wire data, read from host-owned snapshots only.
 *   - Handle admission (`HTTP_CARRIER_HANDLES`): a realm `Headers` at `args[i].headers` crosses by reference (its
 *     host-owned header list); a value at `args[i].body` / `.query` / `.form` crosses the membrane by
 *     reference only when a host registry resolves it, or it is a non-plain realm shim the carrier then refuses by name
 *     (trap-free); everything else is a plain own-data copy.
 *   - `{ body: fd }` is the `multipart` carrier and `{ body: blob }` a byte `body` (`realmBodyCarrierOf`).
 *   - An empty file control (what `new FormData(form)` holds for an unfilled `<input type=file>`: an empty, unnamed
 *     `File`) means "no file chosen" and is skipped by every carrier.
 *   - `{ form: fd }`, `{ query: fd }` and `new URLSearchParams(fd)` share one url-encoded projection
 *     (`formUrlencodedPairsOf`): text entries verbatim, any non-empty `File` refused (no url-encoded form).
 *   - A realm `Blob` / `File` at `form` / `query` is refused, never the silent empty body a plain copy would send.
 *   - Any other non-plain realm shim at a carrier key (a realm `URL` / `TextEncoder`), or a host non-plain copy (a
 *     `Date`), is refused as `sandbox_api_misuse` by name, never flattened to its (empty) own data.
 * The browser's `<input type=file>` carrier (`browserInputFilesOf`: in-memory upload records) lives here too.
 */
import { isProxy } from 'node:util/types'

import { assertNever } from '../../../shared/run-status.ts'
import { isBinaryResource } from '../../core/http/binary-resource.ts'
import type { RuntimeBrowserInputFile } from '../../core/ports/kovo-scan-runtime.ts'
import {
  REQUEST_BODY_CARRIERS,
  RequestCarrierError,
} from '../../protocol/request-body-encoder.ts'
import { ProveHttpBodyError, type ProveMultipartPart } from './prove-http-body.ts'
import { realmHeadersPairsOf } from './prove-realm-fetch-web.ts'
import {
  realmShimHandles,
  scriptFreeDataOf,
  type RealmSnapshotKey,
} from './prove-realm-snapshot.ts'
import {
  isRealmBinaryShim,
  realmBinarySnapshotOf,
  type RealmFormEntrySnapshot,
} from './prove-sandbox-binary.ts'

/** Host `URLSearchParams` behind each sandbox-realm `URLSearchParams` shim (registered by the realm shim bridge). */
const SEARCH_PARAMS_OF_SHIM = new WeakMap<object, URLSearchParams>()

/** Bind a realm `URLSearchParams` shim to its host instance (called once per shim construction). */
export function registerRealmSearchParams(shim: object, host: URLSearchParams): void {
  SEARCH_PARAMS_OF_SHIM.set(shim, host)
}

/** The host instance behind a sandbox-realm `URLSearchParams` shim, or a host `URLSearchParams` itself. Trap-free on
 *  any value: a registry lookup, then one `isProxy`-guarded prototype step (never `instanceof`, whose prototype walk
 *  runs a script `getPrototypeOf` trap on the host queue). */
function hostSearchParamsOf(v: unknown): URLSearchParams | undefined {
  if (v === null || typeof v !== 'object') return undefined
  const shimHost = SEARCH_PARAMS_OF_SHIM.get(v)
  if (shimHost !== undefined) return shimHost
  return !isProxy(v) && Reflect.getPrototypeOf(v) === URLSearchParams.prototype
    ? (v as URLSearchParams)
    : undefined
}

/** An unfilled `<input type=file>` entry of `new FormData(form)`: an empty `File` with an empty name. */
const isEmptyFileControl = (e: RealmFormEntrySnapshot): boolean =>
  e.kind === 'file' && e.file.name === '' && e.file.bytes.length === 0

/** Url-encoded pairs of a realm `FormData` snapshot; a non-empty `File` entry throws `fail(problem)`. */
function formUrlencodedPairsOf(
  entries: readonly RealmFormEntrySnapshot[],
  fail: (problem: string) => Error,
): Array<[string, string]> {
  const pairs: Array<[string, string]> = []
  for (const e of entries) {
    switch (e.kind) {
      case 'text':
        pairs.push([e.name, e.value])
        break
      case 'file':
        if (isEmptyFileControl(e)) break
        throw fail(
          `FormData entry "${e.name}" is a File (${e.file.bytes.length} bytes), which has no url-encoded form; ` +
            'send the FormData as { body: fd } (multipart/form-data)',
        )
      default:
        return assertNever(e, 'realm FormData entry snapshot')
    }
  }
  return pairs
}

/**
 * `new URLSearchParams(init)` in the realm: a `URLSearchParams` (shim or host) or a realm `FormData` resolves from its
 * host data (no realm iterator runs on the host); `undefined` lets the host constructor read any other `init`.
 */
export function realmSearchParamsInitOf(init: unknown): URLSearchParams | undefined {
  const host = hostSearchParamsOf(init)
  if (host !== undefined) return host
  const snap = init !== null && typeof init === 'object' ? realmBinarySnapshotOf(init) : undefined
  if (snap?.kind !== 'form') return undefined
  return new URLSearchParams(
    formUrlencodedPairsOf(snap.entries, p => new TypeError(`new URLSearchParams(formData): ${p}`)),
  )
}

/**
 * The `searchParams` resolver of every `kovo.http` url-encoded carrier (`query`, `form`, a params `body`): a
 * `URLSearchParams` as itself, a realm `FormData` as its url-encoded pairs; a realm `Blob` / `File` is refused.
 * `undefined`: not a params-like value (the shared encoder reads a plain record or refuses by name).
 */
export function carrierSearchParamsOf(v: unknown): URLSearchParams | undefined {
  const host = hostSearchParamsOf(v)
  if (host !== undefined) return host
  const snap = v !== null && typeof v === 'object' ? realmBinarySnapshotOf(v) : undefined
  if (snap === undefined && v !== null && typeof v === 'object' && !isPlainData(v)) {
    const ctor = scriptFreeDataOf(Reflect.getPrototypeOf(v), 'constructor')
    const name = scriptFreeDataOf(ctor, 'name')
    throw new RequestCarrierError(
      `a ${typeof name === 'string' && name !== '' ? name : 'non-plain'} object is not a request carrier; pass ` +
        'a plain object, URLSearchParams or FormData (a <form> element: new FormData(form))',
    )
  }
  if (snap === undefined) return undefined
  switch (snap.kind) {
    case 'form':
      return new URLSearchParams(
        formUrlencodedPairsOf(snap.entries, p => new RequestCarrierError(p)),
      )
    case 'blob':
    case 'file':
      throw new RequestCarrierError(
        'a Blob / File has no url-encoded form (query / form); send it as { body } or in a FormData { body: fd }',
      )
    default:
      return assertNever(snap, 'realm binary carrier snapshot')
  }
}

/** `v` and every link of its prototype chain are non-Proxy objects, so any later chain walk (`instanceof`) is
 *  trap-free. Finite: an ordinary chain cannot cycle, and the walk stops at the first Proxy. */
function hasProxyFreeChain(v: object): boolean {
  for (let link: object | null = v; link !== null; link = Reflect.getPrototypeOf(link)) {
    if (isProxy(link)) return false
  }
  return true
}

/** Plain data on a Proxy-free chain: an array, or an object whose prototype is `null` or a realm's root prototype
 *  (`Object.prototype` of the host or the proof realm). Trap-free: `isProxy` gates every prototype step. */
function isPlainData(v: object): boolean {
  if (!hasProxyFreeChain(v) || Array.isArray(v)) return true
  const proto = Reflect.getPrototypeOf(v)
  return proto === null || Reflect.getPrototypeOf(proto) === null
}

/** How the membrane treats a value at a request-object path: a handle a host registry resolves, a non-plain object no
 *  registry resolves (kept by identity so `carrierSearchParamsOf` refuses it by name), or a plain copy. */
type CarrierHandle =
  | { readonly kind: 'search_params' }
  | { readonly kind: 'realm_binary' }
  | { readonly kind: 'realm_headers' }
  | { readonly kind: 'unresolved_object' }
  | { readonly kind: 'copy'; readonly why: 'not_a_carrier' | 'plain_data' | 'proxy_in_chain' }

/** A request-object key whose value may name a realm handle (`args[i].body` / `.query` / `.form`). */
const isCarrierPath = (path: readonly RealmSnapshotKey[]): boolean =>
  path.length === 2 && (path[1] === 'body' || path[1] === 'query' || path[1] === 'form')

/** The one handle-admission decision, trap-free: the carrier key, a Proxy-free prototype chain (the snapshot policy
 *  and host encoders walk it next), then registry membership (`hostSearchParamsOf` / a `WeakMap` lookup never runs
 *  script code). A realm `Blob` / `FormData` crosses at every carrier key so `carrierSearchParamsOf` /
 *  `realmBodyCarrierOf` project or refuse it by name, as does any other non-plain realm shim (refused); no script
 *  code runs on the host queue for any value. */
function carrierHandleOf(v: object, path: readonly RealmSnapshotKey[]): CarrierHandle {
  // `args[i].headers`: a realm `Headers` crosses so `normalizeHttpArgs` reads its host-owned list (a plain copy of its
  // private fields would be `{}`, silently sending none of its headers); any other value is a plain copy.
  if (path.length === 2 && path[1] === 'headers')
    return realmHeadersPairsOf(v) === undefined
      ? { kind: 'copy', why: 'not_a_carrier' }
      : { kind: 'realm_headers' }
  if (!isCarrierPath(path)) return { kind: 'copy', why: 'not_a_carrier' }
  if (!hasProxyFreeChain(v)) return { kind: 'copy', why: 'proxy_in_chain' }
  if (hostSearchParamsOf(v) !== undefined) return { kind: 'search_params' }
  if (isRealmBinaryShim(v)) return { kind: 'realm_binary' }
  return isPlainData(v) ? { kind: 'copy', why: 'plain_data' } : { kind: 'unresolved_object' }
}

/** A carrier's host registry (or a non-plain shim the carrier refuses) admits a handle by reference; every other
 *  value becomes a plain copy. */
export const HTTP_CARRIER_HANDLES = realmShimHandles((v, path) => {
  const handle = carrierHandleOf(v, path)
  switch (handle.kind) {
    case 'search_params':
    case 'realm_binary':
    case 'realm_headers':
    case 'unresolved_object':
      return true
    case 'copy':
      return false
    default:
      return assertNever(handle, 'kovo.http carrier handle')
  }
})

/**
 * A realm `FormData` part as a `multipart` part. Text file bytes ride as a text `value` (byte-identical on the wire) so
 * minted handles inside an uploaded file are substituted like any text part; binary bytes (a tar of ASCII files
 * included) ride as base64, whose substitution keeps their layout (`mapProveWireBodyText`).
 */
function multipartPartOf(entry: RealmFormEntrySnapshot): ProveMultipartPart {
  switch (entry.kind) {
    case 'text':
      return { name: entry.name, value: entry.value }
    case 'file': {
      const { bytes, name: filename, type: contentType } = entry.file
      const type = contentType === '' ? {} : { contentType }
      return isBinaryResource(bytes)
        ? { name: entry.name, base64: bytes.toString('base64'), filename, ...type }
        : { name: entry.name, value: bytes.toString('utf8'), filename, ...type }
    }
    default:
      return assertNever(entry, 'realm FormData entry snapshot')
  }
}

/** A request on its wire carrier; `typed_bytes` also names the content type its `Blob` / `File` body declared. */
type RealmBodyCarrier =
  | { readonly kind: 'untyped'; readonly raw: Readonly<Record<string, unknown>> }
  | {
      readonly kind: 'typed_bytes'
      readonly raw: Readonly<Record<string, unknown>>
      readonly contentType: string
    }

/**
 * Fetch-shaped realm bodies on the shared carrier path: a realm `FormData` `body` becomes the `multipart` carrier
 * (the byte transport owns the boundary); a realm `Blob` / `File` `body` becomes a byte `body` whose non-empty `type` is
 * the `typed_bytes` content type (the caller applies it unless the script set one). Any other request passes unchanged;
 * a second carrier beside such a body is left for the shared encoder to refuse by name.
 */
export function realmBodyCarrierOf(raw: Readonly<Record<string, unknown>>): RealmBodyCarrier {
  const body = raw['body']
  if (body === null || typeof body !== 'object') return { kind: 'untyped', raw }
  const snap = realmBinarySnapshotOf(body)
  if (snap === undefined) return { kind: 'untyped', raw }
  if (REQUEST_BODY_CARRIERS.some(k => k !== 'body' && raw[k] !== undefined && raw[k] !== null))
    return { kind: 'untyped', raw }
  const rest: Record<string, unknown> = { ...raw }
  delete rest['body']
  switch (snap.kind) {
    case 'form': {
      const parts = snap.entries.filter(e => !isEmptyFileControl(e)).map(multipartPartOf)
      if (parts.length === 0) {
        throw new ProveHttpBodyError(
          'invalid_multipart',
          'FormData body has no entries (an unfilled file input is not a part)',
        )
      }
      return { kind: 'untyped', raw: { ...rest, multipart: parts } }
    }
    case 'blob':
    case 'file': {
      const bytes = { ...rest, body: Buffer.from(snap.bytes) }
      return snap.type === ''
        ? { kind: 'untyped', raw: bytes }
        : { kind: 'typed_bytes', raw: bytes, contentType: snap.type }
    }
    default:
      return assertNever(snap, 'realm binary body snapshot')
  }
}

/**
 * `setInputFiles` files at `at`: in-memory `{ name, mimeType, content, encoding }` records (utf8 name / content resolve
 * handles like `fill` values). Shape only: the browser boundary screens basename, media type, base64 and byte budget.
 * Shared by `kovo.browser.session` steps and the live page's `locator.setInputFiles` (`prove-playwright-page.ts`).
 */
export function browserInputFilesOf(
  raw: unknown,
  at: string,
  fail: (problem: string) => never,
  resolveText: (text: string) => string,
): RuntimeBrowserInputFile[] {
  if (!Array.isArray(raw) || raw.length === 0)
    fail(`${at} must be a non-empty array for setInputFiles`)
  return raw.map((f: unknown, j): RuntimeBrowserInputFile => {
    const file = (f ?? {}) as Record<string, unknown>
    const { name, mimeType, content, encoding } = file
    if (typeof name !== 'string' || typeof mimeType !== 'string' || typeof content !== 'string')
      fail(`${at}[${j}] needs string name, mimeType and content for setInputFiles`)
    if (encoding !== 'utf8' && encoding !== 'base64')
      fail(`${at}[${j}].encoding must be 'utf8' or 'base64' for setInputFiles`)
    const text = encoding === 'utf8' ? resolveText(content) : content
    return { name: resolveText(name), mimeType, content: text, encoding }
  })
}

/** Name or decoded content of any uploaded file carries the nonce (the session itself delivered the variant input). */
export const inputFilesCarry = (
  files: readonly RuntimeBrowserInputFile[],
  nonce: string,
): boolean =>
  files.some(f => {
    const text =
      f.encoding === 'utf8' ? f.content : Buffer.from(f.content, 'base64').toString('utf8')
    return f.name.includes(nonce) || text.includes(nonce)
  })
