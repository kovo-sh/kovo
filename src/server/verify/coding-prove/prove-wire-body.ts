/**
 * Binary request-body carriers for `CodingProveHost` (`layer: verify`).
 *
 * `binaryCarrierBodyOf` is the ONE body projection for a script's binary carriers (`multipart`, `bodyBase64`, a
 * `Uint8Array` `body`), called only by the strict `normalizeProveHttpCall` normalizer. A byte-capable transport
 * (`CodingProveHostOptions.send.byteBodies`) receives them as structured `multipartParts` (`buildMultipartParts`) or
 * canonical `bodyBase64` (`canonicalBodyBase64`), so PNG / PDF / ZIP bytes reach the wire byte-identical; a text-only
 * transport gets the byte-exact UTF-8 projection (`wireTextOfBytes`), failing closed
 * (`binary_body_requires_byte_transport`) on non-UTF-8 bytes.
 *
 * Recorded exchanges carry a secret-free text transcript of the wire body (text part values verbatim for mint-handle
 * custody, binary wire bodies only as a content digest); the wire body itself is sealed on the exchange record
 * (`RecordedProveExchange.wireRequestBody`), so host settlement replays resend the exact bytes.
 */
import { createHash } from 'node:crypto'
import { isUtf8 } from 'node:buffer'
import { isAnyArrayBuffer } from 'node:util/types'

import {
  renderRecordedBody,
  type DigestBodyObservation,
  type RecordedBody,
} from '../../core/http/body-observation.ts'
import { isBinaryResource } from '../../core/http/binary-resource.ts'
import type {
  RuntimeMultipartPart,
  RuntimeWireBody,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import type { BinaryCarrierProjection } from '../../protocol/request-body-encoder.ts'
import {
  buildMultipartBody,
  buildMultipartParts,
  canonicalBodyBase64,
  decodeBodyBase64,
  ProveHttpBodyError,
  wireTextOfBytes,
} from './prove-http-body.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { remapHostArchive } from './prove-sandbox-archive.ts'
import { MINT_HANDLE_FRAME_CHARS, MINT_HANDLE_MIN_HEX } from './prove-handle-subst.ts'
import { carryScriptCall } from './unsat-callsite-table.ts'

/** Byte length of the shortest host mint handle (a shorter plaintext cannot be length-matched). */
const MINT_HANDLE_MIN_BYTES = MINT_HANDLE_FRAME_CHARS + MINT_HANDLE_MIN_HEX

/** Structured byte-transport body: exactly one of `multipartParts` / `bodyBase64` (never beside a text `body`). */
export type ProveWireBody = RuntimeWireBody

/**
 * The projected body of a request's binary carrier (`multipart` / `bodyBase64` / `Uint8Array` `body`; the caller has
 * already refused conflicting carriers), or `undefined` when it carries none. `contentType: null` drops any script
 * content type (the byte transport owns the multipart boundary); `force` replaces a script content type.
 * Refusals throw `ProveHttpBodyError` with their structured reason.
 */
export function binaryCarrierBodyOf(
  raw: Readonly<Record<string, unknown>>,
  byteBodies: boolean,
): BinaryCarrierProjection<ProveWireBody> | undefined {
  const octet = { contentType: 'application/octet-stream', force: false } as const
  if (raw['multipart'] !== undefined && raw['multipart'] !== null) {
    if (byteBodies) {
      const multipartParts = buildMultipartParts(raw['multipart'])
      return { kind: 'wire', wire: { multipartParts }, contentType: null, force: true }
    }
    const built = buildMultipartBody(raw['multipart'])
    const text = wireTextOfBytes(built.bytes)
    return { kind: 'text', text, contentType: built.contentType, force: true }
  }
  if (raw['bodyBase64'] !== undefined && raw['bodyBase64'] !== null) {
    if (byteBodies)
      return {
        kind: 'wire',
        wire: { bodyBase64: canonicalBodyBase64(raw['bodyBase64']) },
        ...octet,
      }
    return { kind: 'text', text: wireTextOfBytes(decodeBodyBase64(raw['bodyBase64'])), ...octet }
  }
  const bytes = bodyBytesOf(raw['body'])
  if (bytes === undefined) return undefined
  // An empty in-memory byte `body` stays an empty text body on every transport.
  if (byteBodies && bytes.byteLength > 0) {
    return { kind: 'wire', wire: { bodyBase64: bytes.toString('base64') }, ...octet }
  }
  return { kind: 'text', text: wireTextOfBytes(bytes), ...octet }
}

/** The bytes of a Fetch `BodyInit` byte carrier (`ArrayBuffer` or any `ArrayBufferView`), else `undefined`. */
function bodyBytesOf(body: unknown): Buffer | undefined {
  if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  return isAnyArrayBuffer(body) ? Buffer.from(body) : undefined
}

/** The structured wire body a request carries, if any. */
export function proveWireBodyOf(req: ProveWireBody): ProveWireBody | undefined {
  if (req.multipartParts !== undefined) return { multipartParts: req.multipartParts }
  return req.bodyBase64 !== undefined ? { bodyBase64: req.bodyBase64 } : undefined
}

/** Map every script-authored text of a wire body (part values / filenames); binary wire bodies are opaque bytes. */
export function mapProveWireBodyText(
  body: ProveWireBody,
  fn: (t: string) => string,
): ProveWireBody {
  if (!body.multipartParts) {
    if (body.bodyBase64 === undefined) return body
    return { bodyBase64: mapEncodedBytes(body.bodyBase64, fn) }
  }
  return {
    multipartParts: body.multipartParts.map(p => ({
      ...p,
      ...(p.value !== undefined ? { value: fn(p.value) } : {}),
      ...(p.contentBase64 !== undefined
        ? { contentBase64: mapEncodedBytes(p.contentBase64, fn) }
        : {}),
      ...(p.filename !== undefined ? { filename: fn(p.filename) } : {}),
    })),
  }
}

function mapEncodedBytes(base64: string, fn: (text: string) => string): string {
  const bytes = decodeBodyBase64(base64)
  const mapped = mapBytes(bytes, fn)
  return mapped === bytes ? base64 : mapped.toString('base64')
}

/**
 * `bytes` with its text mapped by `fn` (the same buffer when nothing changed): a host-built archive entry by entry, then
 * rebuilt (valid CRCs, sizes and offsets at any length); other text freely; other binary bytes at equal length only.
 */
function mapBytes(bytes: Buffer, fn: (text: string) => string): Buffer {
  let changed = false
  const rebuilt = remapHostArchive(bytes, entry => {
    const mapped = mapBytes(entry, fn)
    changed ||= mapped !== entry
    return mapped
  })
  if (rebuilt !== undefined) return changed ? rebuilt : bytes
  const binary = isBinaryResource(bytes)
  const text = bytes.toString(binary ? 'latin1' : 'utf8')
  const mapped = fn(text)
  if (mapped === text) return bytes
  if (!binary) return Buffer.from(mapped, 'utf8')
  // Binary bytes are mapped in Latin-1 space (one char per byte): every byte outside a substituted span stays
  // exact, and a substitution must keep the byte length (offset tables, CRCs and length fields stay valid). Host
  // handles are byte-length-matched to their plaintext (`mintHandle`), so only a plaintext shorter than the minimum
  // handle (or a non-Latin-1 one) can still change it: that fails closed, never re-laid-out.
  if (mapped.length !== text.length || !isLatin1(mapped))
    throw new ProveHttpBodyError(
      'binary_substitution_length_mismatch',
      `a mint handle substituted inside a binary body changes its byte length (${text.length} -> ` +
        `${Buffer.byteLength(mapped, 'utf8')} bytes): its plaintext is shorter than the ${MINT_HANDLE_MIN_BYTES}-byte ` +
        'minimum handle; send the handle in a UTF-8 text field or part instead',
    )
  return Buffer.from(mapped, 'latin1')
}

/** Every char is one Latin-1 byte (the byte-exact round-trip domain of a binary body). */
const isLatin1 = (text: string): boolean => Buffer.from(text, 'latin1').toString('latin1') === text

/** The bounded decoded carrier used only for host-side handle custody, never for the public transcript. */
export function proveWireBodyHandleCarrier(body: ProveWireBody): string {
  if (body.bodyBase64 !== undefined) return decodeBodyBase64(body.bodyBase64).toString('latin1')
  return (body.multipartParts ?? [])
    .filter(p => p.contentBase64 !== undefined)
    .map(p => Buffer.from(p.contentBase64!, 'base64').toString('latin1'))
    .join('\n')
}

/** Host-visible request text for UTF-8 byte bodies; opaque binary remains digest-only. */
export function proveWireBodyRequestText(body: ProveWireBody): string {
  const utf8OrDigest = (base64: string): RecordedBody => {
    const bytes = decodeBodyBase64(base64)
    return isUtf8(bytes) ? { kind: 'text', text: bytes.toString('utf8') } : digestLeaf(base64)
  }
  if (body.bodyBase64 !== undefined) return renderRecordedBody(utf8OrDigest(body.bodyBase64))
  return renderRecordedBody(multipartObservation(body.multipartParts ?? [], utf8OrDigest))
}

/** A content digest of wire bytes: the host hashed them and never claims to have read them. */
function digestLeaf(base64: string): DigestBodyObservation {
  const bytes = Buffer.from(base64, 'base64')
  return {
    kind: 'digest',
    sha256: createHash('sha256').update(bytes).digest('hex'),
    bytes: bytes.length,
  }
}

/** A multipart transcript leaf by leaf: each part's text head, then its text value or its binary content's leaf. */
function multipartObservation(
  parts: readonly RuntimeMultipartPart[],
  binary: (base64: string) => RecordedBody,
): RecordedBody {
  return {
    kind: 'parts',
    parts: parts.flatMap((p, i): RecordedBody[] => {
      const head = [`--part name=${JSON.stringify(p.name)}`]
      if (p.filename !== undefined) head.push(`filename=${JSON.stringify(p.filename)}`)
      if (p.contentType !== undefined) head.push(`type=${JSON.stringify(p.contentType)}`)
      const content: RecordedBody =
        p.value !== undefined ? { kind: 'text', text: p.value } : binary(p.contentBase64 ?? '')
      return [{ kind: 'text', text: `${i > 0 ? '\r\n' : ''}${head.join('; ')}\r\n` }, content]
    }),
  }
}

/**
 * Secret-free, non-JSON text transcript of a wire body for the recorded exchange: text part values verbatim (mint
 * handles stay visible to custody), binary wire bodies as a content digest only (rendered by the one body codec).
 */
export function proveWireBodyTranscript(body: ProveWireBody): string {
  if (!body.multipartParts) return renderRecordedBody(digestLeaf(body.bodyBase64 ?? ''))
  return renderRecordedBody(multipartObservation(body.multipartParts, digestLeaf))
}

/**
 * A re-tagged copy of a recorded exchange, with its script call site (a rejection still carets the bound slot's `kovo.http` call).
 */
export function retagRecordedExchange<E extends { readonly roleTag?: string }>(
  ex: E,
  roleTag?: string,
): E {
  const { roleTag: _prior, ...rest } = ex
  const copy = (roleTag === undefined ? rest : { ...rest, roleTag }) as E
  carryScriptCall(ex, copy)
  return copy
}

/** Replay fields of a recorded exchange: its wire body (text-mapped by `fn`), or nothing for text exchanges. */
export function replayProveWireBody(
  exchange: Pick<RecordedProveExchange, 'wireRequestBody'>,
  fn?: (t: string) => string,
): ProveWireBody {
  const body = exchange.wireRequestBody
  if (!body) return {}
  return fn ? mapProveWireBodyText(body, fn) : body
}
