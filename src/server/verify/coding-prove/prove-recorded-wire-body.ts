/**
 * The sealed wire body of a recorded exchange (`layer: verify`), once `binaryCarrierBodyOf` (`prove-http-body.ts`) has
 * projected it: text mapping (mint substitution, twins), handle custody, the recorded transcript, and settlement replay.
 *
 * Recorded exchanges carry a secret-free text transcript of the wire body (text part values verbatim for mint-handle
 * custody, binary wire bodies only as a content digest); the wire body itself is sealed on the exchange record
 * (`RecordedProveExchange.wireRequestBody`), so host settlement replays resend the exact bytes.
 */
import { createHash } from 'node:crypto'
import { isUtf8 } from 'node:buffer'

import {
  renderRecordedBody,
  type DigestBodyObservation,
  type RecordedBody,
} from '../../core/http/body-observation.ts'
import { isBinaryResource } from '../../core/http/binary-resource.ts'
import { isErr, mapResult, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import type { RuntimeMultipartPart } from '../../core/ports/kovo-scan-runtime-http.ts'
import { KOVO_HTTP_USAGE } from './prove-fetch-init.ts'
import {
  type BodyNotBuilt,
  bodyNotBuilt,
  decodeBodyBase64,
  type ProveWireBody,
  withinBodyBound,
} from './prove-http-body.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { remapHostArchive } from './prove-sandbox-archive.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-misuse.ts'
import { MINT_HANDLE_FRAME_CHARS, MINT_HANDLE_MIN_HEX } from './prove-handle-subst.ts'

/** Byte length of the shortest host mint handle (a shorter plaintext cannot be length-matched). */
const MINT_HANDLE_MIN_BYTES = MINT_HANDLE_FRAME_CHARS + MINT_HANDLE_MIN_HEX

/** The structured wire body a request carries, if any. */
export function proveWireBodyOf(req: ProveWireBody): ProveWireBody | undefined {
  if (req.multipartParts !== undefined) return { multipartParts: req.multipartParts }
  return req.bodyBase64 !== undefined ? { bodyBase64: req.bodyBase64 } : undefined
}

/** A body that could not be built, as the script whose request it was sees it. */
export const bodyMisuse = (unbuilt: BodyNotBuilt): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(
    `user.fetch: ${unbuilt.message}`,
    KOVO_HTTP_USAGE,
    unbuilt.reasonCode,
  )

/** {@link swapWireBodyText} of the request a script wrote: what cannot be built is thrown into the script. */
export const mapProveWireBodyText = (
  body: ProveWireBody,
  fn: (t: string) => string,
): ProveWireBody => unwrapOrThrow(swapWireBodyText(body, fn), bodyMisuse)

/** Map every script-authored text of a wire body (each part's name, filename, content type and value, and encoded bytes). */
export function swapWireBodyText(
  body: ProveWireBody,
  fn: (t: string) => string,
): Result<ProveWireBody, BodyNotBuilt> {
  if (!body.multipartParts) {
    if (body.bodyBase64 === undefined) return ok(body)
    const mapped = mapBytes(hostBodyBytes(body.bodyBase64), fn)
    if (isErr(mapped)) return mapped
    return mapResult(withinBodyBound(mapped.value.length), () => ({
      bodyBase64: mapped.value.toString('base64'),
    }))
  }
  const multipartParts: RuntimeMultipartPart[] = []
  for (const p of body.multipartParts) {
    const name = fn(p.name)
    const contentType = p.contentType === undefined ? {} : { contentType: fn(p.contentType) }
    const value = p.value === undefined ? {} : { value: fn(p.value) }
    const bytes =
      p.contentBase64 === undefined ? undefined : mapBytes(hostBodyBytes(p.contentBase64), fn)
    if (bytes !== undefined && isErr(bytes)) return bytes
    multipartParts.push({
      ...{ ...p, name, ...contentType, ...value },
      ...(bytes === undefined ? {} : { contentBase64: bytes.value.toString('base64') }),
      ...(p.filename !== undefined ? { filename: fn(p.filename) } : {}),
    })
  }
  return ok({ multipartParts })
}

/** The bytes of a body the host already accepted once: one that does not decode is a bug of ours. */
const hostBodyBytes = (base64: string): Buffer =>
  unwrapOrThrow(decodeBodyBase64(base64), ({ message }) => new Error(`host wire body: ${message}`))

/**
 * `bytes` with its text mapped by `fn` (the same buffer when nothing changed): a host-built archive entry by entry, then
 * rebuilt (valid CRCs, sizes and offsets at any length); other text freely; other binary bytes at equal length only.
 */
function mapBytes(bytes: Buffer, fn: (text: string) => string): Result<Buffer, BodyNotBuilt> {
  let changed = false
  const rebuilt = remapHostArchive(bytes, entry => {
    const mapped = mapBytes(entry, fn)
    changed ||= isErr(mapped) || mapped.value !== entry
    return mapped
  })
  if (rebuilt !== undefined) return changed ? rebuilt : ok(bytes)
  const binary = isBinaryResource(bytes)
  const text = bytes.toString(binary ? 'latin1' : 'utf8')
  const mapped = fn(text)
  if (mapped === text) return ok(bytes)
  if (!binary) return ok(Buffer.from(mapped, 'utf8'))
  // Binary bytes are mapped in Latin-1 space (one char per byte): every byte outside a substituted span stays
  // exact, and a substitution must keep the byte length (offset tables, CRCs and length fields stay valid). Host
  // handles are byte-length-matched to their plaintext (`mintHandle`), so only a plaintext shorter than the minimum
  // handle (or a non-Latin-1 one) can still change it: that fails closed, never re-laid-out.
  if (mapped.length !== text.length || !isLatin1(mapped))
    return bodyNotBuilt(
      'binary_substitution_length_mismatch',
      `a mint handle substituted inside a binary body changes its byte length (${text.length} -> ` +
        `${Buffer.byteLength(mapped, 'utf8')} bytes): its plaintext is shorter than the ${MINT_HANDLE_MIN_BYTES}-byte ` +
        'minimum handle; send the handle in a UTF-8 text field or part instead',
    )
  return ok(Buffer.from(mapped, 'latin1'))
}

/** Every char is one Latin-1 byte (the byte-exact round-trip domain of a binary body). */
const isLatin1 = (text: string): boolean => Buffer.from(text, 'latin1').toString('latin1') === text

/** The bounded decoded carrier used only for host-side handle custody, never for the public transcript. */
export function proveWireBodyHandleCarrier(body: ProveWireBody): string {
  if (body.bodyBase64 !== undefined) return hostBodyBytes(body.bodyBase64).toString('latin1')
  return (body.multipartParts ?? [])
    .filter(p => p.contentBase64 !== undefined)
    .map(p => Buffer.from(p.contentBase64!, 'base64').toString('latin1'))
    .join('\n')
}

/**
 * Every text and byte leaf of a sealed wire body as one scannable string (file and binary bytes as Latin-1), for host
 * value-presence scans only: the recorded transcript shows a binary leaf as a digest, so a value inside it is invisible
 * there. Never recorded, rendered or handed to a script.
 */
export const proveWireBodyScanText = (body: ProveWireBody): string =>
  [
    ...(body.multipartParts ?? []).flatMap(p => [
      p.name,
      p.filename ?? '',
      p.contentType ?? '',
      p.value ?? '',
    ]),
    proveWireBodyHandleCarrier(body),
  ].join('\n')

/** Host-visible request text for UTF-8 byte bodies; opaque binary remains digest-only. */
export function proveWireBodyRequestText(body: ProveWireBody): string {
  const utf8OrDigest = (base64: string): RecordedBody => {
    const bytes = unwrapOrThrow(decodeBodyBase64(base64), bodyMisuse)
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
 * A re-tagged copy of a recorded exchange. The spread keeps its host plane (`prove-host-hop.ts`): a rejection still
 * carets the bound slot's `kovo.http` call, and its call span still orders.
 */
export function retagRecordedExchange<E extends { readonly roleTag?: string }>(
  ex: E,
  roleTag?: string,
): E {
  const { roleTag: _prior, ...rest } = ex
  return (roleTag === undefined ? rest : { ...rest, roleTag }) as E
}

type WithWireBody = Pick<RecordedProveExchange, 'wireRequestBody'>

/** Replay fields of a recorded exchange: its wire body as it was sent, or nothing for text exchanges. */
export const replayProveWireBody = (exchange: WithWireBody): ProveWireBody =>
  exchange.wireRequestBody ?? {}

/** {@link replayProveWireBody} with its text mapped by `fn`. */
export const swapRecordedWireBody = (
  exchange: WithWireBody,
  fn: (t: string) => string,
): Result<ProveWireBody, BodyNotBuilt> => swapWireBodyText(replayProveWireBody(exchange), fn)
