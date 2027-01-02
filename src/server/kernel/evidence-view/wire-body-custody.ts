/**
 * Lossless response-body custody of one witnessed exchange (W0-A byte custody; R3-05 confirmation kernel). Pure leaf:
 * the seal (`./seal.ts`) is the one reader of the raw custody fields and hands their values here as plain arguments.
 *
 * - `text`: the host recorded only response text (the broker attested its bytes are that text's UTF-8).
 * - `bytes`: the host holds the COMPLETE raw bytes (canonical base64); any recorded text is a derived decode only.
 * - `withheld`: the host holds a cut prefix of the bytes (the response ceiling, or a KIS secret hit that withheld
 *   them): neither the text nor the bytes are the whole body.
 * - `absent`: no body custody at all.
 *
 * Text readers see a body's text only when it IS the wire body: a `bytes` custody serves its recorded text only when
 * that text re-encodes to exactly the held bytes (a U+FFFD / `?` decode of non-UTF-8 octets never does), else lossy.
 */
import { createHash } from 'node:crypto'
import { strictUtf8 } from '../../core/http/zip-directory.ts'
import { multipartPartBytes } from '../../protocol/multipart-envelope.ts'
import { archiveFormat, strictArchiveSurfaces } from '../wire-archive-leaves.ts'

export type WireBodyCustody =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'bytes'; readonly base64: string; readonly text: string | null }
  | { readonly kind: 'withheld'; readonly text: string | null }
  | { readonly kind: 'absent' }

/** What a text reader may frame: exact wire text (with the capture's cut flag), a lossy decode, or nothing. */
export type CustodyTextRead =
  | { readonly kind: 'text'; readonly text: string; readonly cut: boolean }
  | { readonly kind: 'lossy' }
  | { readonly kind: 'absent' }

const ABSENT: WireBodyCustody = Object.freeze({ kind: 'absent' })
const LOSSY_READ: CustodyTextRead = Object.freeze({ kind: 'lossy' })
const ABSENT_READ: CustodyTextRead = Object.freeze({ kind: 'absent' })

/**
 * Decode recorded custody values; `null` when malformed (non-canonical base64, a non-boolean cut flag, or base64 and
 * cut flag not recorded together), so the seal rejects the exchange instead of guessing.
 */
export function decodeWireBodyCustody(
  text: unknown,
  base64: unknown,
  truncated: unknown,
): WireBodyCustody | null {
  const recorded = typeof text === 'string' ? text : null
  if (base64 === undefined && truncated === undefined)
    return recorded === null ? ABSENT : { kind: 'text', text: recorded }
  if (typeof base64 !== 'string' || typeof truncated !== 'boolean') return null
  if (Buffer.from(base64, 'base64').toString('base64') !== base64) return null
  return truncated
    ? { kind: 'withheld', text: recorded }
    : { kind: 'bytes', base64, text: recorded }
}

/** The text a reader may frame from `custody` (see the module rule); never decodes bytes into new text. */
export function custodyTextRead(custody: WireBodyCustody): CustodyTextRead {
  switch (custody.kind) {
    case 'text':
      return { kind: 'text', text: custody.text, cut: false }
    case 'bytes':
      return custody.text !== null &&
        Buffer.from(custody.text, 'utf8').equals(Buffer.from(custody.base64, 'base64'))
        ? { kind: 'text', text: custody.text, cut: false }
        : LOSSY_READ
    case 'withheld':
      return custody.text === null ? LOSSY_READ : { kind: 'text', text: custody.text, cut: true }
    case 'absent':
      return ABSENT_READ
    default:
      return assertNever(custody)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`unknown wire body custody ${JSON.stringify(value)}`)
}

// ---- binary archive uploads (request side) ----

/**
 * What a broker-sealed `multipart/form-data` request body with raw ZIP / TAR file parts says, for a reader that must
 * prove a value ABSENT from the request or tell two uploads apart.
 *
 * - `none`: the host sealed no request bytes (a text body, or a binary one it only hashed).
 * - `opaque`: bytes are sealed but not provably read whole: a cut or withheld capture, a content coding, a
 *   `Content-Length` that disagrees, framing parsers may read differently, a transfer-encoded part, a malformed archive,
 *   or a binary part that is no archive. Never evidence.
 * - `archives`: every part was read whole and at least one is an archive.
 */
export type BinaryUploadReading =
  | { readonly kind: 'none' }
  | { readonly kind: 'opaque' }
  | {
      readonly kind: 'archives'
      readonly bytes: Buffer
      /** Every text the archives hold once opened: entry names, comments, owner names and entry contents. */
      readonly memberTexts: readonly string[]
      /** Digest of the parts alone: the generated boundary never tells two identical uploads apart. */
      readonly partsDigest: string
    }

const NONE: BinaryUploadReading = Object.freeze({ kind: 'none' })
const OPAQUE: BinaryUploadReading = Object.freeze({ kind: 'opaque' })
const isPartHeader = (name: string): boolean =>
  name === 'content-disposition' || name === 'content-type'

/** Lower-cased request header names and their values, as `wireHeaderValues` reads them. */
export interface UploadHeaders {
  readonly values: ReadonlyMap<string, readonly string[]>
  readonly malformed: boolean
}

/** Text with no control byte but tab, LF and CR (an empty ZIP is valid UTF-8 too, and is no text). */
const isPlainText = (bytes: Buffer): boolean =>
  strictUtf8(bytes) !== null &&
  bytes.every(b => b >= 0x20 || b === 0x09 || b === 0x0a || b === 0x0d)

/** The body is the whole identity-coded message its headers declare. */
function isWholeIdentityBody({ values, malformed }: UploadHeaders, bytes: Buffer): boolean {
  if (malformed) return false
  const codings = values.get('content-encoding') ?? []
  if (codings.some(v => v.trim().toLowerCase() !== 'identity')) return false
  const lengths = values.get('content-length') ?? []
  return lengths.length === 0 || (lengths.length === 1 && lengths[0] === String(bytes.length))
}

/** Read the sealed request bytes of one exchange (see the module header). */
export function readBinaryUpload(
  custody: WireBodyCustody | null,
  headers: UploadHeaders,
): BinaryUploadReading {
  if (custody === null) return OPAQUE
  switch (custody.kind) {
    case 'text':
    case 'absent':
      return NONE
    case 'withheld':
      return OPAQUE
    case 'bytes':
      return readArchives(Buffer.from(custody.base64, 'base64'), headers)
    default:
      return assertNever(custody)
  }
}

function readArchives(bytes: Buffer, headers: UploadHeaders): BinaryUploadReading {
  const [contentType, ...more] = headers.values.get('content-type') ?? []
  if (contentType === undefined || more.length > 0 || !isWholeIdentityBody(headers, bytes))
    return OPAQUE
  const parts = multipartPartBytes(contentType, bytes)
  if (parts === null) return OPAQUE
  const memberTexts: string[] = []
  let archives = 0
  for (const part of parts) {
    // A `Content-Transfer-Encoding` (or any other) line could make the server read other bytes than these.
    const names = part.head.split('\r\n').map(l => l.split(':', 1)[0]!.trim().toLowerCase())
    if (!names.every(isPartHeader)) return OPAQUE
    const format = archiveFormat(part.bytes)
    if (format === null) {
      if (!isPlainText(part.bytes)) return OPAQUE
      continue
    }
    const read = strictArchiveSurfaces(part.bytes, format)
    if (read.kind === 'opaque') return OPAQUE
    memberTexts.push(...read.surfaces)
    archives += 1
  }
  if (archives === 0) return OPAQUE
  const digest = createHash('sha256')
  for (const { head, bytes: content } of parts)
    digest.update(
      JSON.stringify([head, createHash('sha256').update(content).digest('hex')]),
      'utf8',
    )
  return { kind: 'archives', bytes, memberTexts, partsDigest: digest.digest('hex') }
}

// Raw bytes are also scanned as hex, in pieces no regex run overflows on; the overlap keeps a 32-byte value whole.
const HEX_PIECE_BYTES = 32 * 1024
const HEX_OVERLAP_BYTES = 31

/** Every view of an upload a sentinel scan reads: the raw bytes, their hex, and each opened archive text. */
export function uploadScanTexts(upload: BinaryUploadReading): readonly string[] {
  if (upload.kind !== 'archives') return []
  const { bytes, memberTexts } = upload
  const hex: string[] = []
  for (let at = 0; at < bytes.length; at += HEX_PIECE_BYTES)
    hex.push(bytes.subarray(at, at + HEX_PIECE_BYTES + HEX_OVERLAP_BYTES).toString('hex'))
  // NULs dropped, so UTF-16 text inside an entry reads as its characters.
  return [bytes.toString('latin1'), ...memberTexts.map(t => t.replaceAll('\0', '')), ...hex]
}

/** The whole upload as Latin-1 text (one character per byte), or `null` when it was not read whole. */
export const uploadWireText = (upload: BinaryUploadReading): string | null =>
  upload.kind === 'archives' ? upload.bytes.toString('latin1') : null
