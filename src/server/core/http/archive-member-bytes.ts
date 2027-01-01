/**
 * Archive member bytes for binary custody secret scans (`layer: core`; pure, sync, zero I/O, fail-closed). A body
 * that is a ZIP, a gzip stream (RFC 1952), a ustar / pax tar, a PDF, a zlib stream (RFC 1950) or a brotli stream
 * (RFC 7932) is opened through the shared `core/http` codecs (`zip-directory.ts` + `inflate.ts`, `archive-gzip.ts`,
 * `archive-tar.ts`, `archive-pdf.ts`) and `node:zlib`'s brotli into the exact bytes of every member, recursively
 * (`.tar.gz`, a ZIP inside a ZIP), so a custody scan sees a secret a compressed stream hides from the raw bytes.
 *
 * One decrementing decoded-byte budget (the caller's registered ceiling) is shared by every member of one body, stored
 * members included, so a nested or self-similar archive terminates on the budget alone (no depth or ratio heuristic);
 * the walk keeps its own explicit stack, so nesting depth never reaches the JS call stack.
 * A body that opens with an archive magic (or ends in a ZIP end record, whatever bytes precede the archive) but cannot
 * be read whole (corrupt directory, encrypted entry, ZIP64, a codec other than stored / deflate, a corrupt or
 * over-budget stream, a cut tar, a ZIP local header with no directory, a PDF filter the scan does not decode) is
 * `unscannable`: the caller must withhold its bytes, never mark them clean. Brotli has no magic, so a cut or corrupt
 * brotli stream reads as plain binary.
 */
import { brotliDecompressSync } from 'node:zlib'
import { gunzip, isGzipMagic } from './archive-gzip.ts'
import { isPdf, pdfStreams } from './archive-pdf.ts'
import { isTarHeader, parseTar } from './archive-tar.ts'
import { isBinaryResource } from './binary-resource.ts'
import { inflateRaw, zlibInflate } from './inflate.ts'
import { parseZipDirectory, type ZipDirectoryReject } from './zip-directory.ts'

export type ArchiveMemberScan =
  /** Every member's exact bytes (empty when the body is no archive). */
  | { readonly kind: 'members'; readonly views: readonly Uint8Array[] }
  | { readonly kind: 'unscannable' }

const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04])
/** An end record alone: an archive of no members and no comment, so nothing in it is hidden from a raw-byte scan. */
const ZIP_EMPTY_ARCHIVE_BYTES = 22
const ZIP_STORED = 0
const ZIP_DEFLATE = 8
const ZIP_ENCRYPTED_FLAGS = 0x41 // traditional (bit 0) or strong (bit 6) encryption
/** Deflate with the 32 KiB window: the first byte of a zlib stream from every mainstream encoder. */
const ZLIB_CMF = 0x78

class Unscannable extends Error {}
const unscannable = (): never => {
  throw new Unscannable('unscannable archive member')
}

interface Walk {
  remaining: number
  readonly views: Uint8Array[]
}
const spend = (w: Walk, n: number): void => {
  if (n > w.remaining) unscannable()
  w.remaining -= n
}

/** `alias`: a piece of its parent's own bytes, walked for nested containers but no view of its own. */
interface Member {
  readonly bytes: Uint8Array
  readonly alias: boolean
}
const member = (bytes: Uint8Array): Member => ({ bytes, alias: false })
/** One decoded stream, and the bytes after it (which may open another). */
function streamMembers(b: Buffer, out: Uint8Array, next: number, w: Walk): readonly Member[] {
  spend(w, out.length)
  if (next >= b.length) return [member(out)]
  spend(w, b.length - next)
  return [member(out), { bytes: b.subarray(next), alias: true }]
}

/**
 * Whether bytes the directory parser rejected are still a ZIP: they open with a local header (a cut download), or an end
 * record closes them (a self-extracting stub or other prefix, a duplicate name, a header mismatch).
 */
function isRejectedZip(b: Buffer, detail: ZipDirectoryReject): boolean {
  if (b.indexOf(ZIP_MAGIC) === 0) return true
  const hasEndRecord = detail !== 'eocd_missing' && detail !== 'too_short'
  return hasEndRecord && b.length > ZIP_EMPTY_ARCHIVE_BYTES
}

/** `null`: the bytes are no ZIP. */
function zipMembers(b: Buffer, w: Walk): readonly Member[] | null {
  const dir = parseZipDirectory(b)
  if (!dir.ok) return isRejectedZip(b, dir.detail) ? unscannable() : null
  if (dir.zip64) return unscannable()
  return dir.entries.map(e => {
    if (e.flags & ZIP_ENCRYPTED_FLAGS) return unscannable()
    if (e.method === ZIP_STORED) {
      spend(w, e.dataEnd - e.dataStart)
      return member(b.subarray(e.dataStart, e.dataEnd))
    }
    if (e.method !== ZIP_DEFLATE) return unscannable()
    const inflated = inflateRaw(b, e.dataStart, e.dataEnd, w.remaining)
    if (!inflated.ok) return unscannable()
    spend(w, inflated.out.length)
    return member(inflated.out)
  })
}

function pdfMembers(b: Buffer, w: Walk): readonly Member[] {
  const pdf = pdfStreams(b, w.remaining)
  if (!pdf.ok) return unscannable()
  for (const s of [...pdf.inflated, ...pdf.plain]) spend(w, s.length)
  return [...pdf.inflated.map(member), ...pdf.plain.map(bytes => ({ bytes, alias: true }))]
}

/**
 * A zlib stream. Its two header bytes also open ordinary binary (a protobuf varint field), so a failed inflate means a
 * broken zlib stream only behind the usual `78` header or once it outgrew the budget.
 */
function zlibMembers(b: Buffer, w: Walk): readonly Member[] | null {
  if (b.length < 2 || b.readUInt16BE(0) % 31 !== 0) return null
  const z = zlibInflate(b, 0, b.length, w.remaining)
  if (z.ok) return streamMembers(b, z.out, z.next, w)
  return b[0] === ZLIB_CMF || z.reason === 'over_limit' ? unscannable() : null
}

/** What `info: true` returns (the Node types still say `Buffer`); the engine counts the input bytes it read. */
interface InfoResult {
  readonly buffer: Uint8Array
  readonly engine: { readonly bytesWritten: number }
}
const isInfoResult = (r: object): r is InfoResult => 'engine' in r && 'buffer' in r

/** A brotli stream; only one that decodes to its end and holds bytes counts, since the format has no magic. */
function brotliMembers(b: Buffer, w: Walk): readonly Member[] | null {
  let decoded: object
  try {
    decoded = brotliDecompressSync(b, { maxOutputLength: Math.max(1, w.remaining), info: true })
  } catch (e) {
    // Any other decoder error says the bytes are no brotli stream.
    return (e as NodeJS.ErrnoException).code === 'ERR_BUFFER_TOO_LARGE' ? unscannable() : null
  }
  if (!isInfoResult(decoded)) throw new TypeError('brotli decode returned no engine')
  if (decoded.buffer.length === 0) return null
  return streamMembers(b, decoded.buffer, decoded.engine.bytesWritten, w)
}

/** The members of `bytes`; empty when it is no container. */
function membersOf(bytes: Uint8Array, w: Walk): readonly Member[] {
  const b = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  if (isGzipMagic(b)) {
    const out = gunzip(b, w.remaining)
    if (!out.ok) return unscannable()
    spend(w, out.out.length)
    return [member(out.out)]
  }
  if (isTarHeader(b)) {
    const tar = parseTar(b)
    if (!tar.ok) return unscannable()
    for (const m of tar.members) spend(w, m.data.length)
    return tar.members.map(m => member(m.data))
  }
  const zip = zipMembers(b, w)
  if (zip !== null) return zip
  if (isPdf(b)) return pdfMembers(b, w)
  // Text is no compressed stream, whatever its first letters are (`x^2`).
  if (!isBinaryResource(b)) return []
  const stream = zlibMembers(b, w) ?? brotliMembers(b, w)
  if (stream !== null) return stream
  // A local file header with no directory: a ZIP cut behind a preamble, its members unread.
  return b.includes(ZIP_MAGIC) ? unscannable() : []
}

/**
 * Pre-order walk on an explicit stack: depth costs heap, never JS stack, so a self-reproducing archive (a gzip / ZIP
 * quine decodes to itself on every level) runs until the shared budget throws `unscannable` instead of a `RangeError`.
 */
function walk(b: Uint8Array, w: Walk): void {
  const stack: { readonly members: readonly Member[]; next: number }[] = [
    { members: membersOf(b, w), next: 0 },
  ]
  for (let top = stack.at(-1); top; top = stack.at(-1)) {
    const m = top.members[top.next++]
    if (m === undefined) {
      stack.pop()
      continue
    }
    if (!m.alias) w.views.push(m.bytes)
    stack.push({ members: membersOf(m.bytes, w), next: 0 })
  }
}

/** Every (nested) archive member's exact bytes within `limit` decoded bytes; any doubt is `unscannable`. */
export function archiveMemberBytes(bytes: Uint8Array, limit: number): ArchiveMemberScan {
  const w: Walk = { remaining: limit, views: [] }
  try {
    walk(bytes, w)
  } catch (e) {
    if (e instanceof Unscannable) return { kind: 'unscannable' }
    throw e
  }
  return { kind: 'members', views: w.views }
}
