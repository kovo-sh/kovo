/**
 * In-memory `archive.zip` / `archive.tar` builders of the proof-script sandbox (`layer: verify`), split out of
 * `prove-sandbox-binary.ts`: stored ZIP and POSIX ustar bodies sized against `requestBodyBytes` before allocation.
 *
 * Both builders are deterministic, so the bytes of an archive they built ARE its recipe: {@link remapHostArchive} reads
 * the entries back, and only when rebuilding them reproduces the very same bytes does it map each entry and build the
 * archive again (fresh CRCs, sizes, offsets and header checksums). Any other archive is not one of these: `undefined`.
 */
import { isUint8Array } from 'node:util/types'
import { crc32 } from 'node:zlib'

import { flatMapResult, isErr, ok, type Result } from '../../core/fx/result.ts'
import { type BodyNotBuilt, bodyNotBuilt, withinBodyBound } from './prove-http-body.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { hostBytes } from './prove-sandbox-host-bytes.ts'

/** One archive entry: the exact caller-chosen name bytes (UTF-8, never normalized) and its data bytes. */
interface ArchiveEntryBytes {
  readonly name: Buffer
  readonly data: Buffer
}

/** Per-entry and trailer byte cost of one archive format (sized BEFORE any allocation). */
interface ArchiveLayout {
  readonly what: string
  readonly entryBytes: (nameBytes: number, dataBytes: number) => number
  readonly trailerBytes: number
}

const ZIP_LOCAL_MAGIC = 0x04034b50
const ZIP_LOCAL_HEADER_BYTES = 30
const ZIP_CENTRAL_HEADER_BYTES = 46
const ZIP_EOCD_BYTES = 22
const TAR_BLOCK_BYTES = 512
const tarPaddedBytes = (n: number) => Math.ceil(n / TAR_BLOCK_BYTES) * TAR_BLOCK_BYTES

export const ZIP_LAYOUT: ArchiveLayout = {
  what: 'archive.zip',
  entryBytes: (name, data) => ZIP_LOCAL_HEADER_BYTES + ZIP_CENTRAL_HEADER_BYTES + 2 * name + data,
  trailerBytes: ZIP_EOCD_BYTES,
}
export const TAR_LAYOUT: ArchiveLayout = {
  what: 'archive.tar',
  entryBytes: (_name, data) => TAR_BLOCK_BYTES + tarPaddedBytes(data),
  trailerBytes: 2 * TAR_BLOCK_BYTES,
}

/**
 * Realm-normalized `{ name, data }` entries as host bytes. The archive is an in-memory request body, so its exact
 * size is checked against `requestBodyBytes` from the entry lengths before any name / data / archive bytes are
 * allocated: an oversized archive fails closed (`request_body_too_large`) instead of growing host memory.
 */
export function archiveEntriesOf(
  raw: unknown,
  layout: ArchiveLayout,
): Result<ArchiveEntryBytes[], BodyNotBuilt> {
  if (!Array.isArray(raw)) throw new TypeError(`${layout.what}: entries must be an array`)
  const max = PROVE_SCRIPT_IO_BUDGETS.requestBodyBytes
  const entries: { readonly name: string; readonly data: string | Uint8Array }[] = []
  let total = layout.trailerBytes
  for (let i = 0; i < raw.length; i++) {
    const e = raw[i] as { readonly name: unknown; readonly data: unknown }
    if (typeof e.name !== 'string' || (typeof e.data !== 'string' && !isUint8Array(e.data))) {
      throw new TypeError(
        `${layout.what} entry ${i} must be { name: string, data: string | bytes }`,
      )
    }
    const dataBytes =
      typeof e.data === 'string' ? Buffer.byteLength(e.data, 'utf8') : e.data.byteLength
    total += layout.entryBytes(Buffer.byteLength(e.name, 'utf8'), dataBytes)
    if (total > max) {
      return bodyNotBuilt(
        'request_body_too_large',
        `${layout.what}: the archive exceeds the ${max}-byte in-memory request body bound at entry ${i}`,
      )
    }
    entries.push({ name: e.name, data: e.data })
  }
  return ok(
    entries.map(e => ({
      name: Buffer.from(e.name, 'utf8'),
      data: typeof e.data === 'string' ? Buffer.from(e.data, 'utf8') : hostBytes(e.data),
    })),
  )
}

const entryRefused = (what: string, i: number, problem: string) =>
  bodyNotBuilt('sandbox_api_misuse', `${what} entry ${i}: ${problem}`)

/** DOS date 1980-01-01 (the ZIP epoch) at 00:00: a fixed timestamp keeps the archive byte-deterministic. */
const ZIP_DOS_DATE_EPOCH = (1 << 5) | 1
/** General-purpose flag bit 11: the entry name is UTF-8. */
const ZIP_FLAG_UTF8_NAME = 0x0800
/** Version needed to extract a stored entry (1.0) / version made by (2.0, MS-DOS attributes). */
const [ZIP_VERSION_STORED, ZIP_VERSION_MADE_BY] = [10, 20]

/** The fields local and central headers share: version needed .. extra-field length (26 bytes). */
function writeZipEntryFields(out: Buffer, at: number, e: ArchiveEntryBytes, crc: number): number {
  let o = out.writeUInt16LE(ZIP_VERSION_STORED, at)
  o = out.writeUInt16LE(e.name.some(b => b > 0x7f) ? ZIP_FLAG_UTF8_NAME : 0, o)
  o = out.writeUInt16LE(0, o) // method 0: stored (the entry bytes are the data, uncompressed)
  o = out.writeUInt16LE(0, o) // DOS time 00:00:00
  o = out.writeUInt16LE(ZIP_DOS_DATE_EPOCH, o)
  o = out.writeUInt32LE(crc, o)
  o = out.writeUInt32LE(e.data.length, o)
  o = out.writeUInt32LE(e.data.length, o)
  o = out.writeUInt16LE(e.name.length, o)
  return out.writeUInt16LE(0, o) // extra-field length
}

/** A stored (uncompressed) ZIP: local headers + data, central directory, end-of-central-directory record. */
export function buildZipArchive(
  entries: readonly ArchiveEntryBytes[],
): Result<Buffer, BodyNotBuilt> {
  // ZIP's u16 entry-count / name-length fields (no ZIP64): a value that does not fit is refused, never wrapped.
  if (entries.length > 0xffff) return entryRefused('archive.zip', 0xffff, 'more than 65535 entries')
  const tooLong = entries.findIndex(e => e.name.length > 0xffff)
  if (tooLong !== -1) return entryRefused('archive.zip', tooLong, 'name exceeds 65535 bytes')
  const size = entries.reduce((n, e) => n + ZIP_LAYOUT.entryBytes(e.name.length, e.data.length), 0)
  const out = Buffer.alloc(size + ZIP_EOCD_BYTES)
  const crcs = entries.map(e => crc32(e.data))
  const offsets: number[] = []
  let at = 0
  entries.forEach((e, i) => {
    offsets.push(at)
    at = writeZipEntryFields(out, out.writeUInt32LE(ZIP_LOCAL_MAGIC, at), e, crcs[i]!)
    at += e.name.copy(out, at)
    at += e.data.copy(out, at)
  })
  const centralAt = at
  entries.forEach((e, i) => {
    at = out.writeUInt16LE(ZIP_VERSION_MADE_BY, out.writeUInt32LE(0x02014b50, at))
    at = writeZipEntryFields(out, at, e, crcs[i]!)
    // comment length, disk number start, internal attributes (u16 each); external attributes (u32): all zero
    at = out.writeUInt32LE(offsets[i]!, at + 2 + 2 + 2 + 4)
    at += e.name.copy(out, at)
  })
  const centralBytes = at - centralAt
  at = out.writeUInt32LE(0x06054b50, at)
  at = out.writeUInt16LE(entries.length, at + 2 + 2) // this disk / central-directory disk: 0
  at = out.writeUInt16LE(entries.length, at)
  at = out.writeUInt32LE(centralBytes, at)
  out.writeUInt32LE(centralAt, at) // central directory offset; comment length stays 0
  return ok(out)
}

/** POSIX ustar `name` / `prefix` split of an exact path (`prefix + '/' + name`); `undefined` when none fits. */
function ustarPathOf(path: Buffer): { readonly name: Buffer; readonly prefix: Buffer } | undefined {
  if (path.length <= 100) return { name: path, prefix: Buffer.alloc(0) }
  for (let s = Math.max(1, path.length - 101); s <= Math.min(155, path.length - 2); s++) {
    if (path[s] === 0x2f) return { name: path.subarray(s + 1), prefix: path.subarray(0, s) }
  }
  return undefined
}

const octal = (n: number, digits: number) => `${n.toString(8).padStart(digits, '0')}\0`

/** One 512-byte ustar header for a regular file (mode 0644, uid / gid / mtime 0: byte-deterministic). */
function ustarHeader(e: ArchiveEntryBytes, i: number): Result<Buffer, BodyNotBuilt> {
  if (e.name.includes(0)) return entryRefused('archive.tar', i, 'a ustar name cannot contain NUL')
  const path = ustarPathOf(e.name)
  if (path === undefined) {
    return entryRefused(
      'archive.tar',
      i,
      `the ${e.name.length}-byte name has no '/' splitting it into a <=155-byte ustar prefix + <=100-byte name`,
    )
  }
  const h = Buffer.alloc(TAR_BLOCK_BYTES)
  path.name.copy(h, 0)
  h.write(`${octal(0o644, 7)}${octal(0, 7)}${octal(0, 7)}`, 100, 'latin1') // mode, uid, gid
  h.write(`${octal(e.data.length, 11)}${octal(0, 11)}`, 124, 'latin1') // size, mtime
  h.fill(0x20, 148, 156) // checksum is summed with its own field as eight spaces
  h.write('0', 156, 'latin1') // typeflag: regular file
  h.write('ustar\x0000', 257, 'latin1') // magic "ustar\0" + version "00"
  path.prefix.copy(h, 345)
  let sum = 0
  for (const b of h) sum += b
  h.write(`${octal(sum, 6)} `, 148, 'latin1')
  return ok(h)
}

/** A POSIX ustar archive: header + 512-padded data per entry, then two zero end-of-archive blocks. */
export function buildTarArchive(
  entries: readonly ArchiveEntryBytes[],
): Result<Buffer, BodyNotBuilt> {
  const headers: Buffer[] = []
  for (const [i, e] of entries.entries()) {
    const header = ustarHeader(e, i)
    if (isErr(header)) return header
    headers.push(header.value)
  }
  const size = entries.reduce((n, e) => n + TAR_LAYOUT.entryBytes(e.name.length, e.data.length), 0)
  const out = Buffer.alloc(size + TAR_LAYOUT.trailerBytes)
  let at = 0
  entries.forEach((e, i) => {
    at += headers[i]!.copy(out, at)
    e.data.copy(out, at)
    at += tarPaddedBytes(e.data.length)
  })
  return ok(out)
}

/** The entries of a stored ZIP this module may have built, read off its local headers (untrusted until rebuilt). */
function zipEntriesOf(b: Buffer): ArchiveEntryBytes[] {
  const entries: ArchiveEntryBytes[] = []
  let at = 0
  while (at + ZIP_LOCAL_HEADER_BYTES <= b.length && b.readUInt32LE(at) === ZIP_LOCAL_MAGIC) {
    const dataBytes = b.readUInt32LE(at + 18)
    const nameAt = at + ZIP_LOCAL_HEADER_BYTES
    const dataAt = nameAt + b.readUInt16LE(at + 26)
    at = dataAt + dataBytes
    entries.push({ name: b.subarray(nameAt, dataAt), data: b.subarray(dataAt, at) })
  }
  return entries
}

/** A NUL-terminated (or full-width) ustar header field. */
function ustarField(b: Buffer, at: number, width: number): Buffer {
  const field = b.subarray(at, at + width)
  const end = field.indexOf(0)
  return end === -1 ? field : field.subarray(0, end)
}

/** The entries of a ustar archive this module may have built (untrusted until rebuilt). */
function tarEntriesOf(b: Buffer): ArchiveEntryBytes[] {
  const entries: ArchiveEntryBytes[] = []
  let at = 0
  while (at + TAR_BLOCK_BYTES <= b.length && b.toString('latin1', at + 257, at + 262) === 'ustar') {
    const dataBytes = Number.parseInt(ustarField(b, at + 124, 12).toString('latin1'), 8)
    if (!Number.isSafeInteger(dataBytes) || dataBytes < 0) return []
    const prefix = ustarField(b, at + 345, 155)
    const name = ustarField(b, at, 100)
    const dataAt = at + TAR_BLOCK_BYTES
    entries.push({
      name: prefix.length === 0 ? name : Buffer.concat([prefix, Buffer.from('/'), name]),
      data: b.subarray(dataAt, dataAt + dataBytes),
    })
    at = dataAt + tarPaddedBytes(dataBytes)
  }
  return entries
}

/** The two formats this module builds: read back, exact size, and build. */
const HOST_ARCHIVES = [
  { layout: ZIP_LAYOUT, read: zipEntriesOf, build: buildZipArchive },
  { layout: TAR_LAYOUT, read: tarEntriesOf, build: buildTarArchive },
] as const

const archiveBytesOf = (layout: ArchiveLayout, entries: readonly ArchiveEntryBytes[]): number =>
  entries.reduce((n, e) => n + layout.entryBytes(e.name.length, e.data.length), layout.trailerBytes)

/**
 * `archive` rebuilt with every entry name and data mapped by `map`, or `undefined` when its bytes are not exactly what
 * `archive.zip` / `archive.tar` builds from its own entries (see the module header). An entry the format cannot hold, or
 * an archive past the request body bound, is refused by name; the first entry `map` cannot build ends it.
 */
export function remapHostArchive(
  archive: Buffer,
  map: (bytes: Buffer) => Result<Buffer, BodyNotBuilt>,
): Result<Buffer, BodyNotBuilt> | undefined {
  for (const { layout, read, build } of HOST_ARCHIVES) {
    const entries = read(archive)
    // The exact size first: a body that only starts like an archive is never rebuilt.
    if (entries.length === 0 || archiveBytesOf(layout, entries) !== archive.length) continue
    const again = build(entries)
    if (isErr(again) || !again.value.equals(archive)) continue
    const mapped: ArchiveEntryBytes[] = []
    for (const e of entries) {
      const name = map(e.name)
      if (isErr(name)) return name
      const data = map(e.data)
      if (isErr(data)) return data
      mapped.push({ name: name.value, data: data.value })
    }
    return flatMapResult(withinBodyBound(archiveBytesOf(layout, mapped)), () => build(mapped))
  }
  return undefined
}
