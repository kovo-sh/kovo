/**
 * The one ZIP directory parser (`layer: core`; pure, sync, fail-closed), shared by the `file_boundary` archive oracle
 * (`kernel/wire-archive-leaves.ts` entry-path view) and the binary export / archive leaf projection, so every caller
 * agrees on what a valid archive is. Parses the EOCD (+ ZIP64 locator / record when a field saturates), every
 * central-directory (CD) header and its local file header (LFH); streamed (GP bit 3) entries use CD values. Any doubt
 * rejects: multi-disk, trailing / interleaved bytes, LFH name / method / flags != CD, malformed / duplicate extra fields,
 * empty / NUL names, a malformed / disagreeing Info-ZIP Unicode Path (`0x7075`), a shared LFH, overlapping entry spans,
 * or a duplicate entry name (extractors disagree on which copy wins). No invented caps: entries are bounded by the
 * 46-byte CD header floor, names by their u16 length.
 */
import { crc32 } from './inflate.ts'

// kovo-cap: physical:MAX_ZIP_EOCD_SCAN_BYTES — kernel-local mirror of the registered `run-safety-budgets.ts` ceiling
// (22-byte EOCD + u16 comment); this pure kernel-closure codec may not import host budgets (window pinned by a max-comment archive test).
const ZIP_EOCD_SCAN_BYTES = 22 + 65_535
const CD_HEADER_BYTES = 46
const LFH_HEADER_BYTES = 30
const SIG_LFH = 0x04034b50
const SIG_CD = 0x02014b50
const SIG_EOCD = 0x06054b50
const SIG_DESCRIPTOR = 0x08074b50
const SIG_Z64_EOCD = 0x06064b50
const SIG_Z64_LOC = 0x07064b50
const U16_SATURATED = 0xffff
const U32_SATURATED = 0xffffffff
const ZIP64_EXTRA = 0x0001
const UNICODE_PATH_EXTRA = 0x7075

/** `name`: UTF-8 when valid, else Latin-1 (as an extractor sees it); `localHeader`: raw LFH + name; data span in bytes. */
export interface ZipDirectoryEntry {
  readonly name: string
  readonly flags: number
  readonly method: number
  readonly crc: number
  readonly csize: number
  readonly usize: number
  readonly localHeader: Uint8Array
  readonly dataStart: number
  readonly dataEnd: number
}
/** `eocd_missing` / `too_short`: no EOCD ends the bytes (a truncated download); every other detail is structural. */
export type ZipDirectoryReject =
  | 'cd_not_adjacent_to_eocd'
  | 'cd_signature'
  | 'cd_size_mismatch'
  | 'duplicate_entry_name'
  | 'duplicate_extra_field'
  | 'entry_count_invalid'
  | 'entry_data_overlaps_cd'
  | 'entry_spans_overlap'
  | 'eocd_missing'
  | 'lfh_cd_flag_mismatch'
  | 'lfh_cd_method_mismatch'
  | 'lfh_cd_name_mismatch'
  | 'lfh_shared'
  | 'lfh_signature'
  | 'multi_disk'
  | 'name_empty_or_nul'
  | 'out_of_bounds'
  | 'too_short'
  | 'u64_overflow'
  | 'unicode_path_crc_mismatch'
  | 'unicode_path_disagrees'
  | 'unicode_path_malformed'
  | 'unicode_path_not_utf8'
  | 'zip64_eocd_disagrees'
  | 'zip64_extra_missing'
  | 'zip64_locator_invalid'
  | 'zip64_record_invalid'

export type ZipDirectoryParse =
  | {
      readonly ok: true
      /** An EOCD or CD field saturated and was resolved through the ZIP64 record / extra field. */
      readonly zip64: boolean
      readonly entries: readonly ZipDirectoryEntry[]
    }
  | { readonly ok: false; readonly detail: ZipDirectoryReject }

class ZipReject extends Error {
  readonly detail: ZipDirectoryReject
  constructor(detail: ZipDirectoryReject) {
    super(detail)
    this.detail = detail
  }
}
const malformed = (detail: ZipDirectoryReject): never => {
  throw new ZipReject(detail)
}
const FATAL_UTF8 = new TextDecoder('utf-8', { fatal: true })
/** Fatal UTF-8 (BOM stripped), or `null`: an invalid sequence or a literal replacement character is never trusted. */
export const strictUtf8 = (raw: Uint8Array): string | null => {
  let t: string
  try {
    t = FATAL_UTF8.decode(raw)
  } catch {
    return null // invalid UTF-8 is a typed `null` (the caller's Latin-1 / opaque path), never a lossy decode
  }
  return t.includes('\uFFFD') ? null : t
}
const safeU64 = (v: bigint): number =>
  v > BigInt(Number.MAX_SAFE_INTEGER) ? malformed('u64_overflow') : Number(v)
function reader(buf: Buffer) {
  const need = (at: number, n: number): void => {
    if (!Number.isSafeInteger(at) || at < 0 || at + n > buf.length) malformed('out_of_bounds')
  }
  return {
    u16: (at: number) => (need(at, 2), buf.readUInt16LE(at)),
    u32: (at: number) => (need(at, 4), buf.readUInt32LE(at)),
    u64: (at: number) => (need(at, 8), safeU64(buf.readBigUInt64LE(at))),
    slice: (at: number, n: number) => (need(at, n), buf.subarray(at, at + n)),
  }
}
/** Extra-field blocks (`id`, data); the blocks must tile the field exactly and no id may repeat. */
function extraFields(extra: Buffer): ReadonlyMap<number, Buffer> {
  const r = reader(extra),
    out = new Map<number, Buffer>()
  for (let at = 0; at < extra.length;) {
    const id = r.u16(at),
      size = r.u16(at + 2)
    if (out.has(id)) malformed('duplicate_extra_field')
    out.set(id, r.slice(at + 4, size))
    at += 4 + size
  }
  return out
}
/** Info-ZIP Unicode Path (`0x7075`): version 1, CRC32 of the raw name, UTF-8 path equal to the decoded raw name. */
function checkUnicodePath(field: Buffer | undefined, raw: Buffer, name: string): void {
  if (field === undefined) return
  if (field.length < 5 || field[0] !== 1) malformed('unicode_path_malformed')
  if (field.readUInt32LE(1) !== crc32(raw)) malformed('unicode_path_crc_mismatch')
  const path = strictUtf8(field.subarray(5))
  if (path === null) malformed('unicode_path_not_utf8')
  if (path !== name) malformed('unicode_path_disagrees')
}
/** `cdEnd`: first byte after the CD (the ZIP64 record or the EOCD). */
type Quad = [number, number, number, number]
type Directory = {
  entries: number
  cdOffset: number
  cdSize: number
  cdEnd: number
  zip64: boolean
}
function locateDirectory(buf: Buffer): Directory {
  const r = reader(buf)
  if (buf.length < 22) malformed('too_short')
  const floor = Math.max(0, buf.length - ZIP_EOCD_SCAN_BYTES)
  let eocd = buf.length - 22
  const isEocd = (at: number): boolean =>
    buf.readUInt32LE(at) === SIG_EOCD && at + 22 + buf.readUInt16LE(at + 20) === buf.length
  while (eocd >= floor && !isEocd(eocd)) eocd--
  if (eocd < floor) malformed('eocd_missing')
  const [disk, cdDisk, here, total] = [4, 6, 8, 10].map(o => r.u16(eocd + o)) as Quad
  const [cdSize, cdOffset] = [r.u32(eocd + 12), r.u32(eocd + 16)]
  const saturated =
    [disk, cdDisk, here, total].includes(U16_SATURATED) ||
    [cdSize, cdOffset].includes(U32_SATURATED)
  if (!saturated) {
    if (disk !== 0 || cdDisk !== 0 || here !== total) malformed('multi_disk')
    return { entries: total, cdOffset, cdSize, cdEnd: eocd, zip64: false }
  }
  const loc = eocd - 20
  if (r.u32(loc) !== SIG_Z64_LOC || r.u32(loc + 4) !== 0 || r.u32(loc + 16) !== 1)
    malformed('zip64_locator_invalid')
  const rec = r.u64(loc + 8)
  if (r.u32(rec) !== SIG_Z64_EOCD || rec + 12 + r.u64(rec + 4) !== loc)
    malformed('zip64_record_invalid')
  const z = [0, 0, r.u64(rec + 24), r.u64(rec + 32), r.u64(rec + 40), r.u64(rec + 48)]
  if (r.u32(rec + 16) !== 0 || r.u32(rec + 20) !== 0 || z[2] !== z[3]) malformed('multi_disk')
  // Each non-saturated EOCD field must agree with its ZIP64 value (no 32- vs 64-bit reader differential).
  const eocdFields = [disk, cdDisk, here, total, cdSize, cdOffset]
  if (eocdFields.some((v, n) => v !== (n < 4 ? U16_SATURATED : U32_SATURATED) && v !== z[n]))
    malformed('zip64_eocd_disagrees')
  return { entries: z[3]!, cdSize: z[4]!, cdOffset: z[5]!, cdEnd: rec, zip64: true }
}
function parseEntries(buf: Buffer, dir: Directory): ZipDirectoryParse & { ok: true } {
  const r = reader(buf)
  if (dir.cdOffset + dir.cdSize !== dir.cdEnd) malformed('cd_not_adjacent_to_eocd')
  if (dir.entries === 0 || dir.entries > Math.floor(buf.length / CD_HEADER_BYTES))
    malformed('entry_count_invalid')
  const entries: ZipDirectoryEntry[] = [],
    lfhSeen = new Set<number>(),
    names = new Set<string>(),
    spans: (readonly [number, number])[] = []
  let at = dir.cdOffset,
    zip64 = dir.zip64
  for (let i = 0; i < dir.entries; i++) {
    if (r.u32(at) !== SIG_CD) malformed('cd_signature')
    const [flags, method, nameLen, extraLen] = [8, 10, 28, 30].map(o => r.u16(at + o)) as Quad
    const commentLen = r.u16(at + 32)
    const raw = r.slice(at + CD_HEADER_BYTES, nameLen),
      cdExtra = extraFields(r.slice(at + CD_HEADER_BYTES + nameLen, extraLen))
    // ZIP64 extended fields appear, in this order, only for the saturated 32-bit / 16-bit CD values.
    const z64 = cdExtra.get(ZIP64_EXTRA),
      zr = z64 ? reader(z64) : null
    let zAt = 0
    const wide = (v: number, max: number, width: 4 | 8): number => {
      if (v !== max) return v
      if (!zr) return malformed('zip64_extra_missing')
      zip64 = true
      const out = width === 8 ? zr.u64(zAt) : zr.u32(zAt)
      zAt += width
      return out
    }
    const usize = wide(r.u32(at + 24), U32_SATURATED, 8),
      csize = wide(r.u32(at + 20), U32_SATURATED, 8),
      lfh = wide(r.u32(at + 42), U32_SATURATED, 8),
      diskStart = wide(r.u16(at + 34), U16_SATURATED, 4)
    if (diskStart !== 0) malformed('multi_disk')
    if (nameLen === 0 || raw.includes(0)) malformed('name_empty_or_nul')
    const name = strictUtf8(raw) ?? Buffer.from(raw).toString('latin1') // legacy names: ASCII path syntax unchanged
    checkUnicodePath(cdExtra.get(UNICODE_PATH_EXTRA), raw, name)
    if (names.has(name)) malformed('duplicate_entry_name')
    names.add(name)
    if (lfhSeen.has(lfh)) malformed('lfh_shared')
    lfhSeen.add(lfh)
    if (r.u32(lfh) !== SIG_LFH) malformed('lfh_signature')
    const [lfFlags, lfMethod, lfNameLen, lfExtraLen] = [6, 8, 26, 28].map(o =>
      r.u16(lfh + o),
    ) as Quad
    if ((lfFlags ^ flags) & 0x0809) malformed('lfh_cd_flag_mismatch') // encryption, streamed, UTF-8 name bits
    if (lfMethod !== method) malformed('lfh_cd_method_mismatch')
    if (!r.slice(lfh + LFH_HEADER_BYTES, lfNameLen).equals(raw)) malformed('lfh_cd_name_mismatch')
    const lfExtra = extraFields(r.slice(lfh + LFH_HEADER_BYTES + lfNameLen, lfExtraLen))
    checkUnicodePath(lfExtra.get(UNICODE_PATH_EXTRA), raw, name)
    const dataStart = lfh + LFH_HEADER_BYTES + lfNameLen + lfExtraLen
    if (dataStart + csize > dir.cdOffset) malformed('entry_data_overlaps_cd')
    spans.push([lfh, dataStart + csize])
    entries.push(
      Object.freeze({
        name,
        flags,
        method,
        crc: r.u32(at + 16),
        csize,
        usize,
        localHeader: Uint8Array.from(r.slice(lfh, LFH_HEADER_BYTES + lfNameLen)),
        dataStart,
        dataEnd: dataStart + csize,
      }),
    )
    at += CD_HEADER_BYTES + nameLen + extraLen + commentLen
  }
  if (at !== dir.cdEnd) malformed('cd_size_mismatch')
  // Each entry owns [LFH, data end): one byte read by two entries is a reader differential (and a zip-bomb shape).
  spans.sort((x, y) => x[0] - y[0])
  for (let k = 1; k < spans.length; k++)
    if (spans[k]![0] < spans[k - 1]![1]) malformed('entry_spans_overlap')
  return { ok: true, zip64, entries: Object.freeze(entries) }
}
/** The little-endian `u32` run at `from` spells exactly `values`. */
const u32sAt = (buf: Buffer, from: number, values: readonly number[]): boolean =>
  values.every((v, k) => buf.readUInt32LE(from + 4 * k) === v)

/**
 * A standard extra field whose bytes are all fixed-structure numbers (an extractor reads no text from them): extended
 * timestamp, Info-ZIP Unix ids and times, NTFS times. The Unicode Path is text already proven equal to the entry name.
 */
function isStructuralExtra(id: number, f: Buffer): boolean {
  switch (id) {
    case UNICODE_PATH_EXTRA:
      return true
    case 0x5455: // flags, then up to three 4-byte times (the CD copy keeps only the first)
      return f.length >= 1 && f.length <= 13 && f.length % 4 === 1 && f[0]! <= 7
    case 0x7875: {
      // version 1, then a sized uid and a sized gid that tile the field
      if (f.length < 3 || f.length > 15 || f[0] !== 1) return false
      const gidAt = 2 + f[1]!
      return gidAt < f.length && gidAt + 1 + f[gidAt]! === f.length
    }
    case 0x5855: // access and modification times, then an optional 16-bit uid and gid
      return f.length === 8 || f.length === 12
    case 0x000a: // reserved, then attribute 1 with three 8-byte times
      return f.length === 32 && u32sAt(f, 0, [0, 0x00180001])
    default:
      return false
  }
}

/**
 * P71-1: every text the container of a ZIP itself carries (entry names, entry comments, the archive comment), or `null`
 * when any byte outside the member data is not accounted for: a gap other than an exact data descriptor, an unknown
 * extra field, a name or comment that is not UTF-8, local header sizes that disagree with the directory, or ZIP64.
 */
export function zipContainerTexts(bytes: Uint8Array): readonly string[] | null {
  const parsed = parseZipDirectory(bytes)
  if (!parsed.ok || parsed.zip64) return null
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const dir = locateDirectory(buf),
    texts: string[] = [],
    spans: { readonly start: number; readonly entry: ZipDirectoryEntry }[] = []
  const addText = (raw: Buffer): boolean => {
    const text = strictUtf8(raw)
    if (text !== null) texts.push(text)
    return text !== null
  }
  const structural = (extra: Buffer): boolean =>
    [...extraFields(extra)].every(([id, f]) => isStructuralExtra(id, f))
  let at = dir.cdOffset
  for (const entry of parsed.entries) {
    const nameEnd = at + CD_HEADER_BYTES + buf.readUInt16LE(at + 28),
      extraEnd = nameEnd + buf.readUInt16LE(at + 30),
      end = extraEnd + buf.readUInt16LE(at + 32),
      start = buf.readUInt32LE(at + 42)
    const { crc, csize, usize, dataStart } = entry
    if (!addText(buf.subarray(at + CD_HEADER_BYTES, nameEnd))) return null
    if (!addText(buf.subarray(extraEnd, end))) return null
    const localExtra = buf.subarray(dataStart - buf.readUInt16LE(start + 28), dataStart)
    if (!structural(buf.subarray(nameEnd, extraEnd)) || !structural(localExtra)) return null
    // A streamed entry may leave its local CRC and sizes zero: its data descriptor or the directory holds them.
    const streamedZeros = (entry.flags & 0x08) !== 0 && u32sAt(buf, start + 14, [0, 0, 0])
    if (!streamedZeros && !u32sAt(buf, start + 14, [crc, csize, usize])) return null
    spans.push({ start, entry })
    at = end
  }
  if (!addText(buf.subarray(dir.cdEnd + 22))) return null
  // The local entries tile `[0, cdOffset)`: no byte belongs to no entry.
  spans.sort((x, y) => x.start - y.start)
  if (spans[0]?.start !== 0) return null
  for (const [k, { entry }] of spans.entries()) {
    const { crc, csize, usize, dataEnd } = entry
    const gap = (spans[k + 1]?.start ?? dir.cdOffset) - dataEnd
    if (gap === 0) continue
    const sizes = [crc, csize, usize]
    const descriptor = gap === 12 ? sizes : gap === 16 ? [SIG_DESCRIPTOR, ...sizes] : null
    if (!(entry.flags & 0x08) || descriptor === null || !u32sAt(buf, dataEnd, descriptor))
      return null
  }
  return Object.freeze(texts)
}
/** Parse a whole ZIP archive's directory; any structural doubt rejects the archive. */
export function parseZipDirectory(bytes: Uint8Array): ZipDirectoryParse {
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  try {
    return Object.freeze(parseEntries(buf, locateDirectory(buf)))
  } catch (e) {
    if (!(e instanceof ZipReject) && !(e instanceof RangeError)) throw e
    const detail = e instanceof ZipReject ? e.detail : 'out_of_bounds'
    return Object.freeze({ ok: false as const, detail })
  }
}
