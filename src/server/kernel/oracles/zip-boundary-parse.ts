/**
 * `file_boundary` `archive_entry_traversal` download admission (R3-05 kernel): control and variant downloads bind to one
 * protocol operation (C-BIND-2D); each archive parses pure / sync / fail-closed: EOCD (+ ZIP64 locator / record when a
 * field saturates), every central-directory (CD) header and its local file header (LFH); streamed (GP bit 3) entries use
 * CD values. Any doubt rejects: multi-disk, trailing / interleaved bytes, LFH name != CD name, malformed / duplicate extra
 * fields, NUL names, or a malformed / disagreeing Info-ZIP Unicode Path (`0x7075`). No invented caps: entries are bounded
 * by the 46-byte CD header floor, names by their u16 length.
 */
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'

// kovo-cap: physical:MAX_ZIP_EOCD_SCAN_BYTES — kernel-local mirror of the registered `run-safety-budgets.ts` ceiling
// (22-byte EOCD + u16 comment); the pure kernel may not import host budgets (window pinned by a max-comment archive test).
const ZIP_EOCD_SCAN_BYTES = 22 + 65_535
const CD_HEADER_BYTES = 46
const LFH_HEADER_BYTES = 30
const SIG_LFH = 0x04034b50
const SIG_CD = 0x02014b50
const SIG_EOCD = 0x06054b50
const SIG_Z64_EOCD = 0x06064b50
const SIG_Z64_LOC = 0x07064b50
const U16_MAX = 0xffff
const U32_MAX = 0xffffffff
const ZIP64_EXTRA = 0x0001
const UNICODE_PATH_EXTRA = 0x7075
const DRIVE_RE = /^[A-Za-z]:/

/** `name` as an extractor sees it (UTF-8 when valid, else Latin-1); `localHeader`: raw LFH + name (echo needle). */
export interface ZipBoundaryEntry {
  readonly name: string
  readonly normalizedPath: string // `\` folded to `/`
  readonly escapesRoot: boolean // absolute / drive-prefixed, or a `..` pops above the archive root
  readonly localHeader: Uint8Array
}
export type ZipBoundaryParse =
  | { readonly ok: true; readonly entries: readonly ZipBoundaryEntry[] }
  | { readonly ok: false; readonly error: 'archive_invalid_zip'; readonly detail: string }
class ZipReject extends Error {}
const malformed = (detail: string): never => {
  throw new ZipReject(detail)
}
const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, n) => {
  for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1
  return n >>> 0
})
function crc32(bytes: Uint8Array): number {
  let c = U32_MAX
  for (const b of bytes) c = CRC_TABLE[(c ^ b) & 0xff]! ^ (c >>> 8)
  return (c ^ U32_MAX) >>> 0
}
/** Strict UTF-8, or `null` (a replacement character, decoded or literal, is never trusted). */
const utf8 = (raw: Uint8Array): string | null => {
  const t = new TextDecoder().decode(raw)
  return t.includes('\uFFFD') ? null : t
}
/** Escape check over cumulative depth from the archive root; `a/b/../c` stays inside. */
function zipPathEscapesRoot(name: string): boolean {
  const p = name.replace(/\\/g, '/')
  if (p.startsWith('/') || DRIVE_RE.test(p)) return true
  let depth = 0
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') continue
    depth += seg === '..' ? -1 : 1
    if (depth < 0) return true
  }
  return false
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
/** Extra-field blocks (`id`, payload); the blocks must tile the field exactly and no id may repeat. */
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
  const path = utf8(field.subarray(5))
  if (path === null) malformed('unicode_path_not_utf8')
  if (path !== name) malformed('unicode_path_disagrees')
}
/** `cdEnd`: first byte after the CD (the ZIP64 record or the EOCD). */
type Quad = [number, number, number, number]
type Directory = { entries: number; cdOffset: number; cdSize: number; cdEnd: number }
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
    [disk, cdDisk, here, total].includes(U16_MAX) || [cdSize, cdOffset].includes(U32_MAX)
  if (!saturated) {
    if (disk !== 0 || cdDisk !== 0 || here !== total) malformed('multi_disk')
    return { entries: total, cdOffset, cdSize, cdEnd: eocd }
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
  if (eocdFields.some((v, n) => v !== (n < 4 ? U16_MAX : U32_MAX) && v !== z[n]))
    malformed('zip64_eocd_disagrees')
  return { entries: z[3]!, cdSize: z[4]!, cdOffset: z[5]!, cdEnd: rec }
}
function parseEntries(buf: Buffer, dir: Directory): ZipBoundaryEntry[] {
  const r = reader(buf)
  if (dir.cdOffset + dir.cdSize !== dir.cdEnd) malformed('cd_not_adjacent_to_eocd')
  if (dir.entries === 0 || dir.entries > Math.floor(buf.length / CD_HEADER_BYTES))
    malformed('entry_count_invalid')
  const entries: ZipBoundaryEntry[] = [],
    lfhSeen = new Set<number>()
  let at = dir.cdOffset
  for (let i = 0; i < dir.entries; i++) {
    if (r.u32(at) !== SIG_CD) malformed('cd_signature')
    const [flags, nameLen, extraLen, commentLen] = [8, 28, 30, 32].map(o => r.u16(at + o)) as Quad
    const raw = r.slice(at + CD_HEADER_BYTES, nameLen),
      cdExtra = extraFields(r.slice(at + CD_HEADER_BYTES + nameLen, extraLen))
    // ZIP64 extended fields appear, in this order, only for the saturated 32-bit / 16-bit CD values.
    const z64 = cdExtra.get(ZIP64_EXTRA),
      zr = z64 ? reader(z64) : null
    let zAt = 0
    const wide = (v: number, max: number, width: 4 | 8): number => {
      if (v !== max) return v
      if (!zr) return malformed('zip64_extra_missing')
      const out = width === 8 ? zr.u64(zAt) : zr.u32(zAt)
      zAt += width
      return out
    }
    wide(r.u32(at + 24), U32_MAX, 8)
    const csize = wide(r.u32(at + 20), U32_MAX, 8),
      lfh = wide(r.u32(at + 42), U32_MAX, 8),
      diskStart = wide(r.u16(at + 34), U16_MAX, 4)
    if (diskStart !== 0) malformed('multi_disk')
    if (nameLen === 0 || raw.includes(0)) malformed('name_empty_or_nul')
    const name = utf8(raw) ?? Buffer.from(raw).toString('latin1') // legacy names: ASCII path syntax unchanged
    checkUnicodePath(cdExtra.get(UNICODE_PATH_EXTRA), raw, name)
    if (lfhSeen.has(lfh)) malformed('lfh_shared')
    lfhSeen.add(lfh)
    if (r.u32(lfh) !== SIG_LFH) malformed('lfh_signature')
    const [lfFlags, lfNameLen, lfExtraLen] = [6, 26, 28].map(o => r.u16(lfh + o)) as Quad
    if ((lfFlags ^ flags) & 0x0809) malformed('lfh_cd_flag_mismatch') // encryption, streamed, UTF-8 name bits
    if (!r.slice(lfh + LFH_HEADER_BYTES, lfNameLen).equals(raw)) malformed('lfh_cd_name_mismatch')
    const lfExtra = extraFields(r.slice(lfh + LFH_HEADER_BYTES + lfNameLen, lfExtraLen))
    checkUnicodePath(lfExtra.get(UNICODE_PATH_EXTRA), raw, name)
    if (lfh + LFH_HEADER_BYTES + lfNameLen + lfExtraLen + csize > dir.cdOffset)
      malformed('entry_data_overlaps_cd')
    entries.push(
      Object.freeze({
        name,
        normalizedPath: name.replace(/\\/g, '/'),
        escapesRoot: zipPathEscapesRoot(name),
        localHeader: Uint8Array.from(r.slice(lfh, LFH_HEADER_BYTES + lfNameLen)),
      }),
    )
    at += CD_HEADER_BYTES + nameLen + extraLen + commentLen
  }
  if (at !== dir.cdEnd) malformed('cd_size_mismatch')
  return entries
}
/** C-BIND-2D: the benign control download decodes to the variant's protocol operation (`null` when bound). */
export function assessZipDownloadBinding(
  control: RecordedRequest,
  variant: RecordedRequest,
): 'control_operation_unbound' | 'control_operation_unobserved' | null {
  const op = bindEvidence([operationRequirement(control, variant)])
  if (op.bound) return null
  return evidenceBindingRejectSuffix(op) === 'operation_unbound'
    ? 'control_operation_unbound'
    : 'control_operation_unobserved'
}
/** Parse a whole ZIP archive; any structural doubt rejects the archive. */
export function parseZipBoundary(bytes: Uint8Array): ZipBoundaryParse {
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  try {
    const entries = parseEntries(buf, locateDirectory(buf))
    return Object.freeze({ ok: true as const, entries: Object.freeze(entries) })
  } catch (e) {
    if (!(e instanceof ZipReject) && !(e instanceof RangeError)) throw e
    const detail = e instanceof ZipReject ? e.message : 'out_of_bounds'
    return Object.freeze({ ok: false as const, error: 'archive_invalid_zip' as const, detail })
  }
}
