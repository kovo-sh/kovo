/**
 * Wire archive members (R3-05 confirmation kernel; pure, sync, fail-closed): ZIP, gzip (RFC 1952) and ustar / pax tar
 * bodies decode through the shared `core/http` codecs (`zip-directory.ts`, `inflate.ts`, `archive-gzip.ts`,
 * `archive-tar.ts`) into path-keyed text members (`!zip:"<entry>"`, `!gzip`, `!tar:"<entry>"`, nested by
 * concatenation, e.g. `!gzip!tar:"a.csv"`).
 *
 * One decrementing decoded-byte budget ({@link KERNEL_ARCHIVE_MAX_DECODED_BYTES}) is shared by every decode of one
 * body, and archives nest at most {@link KERNEL_ARCHIVE_MAX_DEPTH} deep; there is no compression-ratio heuristic. A
 * member is text only when its bytes are fatal UTF-8; every other member is listed in the required `opaqueMembers`
 * (`binary` bytes, or an archive past the depth ceiling: `nested_depth`), so a reader can never mistake "nothing seen"
 * for "nothing there".
 * A truncated stream or a decode past the budget is `truncated`; any structural doubt is `undecodable`: never a partial
 * member list. The `file_boundary` archive oracle reads the same ZIP directory through {@link parseZipBoundary}.
 */
import { gunzip, isGzipMagic } from '../core/http/archive-gzip.ts'
import { isTarHeader, parseTar } from '../core/http/archive-tar.ts'
import { crc32, inflateRaw } from '../core/http/inflate.ts'
import { parseZipDirectory, strictUtf8 } from '../core/http/zip-directory.ts'

/** Decoded bytes (archive members + PDF Flate streams) per response body (kernel member, like `KERNEL_JSON_WALK_*`). */
export const KERNEL_ARCHIVE_MAX_DECODED_BYTES = 32 * 1024 * 1024 // kovo-cap: physical: binary export inflate (zip-bomb) ceiling per response
/** Archive nesting read per body (`.tar.gz`, a ZIP inside a ZIP); deeper archives stay opaque members. */
const KERNEL_ARCHIVE_MAX_DEPTH = 2 // kovo-cap: physical: nested archive (recursive bomb) depth ceiling per response

export type ArchiveFormat = 'zip' | 'gzip' | 'tar'
/** One fatal-UTF-8 member: its nested `!` path and decoded text. */
export interface ArchiveTextMember {
  readonly path: string
  readonly text: string
}
/** A member the kernel did not read as text: non-UTF-8 bytes, or an archive nested past the depth ceiling. */
export interface OpaqueArchiveMember {
  readonly path: string
  readonly reason: 'binary' | 'nested_depth'
}
export type ArchiveMembers =
  | {
      readonly kind: 'members'
      readonly texts: readonly ArchiveTextMember[]
      readonly opaqueMembers: readonly OpaqueArchiveMember[]
    }
  | { readonly kind: 'truncated' | 'undecodable' }

const ZIP_MAGIC = [0x50, 0x4b, 0x03, 0x04]
/** The archive format `b` opens with, or `null` (not an archive). */
export function archiveFormat(b: Uint8Array): ArchiveFormat | null {
  if (ZIP_MAGIC.every((c, k) => b[k] === c)) return 'zip'
  if (isGzipMagic(b)) return 'gzip'
  return isTarHeader(b) ? 'tar' : null
}

type Verdict = 'truncated' | 'undecodable'
class ArchiveReject extends Error {
  readonly verdict: Verdict
  constructor(verdict: Verdict) {
    super(verdict)
    this.verdict = verdict
  }
}
const reject = (verdict: Verdict): never => {
  throw new ArchiveReject(verdict)
}

interface Walk {
  remaining: number
  readonly texts: ArchiveTextMember[]
  readonly opaque: OpaqueArchiveMember[]
}
const spend = (w: Walk, n: number): void => {
  if (n > w.remaining) reject('truncated')
  w.remaining -= n
}

/**
 * Every ZIP entry's exact bytes: encrypted entries, codecs other than stored / deflate, a stored entry whose sizes
 * differ and ZIP64 saturation stay out of the lossless projection; each entry inflates to exactly its declared size
 * and passes its CRC-32. A missing EOCD is a truncated download.
 */
function zipMembers(b: Uint8Array, w: Walk): readonly (readonly [string, Uint8Array])[] {
  const dir = parseZipDirectory(b)
  if (!dir.ok)
    return reject(
      dir.detail === 'eocd_missing' || dir.detail === 'too_short' ? 'truncated' : 'undecodable',
    )
  if (dir.zip64) reject('undecodable')
  for (const e of dir.entries)
    if (
      e.flags & 0x41 ||
      (e.method !== 0 && e.method !== 8) ||
      (e.method === 0 && e.csize !== e.usize)
    )
      reject('undecodable')
  spend(
    w,
    dir.entries.reduce((n, e) => n + e.usize, 0),
  )
  return dir.entries.map(e => {
    let data = b.subarray(e.dataStart, e.dataEnd)
    if (e.method === 8) {
      const inflated = inflateRaw(b, e.dataStart, e.dataEnd, e.usize)
      if (!inflated.ok) reject(inflated.reason === 'truncated' ? 'truncated' : 'undecodable')
      else if (inflated.out.length !== e.usize || inflated.next !== e.dataEnd) reject('undecodable')
      else data = inflated.out
    }
    if (crc32(data) !== e.crc) reject('undecodable')
    return [`!zip:${JSON.stringify(e.name)}`, data] as const
  })
}
function gzipMember(b: Uint8Array, w: Walk): readonly (readonly [string, Uint8Array])[] {
  const out = gunzip(b, w.remaining)
  if (!out.ok) return reject(out.reason === 'malformed' ? 'undecodable' : 'truncated')
  spend(w, out.out.length)
  return [['!gzip', out.out]]
}
function tarMembers(b: Uint8Array): readonly (readonly [string, Uint8Array])[] {
  const tar = parseTar(b)
  if (!tar.ok) return reject(tar.reason === 'truncated' ? 'truncated' : 'undecodable')
  return tar.members.map(m => [`!tar:${JSON.stringify(m.name)}`, m.data] as const)
}

function walk(b: Uint8Array, format: ArchiveFormat, prefix: string, depth: number, w: Walk): void {
  const members =
    format === 'zip' ? zipMembers(b, w) : format === 'gzip' ? gzipMember(b, w) : tarMembers(b)
  for (const [key, data] of members) {
    const path = `${prefix}${key}`,
      nested = archiveFormat(data)
    if (nested !== null && depth < KERNEL_ARCHIVE_MAX_DEPTH) {
      walk(data, nested, path, depth + 1, w)
      continue
    }
    if (nested !== null) {
      w.opaque.push(Object.freeze({ path, reason: 'nested_depth' as const }))
      continue
    }
    const text = strictUtf8(data)
    if (text === null) w.opaque.push(Object.freeze({ path, reason: 'binary' as const }))
    else if (text.trim()) w.texts.push(Object.freeze({ path, text }))
  }
}

/** Decode one archive body (format from {@link archiveFormat}) into its text and opaque members; any doubt rejects. */
export function archiveMembers(b: Uint8Array, format: ArchiveFormat): ArchiveMembers {
  const w: Walk = { remaining: KERNEL_ARCHIVE_MAX_DECODED_BYTES, texts: [], opaque: [] }
  try {
    walk(b, format, '', 1, w)
  } catch (e) {
    if (e instanceof ArchiveReject) return { kind: e.verdict }
    throw e
  }
  return Object.freeze({
    kind: 'members' as const,
    texts: Object.freeze(w.texts),
    opaqueMembers: Object.freeze(w.opaque),
  })
}

// ---- `file_boundary` archive entry-path view (C54-K4) over the same ZIP directory parser ----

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
const isAsciiAlpha = (c: number): boolean => (c | 32) >= 97 && (c | 32) <= 122
/** Escape check over cumulative depth from the archive root; `a/b/../c` stays inside. */
function archivePathEscapesRoot(p: string): boolean {
  if (p.startsWith('/') || (isAsciiAlpha(p.charCodeAt(0)) && p[1] === ':')) return true
  let depth = 0
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') continue
    depth += seg === '..' ? -1 : 1
    if (depth < 0) return true
  }
  return false
}
/** Parse a whole ZIP archive's entry paths through the shared directory parser; any structural doubt rejects. */
export function parseZipBoundary(bytes: Uint8Array): ZipBoundaryParse {
  const dir = parseZipDirectory(bytes)
  if (!dir.ok)
    return Object.freeze({
      ok: false as const,
      error: 'archive_invalid_zip' as const,
      detail: dir.detail,
    })
  const entries = dir.entries.map(e => {
    const normalizedPath = e.name.replaceAll('\\', '/')
    return Object.freeze({
      name: e.name,
      normalizedPath,
      escapesRoot: archivePathEscapesRoot(normalizedPath),
      localHeader: e.localHeader,
    })
  })
  return Object.freeze({ ok: true as const, entries: Object.freeze(entries) })
}
