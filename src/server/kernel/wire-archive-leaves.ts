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
import { parseZipDirectory, strictUtf8, zipContainerTexts } from '../core/http/zip-directory.ts'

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
  /** P71-1 absence proof only: every text surface, container texts and blank members included. */
  readonly surfaces: string[] | null
}
/** Under the absence proof a container must account for all its bytes: `null` texts reject the body. */
const addContainerTexts = (w: Walk, texts: () => readonly string[] | null): void => {
  if (w.surfaces === null) return
  for (const t of texts() ?? reject('undecodable')) w.surfaces.push(t)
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
  addContainerTexts(w, () => zipContainerTexts(b))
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
  addContainerTexts(w, () => out.headerTexts)
  spend(w, out.out.length)
  return [['!gzip', out.out]]
}
function tarMembers(b: Uint8Array, w: Walk): readonly (readonly [string, Uint8Array])[] {
  const tar = parseTar(b)
  if (!tar.ok) return reject(tar.reason === 'truncated' ? 'truncated' : 'undecodable')
  addContainerTexts(w, () => tar.headerTexts)
  return tar.members.map(m => [`!tar:${JSON.stringify(m.name)}`, m.data] as const)
}

function walk(b: Uint8Array, format: ArchiveFormat, prefix: string, depth: number, w: Walk): void {
  const members =
    format === 'zip' ? zipMembers(b, w) : format === 'gzip' ? gzipMember(b, w) : tarMembers(b, w)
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
    if (text !== null) w.surfaces?.push(text)
    if (text === null) w.opaque.push(Object.freeze({ path, reason: 'binary' as const }))
    else if (text.trim()) w.texts.push(Object.freeze({ path, text }))
  }
}

/** Decode one archive body (format from {@link archiveFormat}) into its text and opaque members; any doubt rejects. */
export function archiveMembers(b: Uint8Array, format: ArchiveFormat): ArchiveMembers {
  const w: Walk = {
    remaining: KERNEL_ARCHIVE_MAX_DECODED_BYTES,
    texts: [],
    opaque: [],
    surfaces: null,
  }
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

export type ArchiveSurfaces =
  | { readonly kind: 'surfaces'; readonly surfaces: readonly string[] }
  | { readonly kind: 'opaque' }
/**
 * P71-1: every text surface of one archive body (each member's whole text, blank ones included, and every container
 * text: names, comments, link and owner names, pax records), for a reader that must prove a value ABSENT. `opaque` on
 * any member not read as text and on any byte, at any nesting level, that no container rule accounts for.
 */
export function strictArchiveSurfaces(b: Uint8Array, format: ArchiveFormat): ArchiveSurfaces {
  const surfaces: string[] = []
  const w: Walk = { remaining: KERNEL_ARCHIVE_MAX_DECODED_BYTES, texts: [], opaque: [], surfaces }
  try {
    walk(b, format, '', 1, w)
  } catch (e) {
    if (e instanceof ArchiveReject) return { kind: 'opaque' }
    throw e
  }
  if (w.opaque.length > 0) return { kind: 'opaque' }
  return Object.freeze({ kind: 'surfaces' as const, surfaces: Object.freeze(surfaces) })
}

// ---- text planes of one surface (absence proof) ----

/**
 * The character data of an XML / HTML text as a reader joins it: CDATA unwrapped, comments, processing instructions
 * and quote-aware tags dropped, nothing inserted between runs. `null`: some markup never ends. One linear pass.
 */
export function xmlConcatenatedText(text: string): string | null {
  const parts: string[] = []
  let pos = 0
  for (let at = text.indexOf('<'); at >= 0; at = text.indexOf('<', pos)) {
    parts.push(text.slice(pos, at))
    const [open, close] = text.startsWith('<![CDATA[', at)
      ? ['<![CDATA[', ']]>']
      : text.startsWith('<!--', at)
        ? ['<!--', '-->']
        : text.startsWith('<?', at)
          ? ['<?', '?>']
          : ['<', '']
    const from = at + open.length
    const end = close === '' ? tagEnd(text, from) : text.indexOf(close, from)
    if (end < 0) return null
    if (close === ']]>') parts.push(text.slice(from, end))
    pos = end + (close === '' ? 1 : close.length)
  }
  parts.push(text.slice(pos))
  return parts.join('')
}
/** Offset of the `>` that ends a tag, quoted attribute values skipped (`-1`: none). */
function tagEnd(text: string, from: number): number {
  for (let k = from; k < text.length; k++) {
    const c = text[k]
    if (c === '>') return k
    if (c !== '"' && c !== "'") continue
    k = text.indexOf(c, k + 1)
    if (k < 0) return -1
  }
  return -1
}

/** XML encoding labels (lower case) whose bytes read the same as the UTF-8 decoded here. */
function readsAsUtf8(label: string): boolean {
  switch (label) {
    case 'utf-8':
    case 'utf8':
    case 'us-ascii':
    case 'ascii':
      return true
    default:
      return false
  }
}
/** An XML declaration that names a non-UTF-8 encoding, or whose encoding cannot be read for certain. */
function declaresForeignEncoding(text: string): boolean {
  const head = text.trimStart()
  if (head.slice(0, 5).toLowerCase() !== '<?xml') return false
  const end = head.indexOf('?>')
  if (end < 0) return true
  const [, value, ...more] = head.slice(5, end).toLowerCase().split('encoding')
  if (value === undefined) return false
  const assigned = value.trimStart()
  const quoted = assigned.slice(1).trimStart()
  const quote = quoted[0]
  if (more.length > 0 || assigned[0] !== '=' || (quote !== '"' && quote !== "'")) return true
  return !readsAsUtf8(quoted.slice(1, quoted.indexOf(quote, 1)))
}
/**
 * Whether a text may be read as characters other than the ones decoded here: a NUL (UTF-16 without a byte order mark),
 * a document type or entity declaration, or a foreign XML encoding.
 */
export function textReadingUncertain(text: string): boolean {
  if (text.includes('\0')) return true
  const lower = text.toLowerCase()
  return lower.includes('<!doctype') || lower.includes('<!entity') || declaresForeignEncoding(text)
}

/** `text` without ASCII whitespace (base64 line wrapping, indentation between XML runs). */
export const withoutAsciiWhitespace = (text: string): string =>
  [' ', '\t', '\n', '\f', '\r'].reduce((t, c) => t.replaceAll(c, ''), text)

/** A shorter needle has too few whole base64 characters at an unknown alignment to be told from chance. */
const BASE64_NEEDLE_MIN_BYTES = 12
/** Base64 / base64url characters every encoding of a text holding `needle` contains, one per byte alignment. */
export function base64NeedleForms(needle: string): readonly string[] {
  const bytes = Buffer.from(needle, 'utf8')
  if (bytes.length < BASE64_NEEDLE_MIN_BYTES) return []
  return [0, 1, 2].flatMap(lead => {
    const encoded = Buffer.concat([Buffer.alloc(lead), bytes]).toString('base64')
    // Drop the characters that also hold bits of the unknown neighbour bytes.
    const inner = encoded.slice(
      Math.ceil((lead * 8) / 6),
      Math.floor(((lead + bytes.length) * 8) / 6),
    )
    return [inner, inner.replaceAll('+', '-').replaceAll('/', '_')]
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
