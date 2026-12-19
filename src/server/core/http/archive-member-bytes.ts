/**
 * Archive member bytes for binary custody secret scans (`layer: core`; pure, sync, zero I/O, fail-closed). A body
 * that is a ZIP, a gzip stream (RFC 1952) or a ustar / pax tar is opened through the shared `core/http` codecs
 * (`zip-directory.ts` + `inflate.ts`, `archive-gzip.ts`, `archive-tar.ts`) into the exact bytes of every member,
 * recursively (`.tar.gz`, a ZIP inside a ZIP), so a custody scan sees a secret a deflate stream hides from the raw bytes.
 *
 * One decrementing decoded-byte budget (the caller's registered ceiling) is shared by every member of one body, stored
 * members included, so a nested or self-similar archive terminates on the budget alone (no depth or ratio heuristic);
 * the walk keeps its own explicit stack, so nesting depth never reaches the JS call stack.
 * A body that opens with an archive magic (or carries a readable ZIP directory) but cannot be read whole (corrupt
 * directory, encrypted entry, ZIP64, a codec other than stored / deflate, a corrupt or over-budget stream, a cut tar) is
 * `unscannable`: the caller must withhold its bytes, never mark them clean.
 */
import { gunzip, isGzipMagic } from './archive-gzip.ts'
import { isTarHeader, parseTar } from './archive-tar.ts'
import { inflateRaw } from './inflate.ts'
import { parseZipDirectory } from './zip-directory.ts'

export type ArchiveMemberScan =
  /** Every member's exact bytes (empty when the body is no archive). */
  | { readonly kind: 'members'; readonly views: readonly Uint8Array[] }
  | { readonly kind: 'unscannable' }

const ZIP_MAGIC = [0x50, 0x4b, 0x03, 0x04]
const ZIP_STORED = 0
const ZIP_DEFLATE = 8
const ZIP_ENCRYPTED_FLAGS = 0x41 // traditional (bit 0) or strong (bit 6) encryption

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

function zipMembers(b: Uint8Array, w: Walk): readonly Uint8Array[] | null {
  const dir = parseZipDirectory(b)
  if (!dir.ok) return ZIP_MAGIC.every((c, k) => b[k] === c) ? unscannable() : null
  if (dir.zip64) return unscannable()
  return dir.entries.map(e => {
    if (e.flags & ZIP_ENCRYPTED_FLAGS) return unscannable()
    if (e.method === ZIP_STORED) {
      spend(w, e.dataEnd - e.dataStart)
      return b.subarray(e.dataStart, e.dataEnd)
    }
    if (e.method !== ZIP_DEFLATE) return unscannable()
    const inflated = inflateRaw(b, e.dataStart, e.dataEnd, w.remaining)
    if (!inflated.ok) return unscannable()
    spend(w, inflated.out.length)
    return inflated.out
  })
}

/** The member bytes of `b` when it is an archive, `null` when it is none. */
function membersOf(b: Uint8Array, w: Walk): readonly Uint8Array[] | null {
  if (isGzipMagic(b)) {
    const out = gunzip(b, w.remaining)
    if (!out.ok) return unscannable()
    spend(w, out.out.length)
    return [out.out]
  }
  if (isTarHeader(b)) {
    const tar = parseTar(b)
    if (!tar.ok) return unscannable()
    for (const m of tar.members) spend(w, m.data.length)
    return tar.members.map(m => m.data)
  }
  return zipMembers(b, w)
}

/**
 * Pre-order walk on an explicit stack: depth costs heap, never JS stack, so a self-reproducing archive (a gzip / ZIP
 * quine decodes to itself on every level) runs until the shared budget throws `unscannable` instead of a `RangeError`.
 */
function walk(b: Uint8Array, w: Walk): void {
  const stack: { readonly members: readonly Uint8Array[]; next: number }[] = [
    { members: membersOf(b, w) ?? [], next: 0 },
  ]
  for (let top = stack.at(-1); top; top = stack.at(-1)) {
    const view = top.members[top.next++]
    if (view === undefined) {
      stack.pop()
      continue
    }
    w.views.push(view)
    stack.push({ members: membersOf(view, w) ?? [], next: 0 })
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
