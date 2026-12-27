// Alpine package archives for the Linux Kovo VM: a small ustar/pax reader, and a writer that refuses any entry or link
// that would leave its unpack root. Zero dependencies and zero child processes.
import { dirname, join, posix } from 'node:path'

/**
 * @typedef {{ kind: 'file', path: string, mode: number, data: Buffer }
 *   | { kind: 'dir', path: string }
 *   | { kind: 'symlink', path: string, target: string }
 *   | { kind: 'hardlink', path: string, target: string }} TarEntry
 */

/**
 * Parse a (possibly concatenated) ustar/pax stream. Alpine apks are three gzip members (signature, control, data)
 * whose tar segments carry no end-of-archive marker between them, so zero blocks are skipped, not terminal.
 * Top-level dot entries (`.PKGINFO`, `.SIGN.*`, install scripts) are apk metadata and are dropped.
 * @param {Buffer} tar @returns {TarEntry[]}
 */
export function tarEntries(tar) {
  /** @type {TarEntry[]} */
  const entries = []
  /** @type {Record<string, string>} */
  let pax = {}
  let longName = null
  let longLink = null
  let off = 0
  while (off + 512 <= tar.length) {
    const header = tar.subarray(off, off + 512)
    off += 512
    if (header.every(b => b === 0)) continue
    const size = Number.parseInt(cstr(header, 124, 12).trim() || '0', 8)
    if (!Number.isFinite(size) || off + size > tar.length) throw new Error('truncated tar entry')
    const body = tar.subarray(off, off + size)
    off += Math.ceil(size / 512) * 512
    const type = header[156] === 0 ? '0' : String.fromCharCode(header[156])
    if (type === 'x') pax = parsePax(body)
    else if (type === 'L') longName = cstr(body, 0, body.length)
    else if (type === 'K') longLink = cstr(body, 0, body.length)
    if (type === 'x' || type === 'g' || type === 'L' || type === 'K') continue
    const prefix = cstr(header, 345, 155)
    const name = pax.path ?? longName ?? (prefix ? `${prefix}/${cstr(header, 0, 100)}` : cstr(header, 0, 100))
    const link = pax.linkpath ?? longLink ?? cstr(header, 157, 100)
    pax = {}
    longName = null
    longLink = null
    const path = name.replace(/^(\.\/)+/, '').replace(/\/+$/, '')
    if (path === '' || isApkMetadata(path)) continue
    if (type === '0' || type === '7') {
      entries.push({ kind: 'file', path, mode: Number.parseInt(cstr(header, 100, 8).trim() || '644', 8) & 0o755, data: body })
    } else if (type === '5') entries.push({ kind: 'dir', path })
    else if (type === '2') entries.push({ kind: 'symlink', path, target: link })
    else if (type === '1') entries.push({ kind: 'hardlink', path, target: link.replace(/^(\.\/)+/, '') })
  }
  return entries
}

/** `.PKGINFO`, `.SIGN.*`, `.pre-install`: top-level dot names only; `..` traversal is left for the root check. */
function isApkMetadata(path) {
  return path.startsWith('.') && !path.startsWith('..') && !path.includes('/')
}

/** @param {Buffer} buf @returns {string} NUL-terminated field text */
function cstr(buf, start, length) {
  const field = buf.subarray(start, start + length)
  const nul = field.indexOf(0)
  return field.subarray(0, nul === -1 ? field.length : nul).toString('utf8')
}

/** @param {Buffer} body `<len> <key>=<value>\n` records @returns {Record<string, string>} */
function parsePax(body) {
  /** @type {Record<string, string>} */
  const out = {}
  let i = 0
  while (i < body.length) {
    const space = body.indexOf(0x20, i)
    if (space === -1) break
    const len = Number.parseInt(body.subarray(i, space).toString(), 10)
    if (!(len > 0)) break
    const record = body.subarray(space + 1, i + len - 1).toString('utf8')
    const eq = record.indexOf('=')
    if (eq > 0) out[record.slice(0, eq)] = record.slice(eq + 1)
    i += len
  }
  return out
}

/** Write entries under `root`, refusing any path or link that would leave it. @returns {Promise<string | null>} */
export async function writeEntries(ctx, root, entries) {
  for (const entry of entries) {
    const rel = posix.normalize(entry.path)
    if (!insideRoot(rel)) return `it contains an unsafe path "${entry.path}"`
    const dest = join(root, rel)
    if (entry.kind === 'dir') {
      await ctx.fs.mkdir(dest, { recursive: true })
      continue
    }
    await ctx.fs.mkdir(dirname(dest), { recursive: true })
    await ctx.fs.rm(dest, { force: true })
    if (entry.kind === 'file') {
      await ctx.fs.writeFile(dest, entry.data, { mode: entry.mode })
      await ctx.fs.chmod(dest, entry.mode)
    } else if (entry.kind === 'symlink') {
      const resolved = entry.target.startsWith('/') ? entry.target.slice(1) : posix.join(posix.dirname(rel), entry.target)
      if (!insideRoot(posix.normalize(resolved))) return `it contains a link "${entry.path}" that points outside its root`
      // Absolute targets (`/lib/...`) are rewritten relative to the unpack root, never to the host's filesystem.
      const target = entry.target.startsWith('/') ? posix.relative(posix.dirname(rel), resolved) || '.' : entry.target
      await ctx.fs.symlink(target, dest)
    } else if (entry.kind === 'hardlink') {
      const target = posix.normalize(entry.target)
      if (!insideRoot(target)) return `it contains a hard link "${entry.path}" that points outside its root`
      await ctx.fs.copyFile(join(root, target), dest)
    } else {
      assertNever(entry)
    }
  }
  return null
}

/** @param {string} rel a posix-normalized relative path @returns {boolean} */
function insideRoot(rel) {
  return rel !== '..' && !rel.startsWith('../') && !rel.startsWith('/') && rel !== '.'
}

/** @param {never} value @returns {never} */
function assertNever(value) {
  throw new Error(`unexpected tar entry: ${JSON.stringify(value)}`)
}
