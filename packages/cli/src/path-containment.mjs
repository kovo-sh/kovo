// Canonical path containment shared by the CLI's destructive and sandbox-policy checks (`kovo uninstall --purge`,
// the lab compose policy). Text-only comparisons (`a === b`, `path.relative`) miss trailing slashes, `..` segments
// and symlinks that the filesystem (or the container runtime) follows; every check here compares symlink-resolved
// paths and fails closed on anything it cannot resolve.
import { lstatSync, realpathSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'

/**
 * @typedef {{ kind: 'resolved', path: string } | { kind: 'unresolvable', path: string, reason: string }} CanonicalPath
 *   `resolved.path` is the realpath of the nearest existing ancestor joined with the missing tail (missing
 *   components cannot be symlinks). `unresolvable`: a dangling symlink, a symlink loop or an unreadable component.
 * @typedef {{ kind: 'inside', real: string } | { kind: 'outside', real: string }
 *   | { kind: 'unresolvable', path: string, reason: string }} Containment
 */

/** `lstat` that reports a missing (or not-a-directory parent) path as null and throws everything else. */
function lstatOrNull(path) {
  try {
    return lstatSync(path)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return null
    throw error
  }
}

/**
 * The symlink-resolved absolute form of `path`, as the kernel would follow it.
 * @param {string} path @returns {CanonicalPath}
 */
export function canonicalPath(path) {
  /** @type {string[]} */
  const missing = []
  let probe = resolve(path)
  for (;;) {
    try {
      const real = realpathSync.native(probe)
      return { kind: 'resolved', path: missing.length ? join(real, ...missing) : real }
    } catch (error) {
      const code = error?.code
      if (code !== 'ENOENT' && code !== 'ENOTDIR')
        return { kind: 'unresolvable', path: probe, reason: String(code ?? error) }
      let entry
      try {
        entry = lstatOrNull(probe)
      } catch (lstatError) {
        return { kind: 'unresolvable', path: probe, reason: String(lstatError?.code ?? lstatError) }
      }
      // The entry exists but cannot be followed: a dangling symlink.
      if (entry !== null) return { kind: 'unresolvable', path: probe, reason: 'dangling symlink' }
      const parent = dirname(probe)
      if (parent === probe) return { kind: 'unresolvable', path: probe, reason: 'no existing ancestor' }
      missing.unshift(basename(probe))
      probe = parent
    }
  }
}

/** Windows and macOS default filesystems compare names case-insensitively. */
const foldsCase = platform => platform === 'win32' || platform === 'darwin'

/**
 * `child` is `ancestor` or below it. Both must already be canonical (`canonicalPath`).
 * @param {string} ancestor @param {string} child @param {NodeJS.Platform} platform
 */
export function pathWithin(ancestor, child, platform) {
  const fold = foldsCase(platform) ? s => s.toLowerCase() : s => s
  const rel = relative(fold(ancestor), fold(child))
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
}

/**
 * Whether `child`, with every symlink followed, stays inside `root` (also symlink-resolved).
 * @param {string} root @param {string} child @param {NodeJS.Platform} platform @returns {Containment}
 */
export function containment(root, child, platform) {
  const realRoot = canonicalPath(root)
  if (realRoot.kind === 'unresolvable') return realRoot
  const real = canonicalPath(child)
  if (real.kind === 'unresolvable') return real
  return pathWithin(realRoot.path, real.path, platform)
    ? { kind: 'inside', real: real.path }
    : { kind: 'outside', real: real.path }
}
