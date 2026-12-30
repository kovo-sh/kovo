// Canonical path containment shared by the CLI's destructive and sandbox-policy checks (`kovo uninstall --purge`,
// the lab compose policy). Text-only comparisons (`a === b`, `path.relative`) miss trailing slashes, `..` segments
// and symlinks that the filesystem (or the container runtime) follows; every check here compares symlink-resolved
// paths and fails closed on anything it cannot resolve.
import { lstatSync, readlinkSync, realpathSync, statSync } from 'node:fs'
import nodePath, { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'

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

/**
 * Every step below `root` on the way to `path`: each folder, each link and what it leads to, and the file itself. Whoever can replace
 * one of them decides where `path` leads. A step out of `root` is left out. Links that lead nowhere are not followed.
 * @param {string} root @param {string} path @param {NodeJS.Platform} platform @returns {string[]} below `root` with its links followed
 */
export function stepsWithin(root, path, platform) {
  const real = realpathSync.native(root)
  const leads = canonicalPath(path).kind === 'resolved'
  /** @type {Set<string>} */
  const steps = new Set()
  /** @param {string} to */
  const follow = to => {
    const place = [root, real].find(folder => pathWithin(folder, to, platform))
    const parts = place === undefined ? [] : relative(place, to).split(sep).filter(Boolean)
    let at = real
    for (const [i, part] of parts.entries()) {
      const step = join(at, part)
      steps.add(step)
      const isLink = leads && lstatOrNull(step)?.isSymbolicLink() === true
      // The rest of the path starts from where the link leads.
      if (isLink) return follow(join(resolve(at, readlinkSync(step)), ...parts.slice(i + 1)))
      at = step
    }
  }
  follow(path)
  return [...steps]
}

/** Where the link at `path` leads, as it says; null when no link is there. @param {string} path @returns {string | null} */
const linkTarget = path => (lstatOrNull(path)?.isSymbolicLink() ? readlinkSync(path) : null)

/**
 * The links on the way to `path`, on every drive it passes: `at`: where each is, with those before it followed, `to`: where it leads.
 * @param {string} path absolute, and it leads somewhere ({@link canonicalPath}) @param {typeof nodePath} [paths]
 * @param {(path: string) => string | null} [target] @returns {{ at: string, to: string }[]}
 */
export function linksOn(path, paths = nodePath, target = linkTarget) {
  const { root } = paths.parse(path)
  const parts = paths.relative(root, path).split(paths.sep).filter(Boolean)
  let at = root
  for (const [i, part] of parts.entries()) {
    at = paths.join(at, part)
    const said = target(at)
    if (said === null) continue
    const to = paths.resolve(paths.dirname(at), said)
    return [{ at, to }, ...linksOn(paths.join(to, ...parts.slice(i + 1)), paths, target)]
  }
  return []
}

/**
 * A file of the repo that `.kovo/lab.json` names. @param {string} repo host path @param {string} path repo-relative
 * @returns {{ kind: 'file', path: string } | { kind: 'outside' } | { kind: 'missing' }} `path`: repo-relative with every
 *   symlink followed, `/`-separated; `outside`: it, or a link on the way, leads out of the repo
 */
export function repoFile(repo, path) {
  const root = canonicalPath(repo)
  const at = containment(repo, join(repo, path), process.platform)
  if (at.kind === 'outside') return { kind: 'outside' }
  if (at.kind === 'unresolvable' || root.kind === 'unresolvable') return { kind: 'missing' }
  if (statSync(at.real, { throwIfNoEntry: false })?.isFile() !== true) return { kind: 'missing' }
  return { kind: 'file', path: relative(root.path, at.real).split(sep).join('/') }
}
