// Which `@clerk/nextjs` the app has installed, as its lockfiles say. A new Clerk app, such as the one Kovo creates, refuses the
// sign-in widgets of the versions before 7 (`clerk_js_outdated`), so Kovo says it before it creates or boots anything.
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { listCommittable } from './lab-repo-copy.mjs'

const LIBRARY = '@clerk/nextjs'
/** The first major version whose sign-in widgets a new Clerk app accepts. */
const FIRST_ACCEPTED = 7

/** @param {string} text `package-lock.json`: `packages` by install path, or (lockfile version 1) `dependencies` by name */
function npmVersions(text) {
  const { packages = {}, dependencies = {} } = JSON.parse(text)
  const installed = Object.entries(packages).flatMap(([path, entry]) => (path.endsWith(`node_modules/${LIBRARY}`) ? [entry?.version] : []))
  return [...installed, dependencies[LIBRARY]?.version].filter(version => typeof version === 'string')
}

/** The first group of every match. @param {RegExp} shape @returns {(text: string) => string[]} */
const matches = shape => text => [...text.matchAll(shape)].map(match => match[1])

/** How each package manager's lockfile names an installed version. @type {Record<string, (text: string) => string[]>} */
const READERS = {
  'package-lock.json': npmVersions,
  'npm-shrinkwrap.json': npmVersions,
  // A key of `packages`: `'@clerk/nextjs@6.1.0':`, in older files `/@clerk/nextjs@6.1.0(next@15.0.0):` or `/@clerk/nextjs/4.1.0_abc:`.
  'pnpm-lock.yaml': matches(/^ +['"]?\/?@clerk\/nextjs[@/](\d[^:('"_]*)/gm),
  // `"@clerk/nextjs@^6.0.0":`, then `version "6.1.0"` (classic) or `version: 6.1.0`.
  'yarn.lock': matches(/^"?@clerk\/nextjs@[^\n]*:\r?\n +version:? "?(\d[^"\s]*)/gm),
  // `"@clerk/nextjs": ["@clerk/nextjs@6.1.0", …]`.
  'bun.lock': matches(/\["@clerk\/nextjs@(\d[^"]*)"/g),
}

/**
 * What to say when every `@clerk/nextjs` the app's lockfiles name is one a new Clerk app refuses; null when one is new enough,
 * or when no lockfile says it.
 * @param {string} repo host path @param {import('./lab-repo-copy.mjs').GitRunner} git @returns {Promise<string | null>} a
 *   sentence without its full stop
 */
export async function oldClerkLibrary(repo, git) {
  const listed = await listCommittable(repo, git, '')
  if (listed.kind === 'failed') return null
  const found = listed.files.flatMap(file => {
    const read = READERS[posix.basename(file)]
    if (read === undefined) return []
    try {
      return read(readFileSync(join(repo, ...file.split('/')), 'utf8')).map(version => ({ file, version }))
    } catch {
      // A lockfile nobody can read says no version, and the package manager reports it when the image builds.
      return []
    }
  })
  if (found.length === 0 || found.some(({ version }) => Number.parseInt(version, 10) >= FIRST_ACCEPTED)) return null
  const versions = [...new Set(found.map(({ file, version }) => `${version} in ${file}`))].join(', ')
  return `The app has an old Clerk library (${LIBRARY} ${versions}). The Clerk development app that Kovo creates for a lab is new, and Clerk ` +
    `lets nobody sign in there with ${LIBRARY} before version ${FIRST_ACCEPTED}. Nothing was created or started. The user's own Clerk ` +
    'development app still takes the old library: ask the user to type its development keys in their own terminal, then boot again. ' +
    `Upgrading ${LIBRARY} works too`
}
