// Which `@clerk/nextjs` the app has installed, as its lockfiles say, else its `package.json` files. A new Clerk app, such as the one
// Kovo creates, refuses the sign-in widgets of the versions before 7 (`clerk_js_outdated`), so Kovo says it before it creates or
// boots anything, and already when it asks how the lab should reach Clerk.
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

/** One comparator of an npm version range: its operator, major, minor and patch. */
const COMPARATOR = /^(\^|~|<=|>=|<|>|=)?v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-[\w.-]+)?(?:\+[\w.-]+)?$/

/** Whether a comparator allows no version from {@link FIRST_ACCEPTED} on. @param {string[]} comparator */
function endsBefore([, operator, major, minor, patch]) {
  if (operator === '>' || operator === '>=') return false
  // `<7`, `<7.0` and `<7.0.0` end right before it, `<7.1` does not. A wildcard is no number, so it ends nowhere.
  const first = operator === '<' && Number(major) === FIRST_ACCEPTED && !Number(minor) && !Number(patch)
  return first || Number(major) < FIRST_ACCEPTED
}

/**
 * Whether a `package.json` range allows only versions before {@link FIRST_ACCEPTED}. False for whatever is no plain range, such as
 * `latest` or `workspace:*`: it does not say which version is installed.
 * @param {string} range
 */
const allowsOnlyOld = range => range.split('||').every(set => {
  const upTo = /^\s*\S+\s+-\s+(\S+)\s*$/.exec(set)?.[1]
  const parts = upTo === undefined ? set.replace(/([<>=~^])\s+/g, '$1').trim().split(/\s+/) : [`<=${upTo}`]
  const comparators = parts.map(part => COMPARATOR.exec(part))
  return comparators.every(c => c !== null) && comparators.some(c => endsBefore(/** @type {string[]} */ (c)))
})

/** The versions of the library a `package.json` asks for. @param {string} text @returns {string[]} */
function wantedVersions(text) {
  const { dependencies, devDependencies, optionalDependencies } = JSON.parse(text)
  return [dependencies, devDependencies, optionalDependencies].map(list => list?.[LIBRARY]).filter(range => typeof range === 'string')
}

/**
 * The app's Clerk library when every version its lockfiles name is one a new Clerk app refuses, or, when no lockfile names it, when
 * every `package.json` that lists it allows only such versions. Null when one may be new enough, or when nothing says it.
 * @param {string} repo host path @param {import('./lab-repo-copy.mjs').GitRunner} git
 * @returns {Promise<string | null>} such as `@clerk/nextjs 6.1.0 in yarn.lock`
 */
export async function oldClerkLibrary(repo, git) {
  const listed = await listCommittable(repo, git, '')
  if (listed.kind === 'failed') return null
  /** @param {(name: string) => ((text: string) => string[]) | undefined} readerOf */
  const versionsIn = readerOf => listed.files.flatMap(file => {
    const read = readerOf(posix.basename(file))
    if (read === undefined) return []
    try {
      return read(readFileSync(join(repo, ...file.split('/')), 'utf8')).map(version => ({ file, version }))
    } catch {
      // A file nobody can read says no version, and the package manager reports it when the image builds.
      return []
    }
  })
  const installed = versionsIn(name => READERS[name])
  const found = installed.length > 0 ? installed : versionsIn(name => (name === 'package.json' ? wantedVersions : undefined))
  const isOld = installed.length > 0 ? version => Number.parseInt(version, 10) < FIRST_ACCEPTED : allowsOnlyOld
  if (found.length === 0 || !found.every(({ version }) => isOld(version))) return null
  return `${LIBRARY} ${[...new Set(found.map(({ file, version }) => `${version} in ${file}`))].join(', ')}`
}

/**
 * Why the lab gets no Clerk app of Kovo's. @param {string} library {@link oldClerkLibrary}
 * @returns {string} sentences without the last full stop
 */
export const oldLibraryRefusal = library =>
  `The app has an old Clerk library (${library}). The Clerk development app that Kovo creates for a lab is new, and Clerk ` +
  `lets nobody sign in there with ${LIBRARY} before version ${FIRST_ACCEPTED}. Nothing was created or started. The user's own Clerk ` +
  'development app still takes the old library: ask the user to type its development keys in their own terminal, then boot again. ' +
  `Upgrading ${LIBRARY} works too`
