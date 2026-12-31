// Which `@clerk/nextjs` the app has installed, as its lockfiles say, else its `package.json` files. A new Clerk app, such as the one
// Kovo creates, refuses the sign-in widgets of the versions before 7 (`clerk_js_outdated`), so Kovo says it before it creates or
// boots anything, and already when it asks how the lab should reach Clerk.
import { installedVersions, readVersions } from './lab-installed-library.mjs'

const LIBRARY = '@clerk/nextjs'
/** The first major version whose sign-in widgets a new Clerk app accepts. */
const FIRST_ACCEPTED = 7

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
  const installed = await installedVersions(repo, git, LIBRARY)
  const found = installed.length > 0 ? installed : await readVersions(repo, git, { 'package.json': wantedVersions })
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
