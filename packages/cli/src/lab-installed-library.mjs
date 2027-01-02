// @ts-check
// Which version of a library the app has installed, as the lockfiles in its repo say. The question about Clerk reads it
// (`lab-clerk-library.mjs`), and so does the boot, for an app that runs an old Better Auth itself.
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { readManifestObject } from './lab-repo-config.mjs'
import { listCommittable, unlessGone } from './lab-repo-copy.mjs'
import { compareVersions } from './version.mjs'

/**
 * @typedef {(text: string) => string[]} VersionReader the versions that the text of a file names
 * @typedef {{ file: string, version: string }} FoundVersion `file`: repo-relative POSIX path
 * @typedef {import('./lab-news.mjs').FoundAgain<'old_better_auth'>} OldLibraryWarning
 */

/**
 * How each package manager's lockfile names an installed version, by the lockfile's name.
 * @param {string} library npm name @returns {Record<string, VersionReader>}
 */
function lockfileReaders(library) {
  const name = library.replace(/[^\w@/-]/g, '\\$&')
  /** The first group of every match. @param {string} shape @returns {VersionReader} */
  const matches = shape => {
    const all = new RegExp(shape, 'gm')
    return text => [...text.matchAll(all)].map(match => match[1])
  }
  /** `packages` by install path, or (lockfile version 1) `dependencies` by name. @type {VersionReader} */
  const npm = text => {
    const { packages = {}, dependencies = {} } = JSON.parse(text)
    const installed = Object.entries(packages).flatMap(([path, entry]) => (path.endsWith(`node_modules/${library}`) ? [entry?.version] : []))
    return [...installed, dependencies[library]?.version].filter(version => typeof version === 'string')
  }
  return {
    'package-lock.json': npm,
    'npm-shrinkwrap.json': npm,
    // A key of `packages`: `'@a/b@6.1.0':`, in older files `/@a/b@6.1.0(next@15.0.0):` or `/@a/b/4.1.0_abc:`.
    'pnpm-lock.yaml': matches(`^ +['"]?/?${name}[@/](\\d[^:('"_]*)`),
    // `"@a/b@^6.0.0":`, then `version "6.1.0"` (classic) or `version: 6.1.0`.
    'yarn.lock': matches(`^"?${name}@[^\\n]*:\\r?\\n +version:? "?(\\d[^"\\s]*)`),
    // `"@a/b": ["@a/b@6.1.0", …]`.
    'bun.lock': matches(`\\["${name}@(\\d[^"]*)"`),
  }
}

/**
 * The versions that the repo's files say, each file read by the reader for its name.
 * @param {string} repo host path @param {import('./lab-repo-copy.mjs').GitRunner} git @param {Record<string, VersionReader>} readers
 * @returns {Promise<FoundVersion[]>}
 */
export async function readVersions(repo, git, readers) {
  const listed = await listCommittable(repo, git, '')
  if (listed.kind === 'failed') return []
  return listed.files.flatMap(file => {
    const name = posix.basename(file)
    if (!Object.hasOwn(readers, name)) return []
    try {
      return readers[name](readFileSync(join(repo, ...file.split('/')), 'utf8')).map(version => ({ file, version }))
    } catch {
      // A file nobody can read says no version, and the package manager reports it when the image builds.
      return []
    }
  })
}

/**
 * Every version of the library that a lockfile of the repo names.
 * @param {string} repo host path @param {import('./lab-repo-copy.mjs').GitRunner} git @param {string} library npm name
 */
export const installedVersions = (repo, git, library) => readVersions(repo, git, lockfileReaders(library))

/** The version of Better Auth that repaired the security problems of those before it. */
const REPAIRED = '1.7.16'

const SCRIPT = /\.[cm]?[jt]sx?$/
/** The two entries of Better Auth that have its server. */
const SERVER_ENTRY = /['"]better-auth(?:\/minimal)?['"]/

/**
 * Whether Better Auth's server is the app's own. With Neon Auth it is Kovo's, and the app's library only talks to it, unless a file of
 * the app makes a `betterAuth` too.
 * @param {string} repo host path @param {import('./lab-repo-copy.mjs').GitRunner} git
 */
async function runsBetterAuth(repo, git) {
  // The boot has checked the `neon` block by now (`lab-neon.mjs`).
  const lab = readManifestObject(repo)
  if (lab.kind === 'invalid' || lab.value.neon?.auth === undefined) return true
  const listed = await listCommittable(repo, git, '')
  if (listed.kind === 'failed') return true
  return listed.files.filter(file => SCRIPT.test(file)).some(file => {
    const text = unlessGone(() => readFileSync(join(repo, ...file.split('/')), 'utf8')) ?? ''
    return SERVER_ENTRY.test(text) && /\bbetterAuth\b/.test(text)
  })
}

/**
 * Says that the app runs a Better Auth from before {@link REPAIRED}. It stops nothing.
 * @param {string} repo host path @param {import('./lab-repo-copy.mjs').GitRunner} git @returns {Promise<OldLibraryWarning[]>}
 */
export async function oldBetterAuthWarnings(repo, git) {
  const versions = new Set((await installedVersions(repo, git, 'better-auth')).map(({ version }) => version))
  // `compareVersions` does not look at a suffix, and 1.7.16-beta.1 came before 1.7.16.
  const old = [...versions].filter(version => compareVersions(version, REPAIRED) < 0 || version.startsWith(`${REPAIRED}-`))
  if (old.length === 0 || !(await runsBetterAuth(repo, git))) return []
  const message = `This app has Better Auth ${old.sort(compareVersions).join(' and ')}. Security problems in it were repaired in ` +
    `${REPAIRED}. A finding may come from the library: update it first.`
  return [{ code: 'old_better_auth', message }]
}
