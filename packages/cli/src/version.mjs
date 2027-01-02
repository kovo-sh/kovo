// Single source of truth for the CLI version and the container image tags it pins.
import { readFileSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import { CliError } from './util.mjs'

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

/** Published `@kovo-sh/cli` version (stamped by release.yml at publish time). */
export const CLI_VERSION = String(pkg.version)

/** A published CLI (npm / release) pins the container images released under the same tag; git installs pin `serverPin`. */
export const DEFAULT_IMAGE_TAG = `v${CLI_VERSION}`

export const KOVO_IMAGE_REPOSITORY = 'ghcr.io/kovo-sh/kovo'
export const WORKER_IMAGE_REPOSITORY = 'ghcr.io/kovo-sh/kovo-worker'

export const DEFAULT_KOVO_IMAGE = `${KOVO_IMAGE_REPOSITORY}:${DEFAULT_IMAGE_TAG}`
export const DEFAULT_WORKER_IMAGE = `${WORKER_IMAGE_REPOSITORY}:${DEFAULT_IMAGE_TAG}`

/** Minimum supported Node.js runtime, read from `engines.node` (`>=X.Y.Z`); install.sh / install.ps1 pin a copy. */
export const MIN_NODE_VERSION = /^>=(\d+\.\d+\.\d+)$/.exec(String(pkg.engines?.node))?.[1] ?? (() => {
  throw new Error(`packages/cli/package.json engines.node must be ">=X.Y.Z", got ${JSON.stringify(pkg.engines?.node)}`)
})()

/** Docker image tag grammar: `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`. */
export const IMAGE_TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/

/** Server + worker image references for a release tag. */
export function imagesForTag(tag) {
  if (!IMAGE_TAG_RE.test(String(tag))) throw new Error(`Invalid image tag "${String(tag)}" (expected e.g. ${DEFAULT_IMAGE_TAG}).`)
  return {
    tag,
    kovoImage: `${KOVO_IMAGE_REPOSITORY}:${tag}`,
    workerImage: `${WORKER_IMAGE_REPOSITORY}:${tag}`,
  }
}

/** Compare dotted numeric versions (`20.11.0` style, ignores any leading `v` and pre-release suffix). */
export function compareVersions(a, b) {
  const parse = v => String(v).replace(/^v/, '').split('-')[0].split('.').map(n => Number.parseInt(n, 10) || 0)
  const [x, y] = [parse(a), parse(b)]
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const diff = (x[i] ?? 0) - (y[i] ?? 0)
    if (diff !== 0) return diff > 0 ? 1 : -1
  }
  return 0
}

/**
 * @typedef {{ kind: 'exact', imageTag: string }
 *   | { kind: 'nearest_image', imageTag: string, imageCommit: string }} ServerRecord the installer's image pin:
 *   `exact` = the image built from the CLI's own commit; `nearest_image` = a non-main branch whose tip has no image
 *   runs the image of its nearest published ancestor
 * @typedef {{ kind: 'package' }
 *   | { kind: 'installed', ref: string, commit: string | null, server: ServerRecord | null,
 *     behind: InstallBehind | null }} InstallSource
 *   `installed`: the CLI came from install/install.sh or install.ps1 at a git ref (`install.json` beside package.json;
 *   `server: null` for installers older than the image pin); `package`: npm / a source checkout, where the package
 *   version is the whole story. `behind: null` when the installer recorded no skipped commits.
 * @typedef {{ newestCommit: string, skipped: number }} InstallBehind the ref's newest commit at install time, and how many
 *   commits the installed one is behind it, because their server images were not published yet
 * @typedef {{ kind: 'release', tag: string }
 *   | { kind: 'exact', tag: string, commit: string }
 *   | { kind: 'nearest_image', tag: string, imageCommit: string, cliCommit: string | null }} ServerPin
 *   the server image this CLI runs, and what its `org.opencontainers.image.*` labels must say
 */

const INSTALL_REF_RE = /^[A-Za-z0-9._/-]{1,200}$/
const COMMIT_RE = /^[0-9a-f]{40}$/

/**
 * The commit that a published package was built from, as `scripts/release-cli-verify.sh` stamps it.
 * @type {{ kind: 'recorded', commit: string } | { kind: 'unrecorded' }} `unrecorded`: a checkout, or a release from before the stamp
 */
export const PACKAGE_COMMIT = COMMIT_RE.test(String(pkg.releaseCommit))
  ? { kind: 'recorded', commit: pkg.releaseCommit }
  : { kind: 'unrecorded' }

const REINSTALL_HINT = 'Re-run the installer from https://kovo.sh/llms-install.md to rewrite it.'

/** The image tag of a commit. */
const shaTag = commit => `sha-${commit}`

/**
 * The tag names the image of `commit`. An image published before images had the full name has only the short one, which another
 * commit can share: the installer took it only when the image's own label named this commit, and `server-pin.mjs` checks that
 * label again before the server starts.
 * @param {unknown} tag @param {string} commit @returns {tag is string}
 */
const isTagOf = (tag, commit) => tag === shaTag(commit) || tag === `sha-${commit.slice(0, 7)}`

function malformed(detail) {
  return new CliError(`The Kovo install record (install.json beside the CLI) is malformed: ${detail}.`, { hint: REINSTALL_HINT })
}

/**
 * @param {unknown} server `install.json` `server` member
 * @param {string | null} commit the CLI commit
 * @returns {ServerRecord}
 */
function parseServerRecord(server, commit) {
  const record = /** @type {Record<string, unknown>} */ (server)
  if (typeof server !== 'object' || server === null || Array.isArray(server)) throw malformed('"server" must be an object')
  switch (record.kind) {
    case 'exact':
      if (commit === null) throw malformed('an "exact" server pin needs the 40-hex CLI "commit"')
      if (!isTagOf(record.imageTag, commit)) throw malformed(`"server.imageTag" must be "${shaTag(commit)}" for commit ${commit}`)
      return { kind: 'exact', imageTag: record.imageTag }
    case 'nearest_image': {
      const imageCommit = record.imageCommit
      if (typeof imageCommit !== 'string' || !COMMIT_RE.test(imageCommit)) throw malformed('"server.imageCommit" must be a 40-hex commit')
      if (!isTagOf(record.imageTag, imageCommit)) throw malformed(`"server.imageTag" must be "${shaTag(imageCommit)}"`)
      return { kind: 'nearest_image', imageTag: record.imageTag, imageCommit }
    }
    default:
      throw malformed(`unknown "server.kind" ${JSON.stringify(record.kind ?? null)}`)
  }
}

/** @param {unknown} value `install.json` `behind` member @returns {InstallBehind} */
function parseBehind(value) {
  const { newestCommit, skipped } = /** @type {Record<string, unknown>} */ (value ?? {})
  if (typeof newestCommit !== 'string' || !COMMIT_RE.test(newestCommit)) {
    throw malformed('"behind.newestCommit" must be a 40-hex commit')
  }
  if (typeof skipped !== 'number' || !Number.isInteger(skipped) || skipped < 1) {
    throw malformed('"behind.skipped" must be a positive integer')
  }
  return { newestCommit, skipped }
}

/**
 * Parse the installer's metadata: install.sh and install.ps1 write `install.json` (`{"ref", "commit", "server"}`, plus
 * `"behind"` when newer commits were skipped;
 * installers older than the image pin write no `server`); installs by an older install.ps1 carry only the plain
 * `.install-ref`. A malformed `install.json` is refused (never silently treated as a release install).
 * @param {{ json: string | null, ref: string | null }} files
 * @returns {InstallSource}
 */
export function parseInstallMetadata(files) {
  if (files.json === null) {
    const ref = files.ref?.trim() ?? ''
    return INSTALL_REF_RE.test(ref) ? { kind: 'installed', ref, commit: null, server: null, behind: null } : { kind: 'package' }
  }
  let parsed
  try {
    parsed = JSON.parse(files.json)
  } catch {
    throw malformed('not valid JSON')
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw malformed('not a JSON object')
  if (typeof parsed.ref !== 'string' || !INSTALL_REF_RE.test(parsed.ref)) throw malformed('"ref" is not a git ref')
  // The installer writes an empty commit when it could not resolve one.
  if (parsed.commit !== undefined && parsed.commit !== '' && !(typeof parsed.commit === 'string' && COMMIT_RE.test(parsed.commit))) {
    throw malformed('"commit" must be a 40-hex commit')
  }
  const commit = typeof parsed.commit === 'string' && parsed.commit !== '' ? parsed.commit : null
  const server = parsed.server === undefined ? null : parseServerRecord(parsed.server, commit)
  const behind = parsed.behind === undefined ? null : parseBehind(parsed.behind)
  return { kind: 'installed', ref: parsed.ref, commit, server, behind }
}

/**
 * The server image this CLI pins: the installer's `server` record for a git install, else the release image of the
 * package version (npm, release and pre-pin git installs).
 * @param {InstallSource} source
 * @returns {ServerPin}
 */
export function serverPin(source) {
  if (source.kind === 'package' || source.server === null) return { kind: 'release', tag: DEFAULT_IMAGE_TAG }
  switch (source.server.kind) {
    case 'exact':
      return { kind: 'exact', tag: source.server.imageTag, commit: /** @type {string} */ (source.commit) }
    case 'nearest_image':
      return { kind: 'nearest_image', tag: source.server.imageTag, imageCommit: source.server.imageCommit, cliCommit: source.commit }
    default:
      throw new Error(`unhandled server record: ${JSON.stringify(source.server)}`)
  }
}

/** The CLI's own directory, which the installers replace on every run (it holds `install.json`). */
export const INSTALL_DIR = fileURLToPath(new URL('..', import.meta.url))

/** Whether this CLI is one that `npx` runs: it is in npm's cache, which can be emptied at any time. @param {string} [dir] */
export const isNpxRun = (dir = INSTALL_DIR) => dir.split(/[\\/]/).includes('_npx')

/** Whether this CLI is where the installers and `npx @kovo-sh/cli setup` put it: `.kovo/cli`. @param {string} [dir] */
export const isPlaced = (dir = INSTALL_DIR) => basename(dir) === 'cli' && basename(dirname(dir)) === '.kovo'

function readBeside(dir, name) {
  try {
    return readFileSync(join(dir, name), 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

/** @param {string} [dir] @returns {InstallSource} */
export function installSource(dir = INSTALL_DIR) {
  return parseInstallMetadata({ json: readBeside(dir, 'install.json'), ref: readBeside(dir, '.install-ref') })
}

const RELEASE_REF_RE = /^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/

/**
 * The release tag whose own commit is installed, else null. A release whose images were late got an older commit, which is not that release.
 * @param {InstallSource} source @returns {string | null}
 */
export const installedRelease = source =>
  source.kind === 'installed' && source.behind === null && RELEASE_REF_RE.test(source.ref) ? source.ref : null

/** Which Kovo a CLI is: two git installs can have the same package version, so their commit counts too. */
function ownVersion() {
  try {
    const source = installSource()
    return source.kind === 'package' ? CLI_VERSION : `${CLI_VERSION} ${source.commit ?? source.ref}`
  } catch (error) {
    // What needs the install record refuses it with its own error; `kovo --help` and the like go on without it.
    if (error instanceof CliError) return `${CLI_VERSION} (unreadable install record)`
    throw error
  }
}

/**
 * Names this very Kovo in the records it leaves for later commands. Read when the process starts: an installer can put another version in
 * its place while a background job is at work.
 */
export const THIS_KOVO = ownVersion()

/**
 * The web address of a page of `docs/`, as it was in the commit or release of this CLI (`ref` only when an old installer
 * recorded no commit). For a place that has no `kovo guide`: a system without Kovo, or an install without its guide.
 * @param {string} page below `docs/`, without `.md` @param {InstallSource} [source] @returns {string}
 */
export function docsAddress(page, source = installSource()) {
  const version = source.kind === 'package' ? DEFAULT_IMAGE_TAG : (source.commit ?? source.ref)
  return `https://raw.githubusercontent.com/kovo-sh/kovo/${version}/docs/${page}.md`
}

/**
 * What `kovo --version` prints: the package version, plus the installed git ref and commit when the installer put
 * this CLI in place from a branch or tag that is not exactly this release. A release commit still has the package version of the release
 * before (only the npm package is stamped), so an installed release tag gives the number.
 * @param {InstallSource} source
 */
export function versionLabel(source) {
  switch (source.kind) {
    case 'package':
      return CLI_VERSION
    case 'installed': {
      const commit = source.commit ? ` @ ${source.commit.slice(0, 12)}` : ''
      if (source.ref === DEFAULT_IMAGE_TAG && !commit) return CLI_VERSION
      return `${installedRelease(source)?.slice(1) ?? CLI_VERSION} (installed from ${source.ref}${commit})`
    }
    default:
      throw new Error(`unhandled install source: ${JSON.stringify(source)}`)
  }
}

/**
 * Which Node runs this CLI, for bug reports: the installers either download a private runtime into
 * ~/.kovo/runtime/node or reuse the system Node that was new enough at install time.
 */
export function nodeRuntimeLabel(ctx) {
  const privateRoot = join(ctx.homedir, '.kovo', 'runtime', 'node')
  const rel = relative(privateRoot, ctx.nodeExecPath)
  const isPrivate = rel !== '' && !rel.startsWith('..') && !isAbsolute(rel)
  return isPrivate ? `(Kovo's private Node at ${ctx.nodeExecPath})` : `(system Node at ${ctx.nodeExecPath})`
}
