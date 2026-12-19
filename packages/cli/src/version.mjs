// Single source of truth for the CLI version and the container image tags it pins.
import { readFileSync } from 'node:fs'
import { isAbsolute, join, relative } from 'node:path'

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

/** Published `@kovo-sh/cli` version (stamped by release.yml at publish time). */
export const CLI_VERSION = String(pkg.version)

/** Every published CLI pins the container images released under the same tag. */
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
 * @typedef {{ kind: 'package' }
 *   | { kind: 'installed', ref: string, commit: string | null }} InstallSource
 *   `installed`: the CLI came from install/install.sh or install.ps1 at a git ref (`install.json` beside package.json);
 *   `package`: npm / a source checkout, where the package version is the whole story.
 */

const INSTALL_REF_RE = /^[A-Za-z0-9._/-]{1,200}$/
const COMMIT_RE = /^[0-9a-f]{40}$/

/**
 * Parse the installer's metadata: install.sh and install.ps1 write `install.json` (`{"ref", "commit"}`); installs by an
 * older install.ps1 carry only the plain `.install-ref`. Anything malformed is not trusted and falls back to the
 * package version.
 * @param {{ json: string | null, ref: string | null }} files
 * @returns {InstallSource}
 */
export function parseInstallMetadata(files) {
  let parsed = null
  if (files.json !== null) {
    try {
      parsed = JSON.parse(files.json)
    } catch {
      parsed = null
    }
  }
  const candidate = typeof parsed?.ref === 'string' ? parsed.ref : (files.ref?.trim() ?? '')
  if (!INSTALL_REF_RE.test(candidate)) return { kind: 'package' }
  const commit = typeof parsed?.commit === 'string' && COMMIT_RE.test(parsed.commit) ? parsed.commit : null
  return { kind: 'installed', ref: candidate, commit }
}

function readBeside(name) {
  try {
    return readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

/** @returns {InstallSource} */
export function installSource() {
  return parseInstallMetadata({ json: readBeside('install.json'), ref: readBeside('.install-ref') })
}

/**
 * What `kovo --version` prints: the package version, plus the installed git ref and commit when the installer put
 * this CLI in place from a branch or tag that is not exactly this release.
 * @param {InstallSource} source
 */
export function versionLabel(source) {
  switch (source.kind) {
    case 'package':
      return CLI_VERSION
    case 'installed': {
      const commit = source.commit ? ` @ ${source.commit.slice(0, 12)}` : ''
      if (source.ref === DEFAULT_IMAGE_TAG && !commit) return CLI_VERSION
      return `${CLI_VERSION} (installed from ${source.ref}${commit})`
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
