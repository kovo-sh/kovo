/** Which fast suites read the production bundle, and whether it must be built before they run. */
import { existsSync, lstatSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { buildInputsDigest } from './build-inputs.mts'

const BUILD_SUITE_PATH_RE = /^tests\/(?:ui\/|ux-|ui-|e2e-)/
const BUILD_SUITE_TEXT = [
  /\bbuild\/(?:server|client)\b|['"]build['"]\s*,\s*['"](?:server|client)['"]/,
  /\bnpm\s+(?:run\s+build|pack)\b|['"]run['"]\s*,\s*['"]build['"]/,
]

/**
 * True when the fast suite `file` may consume a build artifact (`build/server`, `npm run build`, UI / e2e suites).
 * It decides only whether the check builds the bundle first (`pre-enqueue-tree-check.mts`), never whether it runs.
 */
export function needsBuild(root: string, file: string): boolean {
  if (BUILD_SUITE_PATH_RE.test(file)) return true
  const text = readFileSync(resolve(root, file), 'utf8')
  return BUILD_SUITE_TEXT.some(re => re.test(text))
}

/** The production server bundle a build-artifact consumer reads. */
export const PRODUCTION_BUNDLE = 'build/server/server.js'

/** True when `root` lacks the production bundle and a file of `tests` may consume it: build it before they run. */
export const bundleMissingFor = (root: string, tests: readonly string[]): boolean =>
  !existsSync(resolve(root, PRODUCTION_BUNDLE)) &&
  tests.some(t => existsSync(resolve(root, t)) && needsBuild(root, t))

/** The stamp `gate-build-reuse.sh` reads too: the digest of the build inputs that the bundle was made from. */
const BUNDLE_STAMP = 'build/.kovo-build-inputs.sha256'

/**
 * Remove a `build/` directory that is not proven to be the bundle of this checkout. A pool slot keeps the directory of
 * the tree it checked before, and a suite that reads that one judges another branch. Call it before any suite runs. A
 * link is the worker's shared bundle, which was compared with its commit when the link was made.
 */
export function dropForeignBundle(root: string): void {
  const dir = resolve(root, 'build')
  const at = lstatSync(dir, { throwIfNoEntry: false })
  if (!at || at.isSymbolicLink()) return
  const stamp = resolve(root, BUNDLE_STAMP)
  const own =
    [PRODUCTION_BUNDLE, 'build/client', BUNDLE_STAMP].every(p => existsSync(resolve(root, p))) &&
    readFileSync(stamp, 'utf8').trim() === buildInputsDigest(root)
  if (!own) rmSync(dir, { recursive: true, force: true })
}

/** Say which build inputs the bundle just built in `root` comes from, so the next check of the same inputs keeps it. */
export function stampBundle(root: string): void {
  const digest = buildInputsDigest(root)
  if (digest) writeFileSync(resolve(root, BUNDLE_STAMP), `${digest}\n`)
}
