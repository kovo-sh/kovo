/** Which fast suites read the production bundle, and whether it must be built before they run. */
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'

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
