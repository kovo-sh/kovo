/**
 * Which changed files run every fast test, and the checkout the picker itself runs from (`test-impact.ts`,
 * `test-impact-reach.mts`). The data-file routes live in `test-impact-data-routes.mts`.
 */
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export {
  dataFileRoute,
  KERNEL_MANIFEST,
  type ScriptsJsonRoute,
} from './test-impact-data-routes.mts'

/** The files that can change how every test runs. No other file runs everything. */
const EVERY_TEST_FILES: ReadonlyMap<string, string> = new Map([
  ['package.json', 'package manifest'],
  ['package-lock.json', 'package lock file'],
  ['mise.toml', 'Node version pin'],
  ['scripts/run-fast-tests.sh', 'fast test runner'],
  ['scripts/run-fast-tests.mjs', 'fast test runner'],
  ['scripts/runtime-profile.ts', 'environment the fast test runner gives every test'],
])
const TSCONFIG_RE = /^tsconfig[^/]*\.json$/

/** Why `changed` runs every fast test (`touches <what>: <file>`), or undefined. */
export function everyTestCause(changed: readonly string[]): string | undefined {
  for (const f of changed) {
    const what = TSCONFIG_RE.test(f) ? 'TypeScript config' : EVERY_TEST_FILES.get(f)
    if (what !== undefined) return `touches ${what}: ${f}`
  }
  return undefined
}

/** The checkout this picker runs from (a fixture's symlinked picker resolves to its source). */
export const SELECTOR_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))
