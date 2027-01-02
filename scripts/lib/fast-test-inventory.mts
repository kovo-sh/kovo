/** The fast-test universe of a checkout: its top-level suites minus run-fast-tests.sh's tier exclusions. */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'

export const FAST_TEST_RE = /^tests\/(?:(?:sim|kernel-prop|chaos|coding-prove)\/)?[^/]+\.test\.ts$/
export const RUN_FAST_TESTS = 'scripts/run-fast-tests.sh'
/** Tier rows (`"tier|tests/x.test.ts|reason"`) in run-fast-tests.sh EXCLUDE_SPECS / UI_TIER_PINNED. */
const TIER_ROW_RE = /^\s*"([a-z][a-z0-9-]*)\|(tests\/[^|"]+\.test\.ts)\|/gm
/** Where the tests of a tier run (.github/workflows/verify.yml). */
const TIER_RUNS: ReadonlyMap<string, string> = new Map([
  ['docker-live', 'on GitHub in boundaries or docker-smoke'],
  ['ui-pinned', 'on GitHub in e2e-ui'],
  ['ui', 'on GitHub in e2e-ui'],
  ['ui-broken', 'nowhere until it is repaired'],
])

/** The suites the runner script `text` (run-fast-tests.sh) keeps in another tier, with that tier. */
export const tierExcluded = (text: string): ReadonlyMap<string, string> =>
  new Map([...text.matchAll(TIER_ROW_RE)].map(m => [m[2]!, m[1]!]))

/** `<test> (<tier>: runs <where>)`, for a test that no fast run holds. */
export const otherTierNote = (test: string, tier: string): string =>
  `${test} (${tier}: runs ${TIER_RUNS.get(tier) ?? `where ${RUN_FAST_TESTS} says`})`

/**
 * What the fast runner runs: its own suites and, of the `changed` files, a test it runs only when asked for by name (a
 * browser suite below `tests/ui/`). `excluded`: the tests of another tier, which it never runs.
 */
export function listFastTests(
  root: string,
  changed: readonly string[] = [],
): { universe: string[]; excluded: ReadonlyMap<string, string> } {
  const runner = resolve(root, RUN_FAST_TESTS)
  const excluded = tierExcluded(existsSync(runner) ? readFileSync(runner, 'utf8') : '')
  const universe = new Set(
    changed.filter(
      f => /^tests\/.+\.test\.ts$/.test(f) && !excluded.has(f) && existsSync(resolve(root, f)),
    ),
  )
  for (const sub of ['', 'sim/', 'kernel-prop/', 'chaos/', 'coding-prove/']) {
    let names: string[]
    try {
      names = readdirSync(resolve(root, 'tests', sub))
    } catch {
      continue
    }
    for (const name of names) {
      const rel = `tests/${sub}${name}`
      if (FAST_TEST_RE.test(rel) && !excluded.has(rel)) universe.add(rel)
    }
  }
  return { universe: [...universe].sort(), excluded }
}
