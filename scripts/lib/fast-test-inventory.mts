/** The fast-test universe of a checkout: its top-level suites minus run-fast-tests.sh's tier exclusions. */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'

export const FAST_TEST_RE = /^tests\/(?:(?:sim|kernel-prop|chaos|coding-prove)\/)?[^/]+\.test\.ts$/
const RUN_FAST_TESTS = 'scripts/run-fast-tests.sh'
/** Tier rows (`"tier|tests/x.test.ts|reason"`) in run-fast-tests.sh EXCLUDE_SPECS / UI_TIER_PINNED. */
const TIER_ROW_RE = /^\s*"[a-z][a-z0-9-]*\|(tests\/[^|"]+\.test\.ts)\|/gm

export function listFastTests(
  root: string,
  changed: readonly string[] = [],
): { universe: string[]; excluded: Set<string> } {
  const excluded = new Set<string>()
  const runner = resolve(root, RUN_FAST_TESTS)
  if (existsSync(runner)) {
    for (const m of readFileSync(runner, 'utf8').matchAll(TIER_ROW_RE)) excluded.add(m[1])
  }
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
