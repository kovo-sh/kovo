/**
 * Bounded repo-guard scans (`scripts/lib/test-impact-repo-guards.mts` over `test-impact-url-fold.mts`):
 * - a string builder with n independent conditionals, concatenated with itself (`page() + page()`), used to fold to
 *   2^2n alternatives and exhaust the derive worker's heap; it now folds in linear space and keeps the test's precise
 *   edges, while a repo anchor reached only through an alternative (`(env ?? '') + root/…`) is never dropped;
 * - one test whose analysis throws, or whose worker dies mid-analysis, stays a repo-wide guard with the failure
 *   logged, is not cached, and costs no other test its derivation (real-process CLI over a fixture repo).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { repoGuardTests } from '../scripts/lib/test-impact-repo-guards.mts'

const CLI = join(import.meta.dirname, '..', 'scripts/lib/test-impact-repo-guards.mts')

function scratchDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function fixtureRepo(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = scratchDir(t, 'kovo-repo-guards-growth-')
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** A sandboxed per-host cache and one derive lane. */
function hostEnv(t: TestContext, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_CACHE_DIR: scratchDir(t, 'kovo-repo-guards-growth-cache-'),
    KOVO_FAST_TEST_JOBS: '1',
    ...extra,
  }
  delete env.NODE_TEST_CONTEXT
  return env
}

const cached = (env: NodeJS.ProcessEnv): string[] =>
  Object.keys(
    (
      JSON.parse(
        readFileSync(join(env.KOVO_CACHE_DIR ?? '', 'test-impact-repo-guards.json'), 'utf8'),
      ) as {
        tests: Record<string, unknown>
      }
    ).tests,
  ).sort()

/** 16 independent `?:` choices per `page()`: `page() + page()` once folded to 2^32 strings. */
const STRING_BUILDER =
  "import { readFileSync } from 'node:fs'\nimport { test } from 'node:test'\n" +
  'type Page = { readonly [k: string]: string | undefined }\n' +
  'const opt = (v: string, cur: string) => `<option value="${v}"${v === cur ? " selected" : ""}>${v}</option>`\n' +
  'const page = (o: Page = {}): string =>\n  `<form action="${o.action ?? "/items"}">` +\n' +
  Array.from(
    { length: 8 },
    (_, i) => `  opt('a${i}', o.f${i} ?? 'a${i}') + opt('b${i}', o.f${i} ?? 'a${i}') +\n`,
  ).join('') +
  "  '</form>'\n" +
  'const html = (text: string): number => text.length\n' +
  "test('builder', () => {\n  html(page() + page())\n" +
  "  readFileSync(new URL('./fixtures/pins.json', import.meta.url), 'utf8')\n})\n"

/** The repo anchor sits behind an empty-string alternative: it must survive any widening of the later operand. */
const ANCHOR_BEHIND_ALTERNATIVE =
  "import { readFileSync } from 'node:fs'\nimport { join } from 'node:path'\nimport { test } from 'node:test'\n" +
  "test('anchor', () => {\n  readFileSync(\n    (process.env.PREFIX ?? '') +\n" +
  "      (process.env.PICK ? join(process.cwd(), 'scripts/one.json') : join(process.cwd(), 'scripts/two.json')),\n" +
  '  )\n})\n'

const PLAIN = "import { test } from 'node:test'\ntest('plain', () => {})\n"

test('page() + page() over a 16-choice string builder derives in linear space with precise edges', t => {
  const root = fixtureRepo(t, {
    'tests/builder.test.ts': STRING_BUILDER,
    'tests/fixtures/pins.json': '{}',
    'tests/anchor.test.ts': ANCHOR_BEHIND_ALTERNATIVE,
    'scripts/one.json': '{}',
    'scripts/two.json': '{}',
  })
  const scan = repoGuardTests(root, hostEnv(t))
  assert.deepEqual(scan.tests, [])
  assert.deepEqual(scan.edges.get('tests/builder.test.ts'), [['tests/fixtures/pins.json', 'path']])
  assert.deepEqual(scan.edges.get('tests/anchor.test.ts'), [
    ['scripts/one.json', 'path'],
    ['scripts/two.json', 'path'],
  ])
})

/** In derive workers only: reading `tests/crash.test.ts` ends the worker thread (exit 9) mid-analysis. */
const CRASH_PRELOAD = Buffer.from(
  "import fs from 'node:fs'\nimport { syncBuiltinESMExports } from 'node:module'\n" +
    "import { isMainThread } from 'node:worker_threads'\nif (!isMainThread) {\n" +
    '  const read = fs.readFileSync\n' +
    "  fs.readFileSync = (p, ...rest) => (String(p).endsWith('tests/crash.test.ts') ? process.exit(9) : read(p, ...rest))\n" +
    '  syncBuiltinESMExports()\n}\n',
).toString('base64')

test('CLI (real process): a thrown analysis and a dead worker each fail closed for their own test only', t => {
  const root = fixtureRepo(t, {
    'tests/a-plain.test.ts': PLAIN,
    'tests/crash.test.ts': PLAIN,
    'tests/z-plain.test.ts': PLAIN,
  })
  symlinkSync(join(root, 'tests/missing-target.ts'), join(root, 'tests/dangling.test.ts'))
  const env = hostEnv(t, {
    NODE_OPTIONS:
      `${process.env.NODE_OPTIONS ?? ''} --import=data:text/javascript;base64,${CRASH_PRELOAD}`.trim(),
  })
  const first = spawnSync(process.execPath, [CLI], { cwd: root, env, encoding: 'utf8' })
  assert.equal(first.status, 0, first.stderr)
  assert.match(first.stdout, /^repo-guard tests: 2 /)
  assert.match(
    first.stderr,
    /test-impact-repo-guards: tests\/crash\.test\.ts: always-on, analysis failed: derive worker exited 9\n/,
  )
  assert.match(
    first.stderr,
    /test-impact-repo-guards: tests\/dangling\.test\.ts: always-on, analysis failed: test-impact-repo-guards: cannot read tests\/dangling\.test\.ts\n/,
  )
  // The worker that died on `crash` was replaced: `z-plain` after it still derived, and only real entries are cached.
  assert.deepEqual(cached(env), ['tests/a-plain.test.ts', 'tests/z-plain.test.ts'])
})
