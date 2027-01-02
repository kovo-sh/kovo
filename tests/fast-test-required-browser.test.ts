/**
 * `KOVO_REQUIRE_BROWSER_TESTS=1`, through the real scripts/run-fast-tests.sh on small suites: a case that skips for want of a
 * browser fails its file, which the log names. Without the variable it stays a skip. No browser is started.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const SWITCH = 'KOVO_REQUIRE_BROWSER_TESTS'
const GAP = 'no Playwright Chromium on this node: launch failed\\n  at /x # 1'

const SUITES = {
  'case.test.ts': `import { test } from 'node:test'
test('runs', () => {})
test('opens a page', t => t.skip('${GAP}'))
`,
  'block.test.ts': `import { describe, test } from 'node:test'
describe('pages', { skip: 'Browser setup unavailable' }, () => { test('opens', () => {}) })
`,
  'engine.test.ts': `import { test } from 'node:test'
test('starts a container', { skip: 'no Docker engine' }, () => {})
test('gives no reason', { skip: true }, () => {})
test('sees where the browsers are', () => {
  const hidden = (process.env.PLAYWRIGHT_BROWSERS_PATH ?? '').startsWith('/nonexistent/')
  if (hidden) throw new Error('the browser is hidden')
})
`,
}

function runner(t: TestContext, names: readonly (keyof typeof SUITES)[], ...args: string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-required-browser-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const tests = join(dir, 'tests')
  mkdirSync(tests)
  for (const name of names) writeFileSync(join(tests, name), SUITES[name])
  return (value: string | undefined) => {
    // Under the gate's own runner this process has the hidden path; the run started here decides for itself.
    const own = { PLAYWRIGHT_BROWSERS_PATH: undefined, KOVO_FAST_TEST_TIMINGS: '0' }
    const env = { ...process.env, ...own, [SWITCH]: value }
    const script = join(ROOT, 'scripts/run-fast-tests.sh')
    const all = [script, '--suites-only', '--jobs', '2', '--tests-dir', tests, ...args]
    const done = spawnSync('bash', all, { cwd: ROOT, encoding: 'utf8', env })
    return { code: done.status, text: `${done.stdout}\n${done.stderr}` }
  }
}

test('a skip for want of a browser fails its file when the browser is required, and is a skip when it is not', t => {
  const run = runner(t, ['case.test.ts', 'block.test.ts'])
  const optional = run(undefined)
  assert.equal(optional.code, 0, optional.text)
  assert.match(optional.text, /2\/2 files passed.* 2 skipped/)

  const required = run('1')
  assert.equal(required.code, 1, required.text)
  assert.match(required.text, /0\/2 files passed, 2 failed/)
  const fails = (file: string, name: string, reason: string) => {
    const line =
      required.text.split('\n').find(l => l.includes(`FAIL tests/${file} (1 unlisted`)) ?? ''
    assert.ok(line.includes(`${name} — skipped for want of a browser`), required.text)
    assert.ok(line.includes(reason), line)
  }
  fails('case.test.ts', 'opens a page', 'no Playwright Chromium on this node: launch failed')
  fails('block.test.ts', 'pages', 'Browser setup unavailable')
})

test('with the browser required, other skips stay skips and the suites can find the browser', t => {
  const run = runner(t, ['engine.test.ts'])
  const required = run('1')
  assert.equal(required.code, 0, required.text)
  assert.match(required.text, /1\/1 files passed.* 2 skipped/)
  assert.match(run(undefined).text, /the browser is hidden/, 'a run without the switch hides it')
})

test('the modes that would not apply the switch refuse it', t => {
  for (const args of [['--files', 'tests/case.test.ts'], ['--pool']]) {
    const refused = runner(t, ['case.test.ts'], ...args)('1')
    assert.equal(refused.code, 2, refused.text)
    assert.match(refused.text, /KOVO_REQUIRE_BROWSER_TESTS=1 cannot be combined/)
  }
})
