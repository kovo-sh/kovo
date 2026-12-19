import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  hasChangedNegativeTest,
  parseAddedLines,
} from '../scripts/check-merge-train-negative-tests.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-merge-train-negative-tests.mts')

function sh(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout
}

function write(root: string, rel: string, body: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), body)
}

/** Temp repo with `main` holding one module per watched family plus an unrelated file; HEAD on a feature branch. */
function fixtureRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'mt-negtest-'))
  sh(root, 'init', '-q', '-b', 'main')
  sh(root, 'config', 'user.email', 'qa@example.invalid')
  sh(root, 'config', 'user.name', 'qa')
  write(root, 'scripts/lib/merge-train-land.mts', 'export const land = (ok: boolean) => ok\n')
  write(root, 'scripts/lib/pre-enqueue-check.mts', 'export const check = (ok: boolean) => ok\n')
  write(root, 'scripts/lib/merge-batch-blame.mts', 'export const blame = (ok: boolean) => !ok\n')
  write(root, 'src/app.ts', 'export const app = 1\n')
  sh(root, 'add', '-A')
  sh(root, 'commit', '-qm', 'base')
  sh(root, 'checkout', '-qb', 'feature')
  return root
}

function commitAll(root: string): void {
  sh(root, 'add', '-A')
  sh(root, 'commit', '-qm', 'change')
}

function runCheck(root: string) {
  const started = performance.now()
  const r = spawnSync(process.execPath, [SCRIPT, '--base', 'main'], { cwd: root, encoding: 'utf8' })
  return { status: r.status, stderr: r.stderr, stdout: r.stdout, ms: performance.now() - started }
}

describe('check-merge-train-negative-tests (real git, real process)', () => {
  test('merge-train production change with no test change fails closed', t => {
    const root = fixtureRepo()
    t.after(() => rmSync(root, { recursive: true, force: true }))
    write(
      root,
      'scripts/lib/merge-train-land.mts',
      'export const land = (ok: boolean) => ok && true\n',
    )
    commitAll(root)
    const r = runCheck(root)
    assert.notEqual(r.status, 0)
    assert.match(r.stderr, /MERGE_TRAIN_NEGATIVE_TEST_MISSING/)
    assert.match(r.stderr, /scripts\/lib\/merge-train-land\.mts/)
    assert.match(r.stderr, /no related test file changed/)
  })

  test('pre-enqueue change with only a happy-path test fails closed', t => {
    const root = fixtureRepo()
    t.after(() => rmSync(root, { recursive: true, force: true }))
    write(
      root,
      'scripts/lib/pre-enqueue-check.mts',
      'export const check = (ok: boolean) => ok === true\n',
    )
    write(
      root,
      'tests/pre-enqueue-check.test.ts',
      [
        "import { test } from 'node:test'",
        "import assert from 'node:assert/strict'",
        "import { check } from '../scripts/lib/pre-enqueue-check.mts'",
        "test('accepts a clean tree', () => { assert.equal(check(true), true) })",
        '',
      ].join('\n'),
    )
    commitAll(root)
    const r = runCheck(root)
    assert.equal(r.status, 1)
    assert.match(r.stderr, /scripts\/lib\/pre-enqueue-check\.mts/)
    assert.match(r.stderr, /tests\/pre-enqueue-check\.test\.ts/)
  })

  test('negative assertion outside the changed lines of an existing test does not count', t => {
    const root = fixtureRepo()
    t.after(() => rmSync(root, { recursive: true, force: true }))
    write(
      root,
      'tests/merge-batch-blame.test.ts',
      "import { test } from 'node:test'\nimport assert from 'node:assert/strict'\ntest('old', () => { assert.notEqual(1, 2) })\n",
    )
    commitAll(root)
    sh(root, 'branch', '-f', 'main', 'HEAD')
    write(
      root,
      'scripts/lib/merge-batch-blame.mts',
      'export const blame = (ok: boolean) => ok !== true\n',
    )
    write(
      root,
      'tests/merge-batch-blame.test.ts',
      "import { test } from 'node:test'\nimport assert from 'node:assert/strict'\ntest('old', () => { assert.notEqual(1, 2) })\n" +
        "test('new', () => { assert.equal(1, 1) })\n",
    )
    commitAll(root)
    assert.equal(runCheck(root).status, 1)
  })

  test('merge-batch change with a negative-path test passes', t => {
    const root = fixtureRepo()
    t.after(() => rmSync(root, { recursive: true, force: true }))
    write(
      root,
      'scripts/lib/merge-batch-blame.mts',
      'export const blame = (ok: boolean) => ok !== true\n',
    )
    write(
      root,
      'tests/merge-batch-blame.test.ts',
      [
        "import { test } from 'node:test'",
        "import assert from 'node:assert/strict'",
        "import { blame } from '../scripts/lib/merge-batch-blame.mts'",
        "test('a clean member is not wrongly ejected', () => {",
        '  assert.equal(blame(true), false)',
        '})',
        '',
      ].join('\n'),
    )
    commitAll(root)
    const r = runCheck(root)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /merge-batch-blame\.test\.ts covers 1 changed train file/)
  })

  test('uncommitted (working tree) negative test counts', t => {
    const root = fixtureRepo()
    t.after(() => rmSync(root, { recursive: true, force: true }))
    write(root, 'scripts/lib/merge-train-land.mts', 'export const land = (ok: boolean) => !!ok\n')
    write(
      root,
      'tests/land-ledger.test.ts',
      "import { it } from 'vitest'\nimport { land } from '../scripts/lib/merge-train-land.mts'\n" +
        "it('refuses a torn row', () => { expect(() => land(false)).toThrow() })\n",
    )
    assert.equal(runCheck(root).status, 0)
  })

  test('unrelated diff passes fast without loading TypeScript', t => {
    const root = fixtureRepo()
    t.after(() => rmSync(root, { recursive: true, force: true }))
    write(root, 'src/app.ts', 'export const app = 2\n')
    commitAll(root)
    const r = runCheck(root)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stderr, '')
    // < 200ms of check work; allow node process start-up on a loaded worker.
    checkPerfBudget({
      file: import.meta.filename,
      name: 'unrelated-diff-fast-path',
      ms: r.ms,
      budgetMs: 2000,
    })
  })

  test('unresolvable base fails closed', t => {
    const root = fixtureRepo()
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const r = spawnSync(process.execPath, [SCRIPT, '--base', 'no-such-ref'], {
      cwd: root,
      encoding: 'utf8',
    })
    assert.equal(r.status, 1)
    assert.match(r.stderr, /fail closed/)
  })
})

describe('negative assertion recognition', () => {
  const all: Array<[number, number]> = [[1, 100]]
  const block = (body: string) => `test('x', () => {\n${body}\n})\n`
  test('accepts structural negative assertions', () => {
    for (const body of [
      'assert.throws(() => f())',
      'await assert.rejects(p)',
      'assert.notDeepStrictEqual(a, b)',
      'assert.doesNotMatch(s, /x/)',
      'assert.ok(!ejected)',
      'assert.strictEqual(held, false)',
      'expect(x).not.toContain(y)',
      'await expect(p).rejects.toThrow()',
      'expect(ok).toBe(false)',
    ])
      assert.ok(hasChangedNegativeTest('t.test.ts', block(body), all), body)
  })
  test('rejects happy-path-only assertions and assertions outside test blocks', () => {
    for (const body of [
      'assert.equal(a, 1)',
      'assert.ok(ok)',
      'expect(x).toBe(true)',
      'assert.deepEqual(a, [false])',
    ])
      assert.equal(hasChangedNegativeTest('t.test.ts', block(body), all), false, body)
    assert.equal(hasChangedNegativeTest('t.test.ts', 'assert.throws(() => f())\n', all), false)
    assert.equal(hasChangedNegativeTest('t.test.ts', block('assert.throws(() => f())'), []), false)
  })
  test('parseAddedLines reads -U0 hunks', () => {
    const diff =
      '+++ b/tests/a.test.ts\n@@ -1,0 +2,3 @@\n@@ -9 +12 @@\n@@ -20,2 +22,0 @@\n+++ /dev/null\n'
    assert.deepEqual(parseAddedLines(diff).get('tests/a.test.ts'), [
      [2, 4],
      [12, 12],
    ])
  })
})
