/**
 * `check-verdict-flip` pins verdict assertions in existing kernel suites (`KERNEL_TEST_RE` paths and
 * `@kernel`-tagged `tests/*.test.ts`): `.test.*` files sit outside `check-kernel-review.ts`, so a silent
 * `confirmed: true -> false` flip or a dropped verdict assertion must carry a `Verdict-flip:` trailer.
 * Real-process: spawns the CLI against a throwaway loopback git repo.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const CLI = resolve(fileURLToPath(new URL('..', import.meta.url)), 'scripts/check-verdict-flip.ts')
const ORACLE_SUITE = 'tests/oracle-cross-tenant.test.ts'
const TAGGED_SUITE = 'tests/tenant-boundary.test.ts'
const PLAIN_SUITE = 'tests/dashboard-copy.test.ts'

function makeRepo(t: { after: (fn: () => void) => void }) {
  const repo = mkdtempSync(join(tmpdir(), 'vf-kernel-suite-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args],
      {
        cwd: repo,
        encoding: 'utf8',
      },
    ).trim()
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'tests'))
  writeFileSync(
    join(repo, ORACLE_SUITE),
    'test("tp", () => {\n  assert.equal(out.confirmed, true)\n})\n',
  )
  writeFileSync(
    join(repo, TAGGED_SUITE),
    '// @kernel\ntest("fp", () => {\n  assert.equal(res.verdict, \'rejected\')\n})\n',
  )
  writeFileSync(
    join(repo, PLAIN_SUITE),
    'test("x", () => {\n  assert.equal(row.confirmed, true)\n})\n',
  )
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  const base = git('rev-parse', 'HEAD')
  const commit = (file: string, body: string, msg: string) => {
    writeFileSync(join(repo, file), body)
    git('add', '.')
    git('commit', '-q', '-m', msg)
  }
  const run = () => {
    const r = spawnSync(process.execPath, [CLI, '--root', repo, '--base', base, '--json'], {
      encoding: 'utf8',
    })
    return {
      status: r.status,
      json: JSON.parse(r.stdout) as {
        kernelSuiteFlips: Array<{ file: string; after: string | null }>
      },
    }
  }
  return { git, commit, run }
}

test('KERNEL_TEST_RE suite: confirmed true -> false flip fails without trailer, passes with one', t => {
  const r = makeRepo(t)
  r.commit(
    ORACLE_SUITE,
    'test("tp", () => {\n  assert.equal(out.confirmed, false)\n})\n',
    'fix(oracle): tighten',
  )
  const failed = r.run()
  assert.equal(failed.status, 1)
  assert.deepEqual(
    failed.json.kernelSuiteFlips.map(f => f.file),
    [ORACLE_SUITE],
  )
  r.git(
    'commit',
    '-q',
    '--amend',
    '-m',
    'fix(oracle): tighten\n\nVerdict-flip: tp-cross-tenant previous TP encoded an FP replay',
  )
  assert.equal(r.run().status, 0)
})

test('@kernel-tagged suite: rejected -> confirmed flip and a removed verdict assertion both fail', t => {
  const r = makeRepo(t)
  r.commit(
    TAGGED_SUITE,
    '// @kernel\ntest("fp", () => {\n  assert.equal(res.verdict, \'confirmed\')\n})\n',
    'test: flip',
  )
  assert.equal(r.run().status, 1)
  r.commit(TAGGED_SUITE, '// @kernel\ntest("fp", () => {\n})\n', 'test: drop assertion')
  const removed = r.run()
  assert.equal(removed.status, 1)
  assert.equal(removed.json.kernelSuiteFlips[0]!.after, null)
})

test('non-kernel suites, new kernel suites and additive kernel assertions pass without a trailer', t => {
  const r = makeRepo(t)
  r.commit(
    PLAIN_SUITE,
    'test("x", () => {\n  assert.equal(row.confirmed, false)\n})\n',
    'test: copy',
  )
  r.commit(
    'tests/oracle-new.test.ts',
    'test("n", () => {\n  assert.equal(out.confirmed, false)\n})\n',
    'test: new',
  )
  r.commit(
    ORACLE_SUITE,
    'test("tp", () => {\n  assert.equal(out.confirmed, true)\n})\ntest("fp", () => {\n  assert.equal(out.confirmed, false)\n})\n',
    'test: add fp twin',
  )
  const ok = r.run()
  assert.equal(ok.status, 0)
  assert.deepEqual(ok.json.kernelSuiteFlips, [])
})
