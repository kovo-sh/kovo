/**
 * The throwaway repo of the waived main-red lock suites (merge-batch-waived-lock-proof*.test.ts): a red main under a lock and
 * the branches that land over it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { readRedLock } from '../../scripts/lib/main-red-lock-ownership.mts'
import { writeMainRedLock } from '../../scripts/lib/merge-batch-main-red.mts'

export const MERGE_BATCH = join(import.meta.dirname, '..', '..', 'scripts', 'merge-batch.mjs')
export const RED_TEST = 'tests/t.test.ts'
/** A real registry label: it holds a comma, the separator of the lock's `failed_jobs`. */
export const COMMA_CHECK = 'static: semantic-regex & wordlist ban (monotonic ratchet, tombstones)'

export const ENV: NodeJS.ProcessEnv = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** main holds a broken RED_TEST; `other` never touches it, `fix` repairs it. The scoped runner reads the file. */
export function setup(t: TestContext, checks: readonly string[] = [], header = '') {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lock-proof-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  for (const d of ['tests', 'scripts']) mkdirSync(join(repo, d), { recursive: true })
  mkdirSync(stateDir)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', file)
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(
    join(repo, 'scripts/run-fast-tests.sh'),
    `if grep -q broken ${RED_TEST}; then echo "TEST_FAIL ${RED_TEST}: 1 of 1 test(s) failed: case"; exit 1; fi\n` +
      `echo "PASS ${RED_TEST}: 1 passed"\n`,
  )
  commit(RED_TEST, `${header}broken\n`)
  for (const [branch, file, body] of [
    ['other', 'other.md', 'unrelated\n'],
    ['fix', RED_TEST, `${header}fixed\n`],
  ] as const) {
    git('checkout', '-q', '-b', branch, 'main')
    commit(file, body)
    git('checkout', '-q', 'main')
  }
  const lockFile = join(stateDir, 'main-red.lock')
  const tests = checks.length ? [] : [RED_TEST]
  const at = '2026-12-26T00:00:00.000Z'
  writeMainRedLock(lockFile, { base: 'main', baseSha: git('rev-parse', 'main'), tests, checks, at })
  return { root, repo, stateDir, lockFile, git, token: readRedLock(lockFile)!.token }
}
