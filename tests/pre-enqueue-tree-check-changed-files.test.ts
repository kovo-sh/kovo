/**
 * Regression (pmr-0efed67d4c38): the pool-node `tree` CLI handed the merged-tree check `changedFiles: []` on the
 * sharded fanout's `--checks-only` role and on a `--pinned --files` run, so every changed-file-keyed gate (parity pin
 * signatures, Proof-GT replay, the base-pinned clean-twin fuzzer + R3-05 mutator link) silently passed there. The
 * real CLI now derives the branch's changed files from its main fork point on both roles: a branch adding an
 * unreadable parity corpus case is refused `parity-pin` — the first changed-file gate checkMergedTree runs.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'

const REPO = resolve(import.meta.dirname, '..')
const CLI = join(REPO, 'scripts', 'lib', 'pre-enqueue-check.mts')
const { NODE_TEST_CONTEXT: _parent, ...baseEnv } = process.env
const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-tree-changed-')))
after(() => rmSync(root, { recursive: true, force: true }))
const env = {
  ...baseEnv,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  KOVO_TMPDIR: root,
}
const repo = join(root, 'repo')
mkdirSync(repo)
const sh = (...args: string[]): string => {
  const r = spawnSync('git', ['-C', repo, ...args], { env, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
const put = (rel: string, body: string) => {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
}
sh('init', '-q', '-b', 'main')
put('README.md', 'base\n')
sh('add', '-A')
sh('commit', '-q', '-m', 'base')
const MAIN = sh('rev-parse', 'HEAD')
sh('checkout', '-q', '-b', 'branch')
put('tests/parity/corpus/broken.json', '{ not json\n')
sh('add', '-A')
sh('commit', '-q', '-m', 'branch adds an unreadable corpus case')
const TIP = sh('rev-parse', 'HEAD')

function tree(...role: string[]) {
  const r = spawnSync(process.execPath, [CLI, 'tree', '--main', MAIN, '--tip', TIP, ...role], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  const line = r.stdout.split('\n').find(l => l.startsWith('PRE_ENQUEUE_RESULT '))
  assert.ok(line, `no result line (exit ${r.status}): ${r.stdout}\n${r.stderr}`)
  return { status: r.status, result: JSON.parse(line.slice('PRE_ENQUEUE_RESULT '.length)) }
}

for (const role of [['--checks-only'], ['--pinned', '--files', '["tests/x.test.ts"]']]) {
  test(`real tree CLI ${role[0]}: the branch's changed files reach the merged-tree gates`, () => {
    const { status, result } = tree(...role)
    assert.equal(status, 1, JSON.stringify(result))
    assert.equal(result.reason, 'parity-pin', JSON.stringify(result))
    assert.deepEqual(result.failedFiles, ['tests/parity/corpus/broken.json'])
  })
}
