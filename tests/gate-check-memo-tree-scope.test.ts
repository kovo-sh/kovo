/**
 * GATE-25S-FIX a: the gate check memo keys tree-only checks by (tree, toolchain, check) alone, so the real
 * `gate-check-memo.mts` CLI hits a PASS recorded in ANOTHER worktree path against ANOTHER base commit when the tree is
 * identical, keeps the exact base for checks that read the base ref (argv-free `KOVO_GATE_BASE_REF` readers, directly
 * or through an import), and misses as soon as the tree changes. Pre-enqueue's typecheck PASS (GATE_TSC_MEMO, what
 * pre-enqueue-tree-memo.mts records) is the merge gate's `tsc` row hit.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'

import { GATE_TSC_MEMO, openGateMemo, staticMemoCheck } from '../scripts/lib/gate-memo.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'

const CLI = resolve('scripts/lib/gate-check-memo.mts')
const root = mkdtempSync(join(resolveKovoTmpDir(), 'gate-memo-tree-scope-'))
after(() => rmSync(root, { recursive: true, force: true }))
const env = { ...process.env, KOVO_GATE_MEMO_DIR: join(root, 'memo'), KOVO_GATE_NO_MEMO: '' }

const git = (cwd: string, ...args: string[]) =>
  execFileSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@e', '-c', 'commit.gpgsign=false', ...args],
    { cwd, encoding: 'utf8' },
  ).trim()
const write = (dir: string, rel: string, text: string) => {
  mkdirSync(join(dir, rel, '..'), { recursive: true })
  writeFileSync(join(dir, rel), text)
}

const repo = join(root, 'repo')
mkdirSync(repo)
git(repo, 'init', '--quiet')
write(repo, 'scripts/check-pure.mts', "import './lib/walk.mts'\nconsole.log('ok')\n")
write(repo, 'scripts/lib/walk.mts', 'export const walk = 1\n')
write(repo, 'scripts/check-ratchet.mts', 'console.log(process.env.KOVO_GATE_BASE_REF)\n')
write(
  repo,
  'scripts/check-indirect.mts',
  "import { base } from './lib/base.mts'\nconsole.log(base)\n",
)
write(repo, 'scripts/lib/base.mts', 'export const base = process.env.KOVO_GATE_BASE_REF\n')
git(repo, 'add', '.')
git(repo, 'commit', '--quiet', '-m', 'c0')
const base0 = git(repo, 'rev-parse', 'HEAD')
write(repo, 'README.md', 'one\n')
git(repo, 'add', '.')
git(repo, 'commit', '--quiet', '-m', 'c1')
const base1 = git(repo, 'rev-parse', 'HEAD')
write(repo, 'docs.md', 'two\n')
git(repo, 'add', '.')
git(repo, 'commit', '--quiet', '-m', 'c2')
// A second checkout of the same commit at another absolute path (another warm slot / host layout).
const other = join(root, 'other-slot')
git(repo, 'worktree', 'add', '--quiet', '--detach', other, 'HEAD')

const row = (script: string) => ['static', script, 'node', `scripts/${script}.mts`].join('\t')
const ROWS = ['tsc', row('check-pure'), row('check-ratchet'), row('check-indirect')]

function memo(cwd: string, mode: 'hits' | 'pass', base: string, rows: readonly string[]) {
  const r = spawnSync(process.execPath, [CLI, mode, '--base', base], {
    cwd,
    env,
    input: `${rows.join('\n')}\n`,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return { hits: r.stdout.split('\n').filter(Boolean), stderr: r.stderr }
}

test('scope: argv-free base readers (direct or imported) keep the base; a pure closure is tree-only', () => {
  const check = (script: string) => staticMemoCheck(repo, { script, args: [] })
  assert.equal(check('scripts/check-pure.mts').scope, 'tree')
  assert.equal(check('scripts/check-ratchet.mts').scope, 'base')
  assert.equal(check('scripts/check-indirect.mts').scope, 'base')
  assert.equal(
    staticMemoCheck(repo, { script: 'scripts/check-pure.mts', args: ['--base', 'x'] }).scope,
    'base',
  )
  // Fail closed: an unreadable script is never tree-only.
  assert.equal(check('scripts/check-missing.mts').scope, 'base')
})

test('a tree-only PASS hits from another worktree path and another base; base readers need their exact base', () => {
  memo(repo, 'pass', base0, ROWS)
  const moved = memo(other, 'hits', base1, ROWS)
  assert.deepEqual(moved.hits, ['tsc', row('check-pure')])
  assert.match(moved.stderr, /check=static:check-ratchet reason=no_exact_pass:base:/)
  assert.match(moved.stderr, /check=static:check-indirect reason=no_exact_pass:base:/)
  assert.deepEqual(memo(other, 'hits', base0, ROWS).hits, ROWS)
})

test('a changed tree misses every row', () => {
  const changed = join(root, 'changed-slot')
  git(repo, 'worktree', 'add', '--quiet', '--detach', changed, 'HEAD')
  write(changed, 'docs.md', 'three\n')
  git(changed, 'commit', '--quiet', '-am', 'c3')
  const r = memo(changed, 'hits', base0, ROWS)
  assert.deepEqual(r.hits, [])
  assert.match(r.stderr, /GATE_CHECK_MEMO tree=\w+ hits=0 rows=4/)
})

test("pre-enqueue's recorded typecheck PASS is the merge gate's tsc hit", () => {
  const fresh = { ...env, KOVO_GATE_MEMO_DIR: join(root, 'memo-pre-enqueue') }
  const pre = openGateMemo(repo, base0, fresh)
  assert.ok(pre)
  pre.pass(GATE_TSC_MEMO) // exactly what pre-enqueue-tree-memo.mts records on a clean `tsc: 'ok'`
  const r = spawnSync(process.execPath, [CLI, 'hits', '--base', base1], {
    cwd: other,
    env: fresh,
    input: 'tsc\n',
    encoding: 'utf8',
  })
  assert.equal(r.stdout.trim(), 'tsc', r.stderr)
})
