/**
 * Gate memo toolchain diagnostics (scripts/lib/gate-memo.mts): a PASS recorded on the same tree + check under another
 * installed-deps digest stays a MISS (the key never relaxes across toolchains), but the miss names why:
 * `reason=toolchain_mismatch memo_key_mismatch=deps` instead of a silent `no_exact_pass`. Real process: the
 * `gate-check-memo.mts` CLI over a fixture checkout whose untracked `node_modules/.package-lock.json` changes.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'

import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'

const CLI = resolve('scripts/lib/gate-check-memo.mts')
const root = mkdtempSync(join(resolveKovoTmpDir(), 'gate-memo-toolchain-'))
after(() => rmSync(root, { recursive: true, force: true }))
const env = { ...process.env, KOVO_GATE_MEMO_DIR: join(root, 'memo'), KOVO_GATE_NO_MEMO: '' }

const git = (cwd: string, ...args: string[]) =>
  execFileSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@e', '-c', 'commit.gpgsign=false', ...args],
    { cwd, encoding: 'utf8' },
  ).trim()

const repo = join(root, 'repo')
mkdirSync(join(repo, 'node_modules'), { recursive: true })
writeFileSync(join(repo, '.gitignore'), '/node_modules/\n')
writeFileSync(join(repo, 'README.md'), 'fixture\n')
git(repo, 'init', '--quiet')
git(repo, 'add', '.')
git(repo, 'commit', '--quiet', '-m', 'c0')
const base = git(repo, 'rev-parse', 'HEAD')
const installDeps = (lock: string) =>
  writeFileSync(join(repo, 'node_modules', '.package-lock.json'), lock)

function memo(mode: 'hits' | 'pass') {
  const r = spawnSync(process.execPath, [CLI, mode, '--base', base], {
    cwd: repo,
    env,
    input: 'tsc\n',
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return { hits: r.stdout.split('\n').filter(Boolean), stderr: r.stderr }
}

test('same (tree, check) under other installed deps: a fail-closed miss reporting toolchain_mismatch', () => {
  installDeps('{"lockfileVersion":3,"v":"a"}\n')
  assert.doesNotMatch(memo('hits').stderr, /toolchain_mismatch/, 'never passed: a plain miss')
  memo('pass')
  assert.deepEqual(memo('hits').hits, ['tsc'])

  installDeps('{"lockfileVersion":3,"v":"b"}\n')
  const other = memo('hits')
  assert.deepEqual(other.hits, [], 'another deps digest never hits')
  assert.match(
    other.stderr,
    /PRE_ENQUEUE_MEMO_MISS check=tsc-budget:tsconfig\.json scope=tree tree=\w+ reason=toolchain_mismatch memo_key_mismatch=deps\n/,
  )
  assert.match(other.stderr, /GATE_CHECK_MEMO_MISS check=tsc reason=no_exact_pass:tree:/)

  installDeps('{"lockfileVersion":3,"v":"a"}\n')
  const back = memo('hits')
  assert.deepEqual(back.hits, ['tsc'], 'the original toolchain still hits its own entry')
  assert.doesNotMatch(back.stderr, /toolchain_mismatch/)
})

test('a different tree is a plain miss, never a toolchain mismatch', () => {
  writeFileSync(join(repo, 'README.md'), 'changed\n')
  git(repo, 'commit', '--quiet', '-am', 'c1')
  installDeps('{"lockfileVersion":3,"v":"b"}\n')
  const r = memo('hits')
  assert.deepEqual(r.hits, [])
  assert.doesNotMatch(r.stderr, /toolchain_mismatch/)
})
