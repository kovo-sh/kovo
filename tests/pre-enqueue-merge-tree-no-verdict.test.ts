/**
 * QA shift-left n14: a `git merge-tree` that ends with no exit status of its own (SIGKILL / OOM, the caller's
 * timeout, ENOBUFS, a spawn failure) is no verdict, never a merge conflict with an empty file list. Only git's own
 * exit 1 is a conflict. Real process: the real pre-enqueue check (default git runner) on a temp repo, with a PATH
 * shim `git` that SIGKILLs itself on `merge-tree` and delegates every other call to the real git.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { runPreEnqueueCheck } from '../scripts/lib/pre-enqueue-check.mts'
import { mergedCommit } from '../scripts/lib/pre-enqueue-merged-commit.mts'

const REAL_GIT = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()

function fixture(t: TestContext, contentOnBranch: string) {
  const dir = mkdtempSync(join(tmpdir(), 'pre-enqueue-merge-tree-'))
  const repo = join(dir, 'repo')
  mkdirSync(repo, { recursive: true })
  const savedPath = process.env.PATH
  t.after(() => {
    process.env.PATH = savedPath
    rmSync(dir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync(REAL_GIT, args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', file)
  }
  git('init', '-q', '-b', 'main')
  commit('a.txt', 'base\n')
  git('checkout', '-qb', 'feature')
  commit('a.txt', contentOnBranch)
  git('checkout', '-q', 'main')
  commit('a.txt', 'main moved\n')
  const sha = (ref: string) => git('rev-parse', ref)
  /** PATH shim: `git merge-tree` is SIGKILLed (no exit status), every other git call runs the real binary. */
  const killMergeTree = () => {
    const bin = join(dir, 'bin')
    mkdirSync(bin, { recursive: true })
    const shim = [
      '#!/bin/sh',
      'for a in "$@"; do [ "$a" = merge-tree ] && kill -9 $$; done',
      `exec ${REAL_GIT} "$@"`,
    ].join('\n')
    writeFileSync(join(bin, 'git'), `${shim}\n`)
    chmodSync(join(bin, 'git'), 0o755)
    process.env.PATH = `${bin}:${savedPath ?? ''}`
  }
  return { repo, sha, killMergeTree }
}

test('a killed merge-tree defers the pre-enqueue check, never a zero-file conflict', t => {
  const f = fixture(t, 'feature\n')
  f.killMergeTree()
  const r = runPreEnqueueCheck({ repoRoot: f.repo, branch: 'feature', sha: '', skip: false })
  assert.equal(r.ok, true, JSON.stringify(r))
  assert.ok(
    'skipped' in r && /^infra-inconclusive:crash /.test(String(r.skipped)),
    JSON.stringify(r),
  )
})

test("a real conflict (git's own exit 1) still names its files", t => {
  const f = fixture(t, 'feature\n')
  const git = (cwd: string, args: string[]) => {
    const r = spawnSync(REAL_GIT, ['-C', cwd, ...args], { encoding: 'utf8' })
    return { code: r.status ?? 137, stdout: r.stdout.trim(), stderr: r.stderr }
  }
  const merged = mergedCommit(git, f.repo, f.sha('main'), f.sha('feature'))
  assert.deepEqual(merged, { conflict: ['a.txt'] })
})

test('every no-status shell code (kill, timeout, spawn fault) and any other git exit is inconclusive', () => {
  for (const [code, fault] of [
    [137, 'crash'],
    [124, 'timeout'],
    [127, 'spawn'],
    [128, 'no_verdict'],
  ] as const) {
    const git = (_cwd: string, args: string[]) =>
      args[0] === 'merge-base' ? { code: 1, stdout: '' } : { code, stdout: '', stderr: 'boom' }
    const merged = mergedCommit(git, '/repo', 'a'.repeat(40), 'b'.repeat(40))
    assert.ok('inconclusive' in merged, `${code}: ${JSON.stringify(merged)}`)
    assert.equal(merged.inconclusive.fault, fault)
    assert.match(merged.inconclusive.detail, /git merge-tree .*: boom$/)
  }
})

test('a killed merge-base --is-ancestor is inconclusive, never "not an ancestor"', () => {
  const git = () => ({ code: 137, stdout: '' })
  const merged = mergedCommit(git, '/repo', 'a'.repeat(40), 'b'.repeat(40))
  assert.ok(
    'inconclusive' in merged && merged.inconclusive.fault === 'crash',
    JSON.stringify(merged),
  )
})
