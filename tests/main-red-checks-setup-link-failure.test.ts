/**
 * A base check re-run whose worktree dependency link fails (here: the shared `info/exclude` is unwritable, the same
 * throw path as ENOSPC / EEXIST) is `inconclusive('setup')`, never a rejected merge-batch pass. Hermetic, < 5s: a temp git repo, the real `makeRerunChecksOnBase` on the local route.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { makeRerunChecksOnBase } from '../scripts/lib/merge-batch-main-red-checks.mts'

test('a failing worktree dependency link is an inconclusive setup verdict, not a rejection', async t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-main-red-link-fail-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const prior = process.env.KOVO_POOL_OFF
  process.env.KOVO_POOL_OFF = '1' // the local-worktree route, never the pool
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_POOL_OFF
    else process.env.KOVO_POOL_OFF = prior
  })
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const baseSha = git('rev-parse', 'HEAD')
  // A post-checkout hook turns the shared info/exclude into a directory once `worktree add` has succeeded, so the
  // throw comes from linkWorktreeDeps' exclude append itself (EISDIR), not from git.
  const hook = join(repo, '.git', 'hooks', 'post-checkout')
  writeFileSync(
    hook,
    '#!/bin/sh\nc=$(git rev-parse --path-format=absolute --git-common-dir)\n' +
      'rm -f "$c/info/exclude" && mkdir -p "$c/info/exclude"\n',
  )
  chmodSync(hook, 0o755)

  const rerun = makeRerunChecksOnBase({
    scheduler: async () => assert.fail('the local route never asks the pool'),
    say: () => {},
  })
  const r = await rerun({ repo, baseSha, phases: ['static: tsc'] })
  assert.equal(r.kind, 'inconclusive')
  assert.equal(r.kind === 'inconclusive' && r.fault, 'setup')
  assert.match(r.kind === 'inconclusive' ? r.detail : '', /worktree dependency link failed/)
  assert.match(r.kind === 'inconclusive' ? r.detail : '', /EISDIR/)
})
