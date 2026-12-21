/**
 * `readKernelManifestAtGitRef` returns `null` only when a resolvable commit has no manifest; an unresolvable
 * ref or a failing git read throws `KernelManifestError` (callers read `null` as an empty base kernel set).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  KERNEL_MANIFEST_REL_PATH,
  KernelManifestError,
  readKernelManifestAtGitRef,
} from '../scripts/kernel-manifest-membership.ts'

test('readKernelManifestAtGitRef: absent manifest is null, bad ref and non-repo throw, present parses', t => {
  const repo = mkdtempSync(join(tmpdir(), 'km-at-ref-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], {
      cwd: repo,
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README'), 'x\n')
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  assert.equal(readKernelManifestAtGitRef(repo, 'HEAD'), null)
  assert.throws(() => readKernelManifestAtGitRef(repo, 'no-such-ref'), KernelManifestError)
  const notRepo = mkdtempSync(join(tmpdir(), 'km-not-repo-'))
  t.after(() => rmSync(notRepo, { recursive: true, force: true }))
  assert.throws(() => readKernelManifestAtGitRef(notRepo, 'HEAD'), KernelManifestError)
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, KERNEL_MANIFEST_REL_PATH), JSON.stringify({ version: 1, files: ['src/k.ts'] }))
  git('add', '.')
  git('commit', '-q', '-m', 'manifest')
  assert.deepEqual([...(readKernelManifestAtGitRef(repo, 'HEAD') ?? [])], ['src/k.ts'])
})
