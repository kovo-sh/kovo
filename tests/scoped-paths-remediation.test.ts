/**
 * Council #31 ScopedPath unification: the live staged-scratch registry and the patch-workflow repo plumbing mint
 * every path through the canonical jail (`src/server/core/fs/scoped-path.ts`) — `..` traversal, symlink
 * components/escapes, and H-39 secret paths fail closed, while valid repo/scratch paths resolve under the real root.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { err, ok } from '../src/server/core/fx/result.ts'
import { liveStagedScratchDirRegistry } from '../src/server/core/scratch/live-staged-scratch-dirs.ts'
import {
  buildIdentityDiffForDir,
  safeReadRepoFile,
  validateRepoPath,
  workspaceMatchesBackupForPaths,
} from '../src/server/remediation/patch-workflow-git.ts'
import {
  admitRawRepoRelPath,
  hostParsedRepoRelPath,
  type RepoRelPath,
} from '../src/server/remediation/patch-workflow-types.ts'
import { verifyPatchApplicability } from '../src/server/remediation/patch-workflow-validate.ts'
import type { ScopedRepoPath } from '../src/shared/brands.ts'

interface Fixture {
  readonly base: string
  readonly reposDir: string
  readonly repo: string
  readonly outside: string
}

function fixture(t: { after: (fn: () => void) => void }): Fixture {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'scoped-remediation-')))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const reposDir = join(base, 'repos')
  const repo = join(reposDir, 'app')
  const outside = join(base, 'outside')
  mkdirSync(join(repo, 'src'), { recursive: true })
  mkdirSync(join(reposDir, '.ssh'))
  mkdirSync(join(outside, 'org-real', 'app'), { recursive: true })
  writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 1\n')
  writeFileSync(join(repo, '.env'), 'K=1\n')
  writeFileSync(join(outside, 'loot.txt'), 'outside\n')
  symlinkSync(join(outside, 'loot.txt'), join(repo, 'escape-file'))
  symlinkSync(outside, join(repo, 'escape-dir'))
  symlinkSync(join(repo, 'src'), join(repo, 'inside-link'))
  symlinkSync(repo, join(reposDir, 'linked-app'))
  symlinkSync(join(outside, 'org-real'), join(reposDir, 'org'))
  return { base, reposDir, repo, outside }
}

test('live staged scratch registry keys valid dirs as canonical scoped scratch paths', t => {
  const { base } = fixture(t)
  const registry = liveStagedScratchDirRegistry()
  const staged = join(base, 'kovo-repos-live')
  mkdirSync(staged)
  t.after(() => registry.delete(staged))
  registry.add(`${staged}/`)
  assert.equal(registry.has(staged), true)
  assert.equal(
    registry.has(`${staged}/`),
    true,
    'non-canonical spelling resolves to the same scoped key',
  )
  assert.equal([...registry].includes(staged), true, 'stored key is the canonical minted path')
  assert.equal(registry.delete(`${staged}/`), true)
  assert.equal(registry.has(staged), false)
})

test('live staged scratch registry rejects traversal, relative, and symlinked dirs fail-closed', t => {
  const { base, repo } = fixture(t)
  const registry = liveStagedScratchDirRegistry()
  const before = registry.size
  const rejected = [
    `${base}/repos/../outside`,
    'relative/kovo-repos-x',
    join(base, 'repos', 'linked-app'),
    join(repo, 'escape-dir', 'kovo-repos-x'),
    `${base}\u0000/x`,
  ]
  for (const dir of rejected) {
    assert.throws(() => registry.add(dir), /Refusing to register/, JSON.stringify(dir))
    assert.equal(registry.has(dir), false)
  }
  assert.equal(registry.size, before, 'no rejected dir was registered')
})

test('validateRepoPath mints the real repo dir as a ScopedRepoPath', t => {
  const { reposDir, repo } = fixture(t)
  const scoped: ScopedRepoPath = validateRepoPath(reposDir, 'app')
  assert.equal(scoped, repo)
  assert.equal(validateRepoPath(reposDir, '/app/'), repo)
})

test('validateRepoPath rejects traversal, symlinked, missing, and secret repos fail-closed', t => {
  const { reposDir } = fixture(t)
  for (const name of [
    '../outside',
    'app/../../outside',
    'linked-app',
    'org/app',
    'missing',
    '.ssh',
    '',
    'app/src/a.ts',
  ]) {
    assert.throws(() => validateRepoPath(reposDir, name), /not found or not patchable/, name)
  }
})

/** Admit a raw cite the way every author / finding input is admitted; the fixture paths are all canonical. */
function admitted(raw: string): RepoRelPath {
  const admission = admitRawRepoRelPath(raw)
  assert.equal(admission.kind, 'admitted', raw)
  return admission.kind === 'admitted' ? admission.path : assert.fail(raw)
}

test('admitRawRepoRelPath refuses non-canonical paths and never strips a top-level a/ or b/ directory', () => {
  assert.equal(admitted('src/a.ts'), 'src/a.ts')
  for (const real of ['a/src/a.ts', 'b/src/a.ts']) assert.equal(admitted(real), real)
  for (const raw of [
    '/src/a.ts',
    'src\\a.ts',
    './src/a.ts',
    'src//a.ts',
    '../../outside/loot.txt',
    'src/../../app/src/a.ts',
    'src/a.ts\0',
    '',
  ]) {
    const admission = admitRawRepoRelPath(raw)
    assert.equal(admission.kind, 'refused', raw)
    if (admission.kind === 'refused') assert.match(admission.reason, /^Refused repository path /)
  }
  assert.throws(() => hostParsedRepoRelPath('../outside/loot.txt'), /is invalid/)
  assert.equal(hostParsedRepoRelPath('a/x.ts'), 'a/x.ts', 'host-parsed paths are taken verbatim')
})

test('safeReadRepoFile reads admitted files verbatim and refuses symlinks and secrets', t => {
  const { reposDir } = fixture(t)
  const repoRoot = validateRepoPath(reposDir, 'app')
  assert.deepEqual(safeReadRepoFile(repoRoot, admitted('src/a.ts')), ok('export const a = 1\n'))
  assert.deepEqual(
    safeReadRepoFile(repoRoot, admitted('a/src/a.ts')),
    err('absent'),
    'a diff-side a/ prefix is never stripped into src/a.ts',
  )
  for (const rel of [
    'escape-file',
    'escape-dir/loot.txt',
    'inside-link/a.ts',
    '.env',
    'src/missing.ts',
  ]) {
    assert.deepEqual(safeReadRepoFile(repoRoot, admitted(rel)), err('absent'), rel)
  }
})

test('workspaceMatchesBackupForPaths proves clean only for jailed, matching touched paths', t => {
  const { base, repo } = fixture(t)
  const backup = join(base, 'backup')
  mkdirSync(join(backup, 'src'), { recursive: true })
  writeFileSync(join(backup, 'src', 'a.ts'), 'export const a = 1\n')
  assert.equal(
    workspaceMatchesBackupForPaths(
      repo,
      backup,
      ['src/a.ts', 'src/added-then-reverted.ts'].map(hostParsedRepoRelPath),
    ),
    true,
  )
  writeFileSync(join(backup, 'src', 'a.ts'), 'export const a = 2\n')
  assert.equal(
    workspaceMatchesBackupForPaths(repo, backup, [hostParsedRepoRelPath('src/a.ts')]),
    false,
  )
  for (const rel of ['escape-dir/loot.txt', 'escape-file']) {
    assert.equal(
      workspaceMatchesBackupForPaths(repo, backup, [hostParsedRepoRelPath(rel)]),
      false,
      rel,
    )
  }
})

test('buildIdentityDiffForDir skips symlinked and secret preferred files', t => {
  const { repo } = fixture(t)
  const diff = buildIdentityDiffForDir(
    repo,
    ['escape-file', '.env', 'src/a.ts'].map(hostParsedRepoRelPath),
  )
  assert.ok(diff?.startsWith('--- a/src/a.ts\n+++ b/src/a.ts\n'))
})

/** Repo holding both `x.ts` and a top-level `a/x.ts`: the parsed delete path `a/x.ts` must stay itself. */
function twinRepo(t: { after: (fn: () => void) => void }): string {
  const repoRoot = realpathSync(mkdtempSync(join(tmpdir(), 'scoped-remediation-twin-')))
  t.after(() => rmSync(repoRoot, { recursive: true, force: true }))
  mkdirSync(join(repoRoot, 'a'))
  writeFileSync(join(repoRoot, 'x.ts'), 'export const x = 1\n')
  writeFileSync(join(repoRoot, 'a', 'x.ts'), 'export const y = 2\n')
  return repoRoot
}

const MODIFY_X_DELETE_A_X = [
  '--- a/x.ts',
  '+++ b/x.ts',
  '@@ -1,1 +1,1 @@',
  '-export const x = 1',
  '+export const x = = 1',
  '--- a/a/x.ts',
  '+++ /dev/null',
  '@@ -1,1 +0,0 @@',
  '-export const y = 2',
  '',
].join('\n')

test('modifying x.ts while deleting a/x.ts never lets x.ts skip the syntax gate', async t => {
  const repoRoot = twinRepo(t)
  const result = await verifyPatchApplicability({
    repoRoot,
    repo: 'app',
    diff: MODIFY_X_DELETE_A_X,
    fixBefore: 'export const x = 1',
    fixAfter: 'export const x = = 1',
    codeLocations: [{ repo: 'app', file: 'x.ts', startLine: 1, endLine: 1 }],
    registryPolicy: 'offline_only',
  })
  assert.deepEqual([...result.filesModified].sort(), ['a/x.ts', 'x.ts'])
  assert.equal(result.syntaxCheck.kind, 'failed', JSON.stringify(result.syntaxCheck))
  assert.match(result.error ?? '', /x\.ts/)
  assert.equal(result.citedFileModified, true)
  assert.equal(
    result.fixAppliedToCitedFile,
    true,
    'x.ts is modified, not mistaken for the deleted a/x.ts',
  )
})

test('verifyPatchApplicability takes a cited top-level a/ file as itself, never as its stripped twin', async t => {
  const repoRoot = twinRepo(t)
  const result = await verifyPatchApplicability({
    repoRoot,
    repo: 'app',
    diff: MODIFY_X_DELETE_A_X,
    fixBefore: 'export const y = 2',
    fixAfter: '',
    codeLocations: [{ repo: 'app', file: 'a/x.ts', startLine: 1, endLine: 1 }],
    registryPolicy: 'offline_only',
  })
  assert.equal(result.applicable, true)
  assert.equal(result.citedFileModified, true)
  assert.equal(result.fixAppliedToCitedFile, true, 'the deleted a/x.ts is the cited file')
  const absent = await verifyPatchApplicability({
    repoRoot,
    repo: 'app',
    diff: MODIFY_X_DELETE_A_X,
    fixBefore: 'export const x = 1',
    fixAfter: 'export const x = = 1',
    codeLocations: [{ repo: 'app', file: 'b/x.ts', startLine: 1, endLine: 1 }],
    registryPolicy: 'offline_only',
  })
  assert.equal(absent.applicable, false)
  assert.match(absent.error ?? '', /Referenced file b\/x\.ts does not exist/)
})

test('brand-cast guard stays clean with the scoped-path callers', () => {
  const run = spawnSync(process.execPath, ['scripts/check-brand-casts.ts'], { encoding: 'utf8' })
  assert.equal(run.status, 0, run.stdout.split('\n').slice(-5).join('\n'))
})
