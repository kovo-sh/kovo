/**
 * Shared credential classifiers used across layers:
 * - repo source tools / policy loader / sandbox mounts share one secret-path classifier, so `.git/config`,
 *   `.kube/config`, `*.kdbx` and `*.ppk` are refused on every read path, not only the staged mount.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { isSecretWorkspacePath } from '../src/server/core/fs/secret-workspace-path.ts'
import { isSensitiveRepoPath } from '../src/server/core/repo-sensitive-filter.ts'
import { loadJailedSourceLines } from '../src/server/engine/source-tools.ts'
import { assertConfinedRepoPath } from '../src/server/verify/policy-loader.ts'

describe('one secret-path classifier', () => {
  const secret = [
    '.git/config',
    'sub/.git/hooks/pre-commit',
    '.kube/config',
    '.aws/credentials',
    'vault.kdbx',
    'keys/deploy.ppk',
    'auth/session.token',
    '.git-credentials',
    'id_rsa',
    'keys/id_ed25519.old',
    '.env',
    'app/.env.production',
    'certs/server.pem',
    'config/credentials.json',
    'credentials/api-token',
    'src/../.env',
    'src/a\0b.ts',
  ]
  const clean = [
    '',
    'src/app.ts',
    'app/.env.example',
    'src/routes/credentials.ts',
    'docs/kube.md',
    'src/git.ts',
  ]

  test('isSensitiveRepoPath is the shared classifier (no second list)', () => {
    assert.equal(isSensitiveRepoPath, isSecretWorkspacePath)
    for (const p of secret) assert.equal(isSecretWorkspacePath(p), true, p)
    for (const p of clean) assert.equal(isSecretWorkspacePath(p), false, p)
    assert.equal(isSecretWorkspacePath('.KUBE\\config'), true, 'case + either separator')
  })

  const root = mkdtempSync(join(tmpdir(), 'kovo-secret-paths-'))
  after(() => rmSync(root, { recursive: true, force: true }))
  const files = ['.git/config', '.kube/config', 'vault.kdbx', 'keys/deploy.ppk', 'src/app.ts']
  for (const rel of files) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), 'x = 1\n')
  }

  test('source tools and the policy loader refuse credential-store files and key stores', () => {
    for (const rel of files.slice(0, 4)) {
      const res = loadJailedSourceLines(root, rel)
      assert.equal(res.ok, false, rel)
      assert.equal(res.ok ? '' : res.errorCode, 'SECRET_PATH', rel)
      assert.throws(() => assertConfinedRepoPath(root, rel), /repo_path_secret/, rel)
    }
    assert.equal(loadJailedSourceLines(root, 'src/app.ts').ok, true)
    assert.doesNotThrow(() => assertConfinedRepoPath(root, 'src/app.ts'))
  })
})
