/**
 * Shared credential classifiers used across layers:
 * - repo source tools / policy loader / sandbox mounts share one secret-path classifier, so `.git/config`,
 *   `.kube/config`, `*.kdbx` and `*.ppk` are refused on every read path, not only the staged mount.
 * - the directory rule of the staging walkers never drops a folder whose files the file rule admits.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import {
  isSecretWorkspaceDir,
  isSecretWorkspacePath,
  workspacePathCustodyOf,
} from '../src/server/core/fs/secret-workspace-path.ts'
import { isSensitiveRepoPath } from '../src/server/core/repo-sensitive-filter.ts'
import { loadJailedSourceLines } from '../src/server/engine/source-tools.ts'
import { copyTreeCow } from '../src/server/runtime/lab/lab-runner-repo-sandbox.ts'
import { stageReadableReposTree } from '../src/server/runtime/sandbox/worker-backend.ts'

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

  test('source tools refuse credential-store files and key stores', () => {
    for (const rel of files.slice(0, 4)) {
      const res = loadJailedSourceLines(root, rel)
      assert.equal(res.ok, false, rel)
      assert.equal(res.ok ? '' : res.errorCode, 'SECRET_PATH', rel)
    }
    assert.equal(loadJailedSourceLines(root, 'src/app.ts').ok, true)
  })
})

describe('a folder whose name mentions credentials', () => {
  const source = [
    'src/aws-credentials/service.ts',
    'app/manage-credentials/page.tsx',
    'app/user_credentials/[id]/route.ts',
    'app/routes/reset.token/route.tsx',
    'src/credentials/service.ts',
  ]
  const secretData = [
    'src/aws-credentials/prod.json',
    'src/aws-credentials/nested/api-token',
    'app/manage-credentials/server.pem',
    'app/manage-credentials/.env',
    'app/manage-credentials/.ssh/config.ts',
    'deploy/prod.secrets/db-password',
  ]
  const secretStores = ['.aws/helper.ts', '.secrets/load.ts', '.env/load.ts', '.env.local/load.ts']
  const withheld = [...secretData, ...secretStores]

  const ancestorsOf = (path: string): string[] => {
    const segments = path.split('/')
    return segments.slice(1).map((_, i) => segments.slice(0, i + 1).join('/'))
  }

  test('the directory rule never drops a folder above an admitted file', () => {
    for (const p of source) {
      assert.deepEqual(workspacePathCustodyOf(p), { kind: 'admitted' }, p)
      for (const dir of ancestorsOf(p)) assert.equal(isSecretWorkspaceDir(dir), false, dir)
    }
  })

  test('twin: secret stores stay withheld whole, secret data in a visible folder file by file', () => {
    for (const p of withheld) assert.equal(isSecretWorkspacePath(p), true, p)
    for (const p of secretStores) assert.equal(isSecretWorkspaceDir(dirname(p)), true, p)
    assert.equal(isSecretWorkspaceDir('.env/nested'), true, 'below a secret store')
  })

  const root = mkdtempSync(join(tmpdir(), 'kovo-credential-folders-'))
  after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  for (const rel of [...source, ...withheld]) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), 'x = 1\n')
  }
  const stagers = {
    'lab build context': (out: string) => void copyTreeCow(repo, out, { sanitize: true }),
    'worker /repos mount': (out: string) => void stageReadableReposTree(repo, out),
  }
  for (const [name, stage] of Object.entries(stagers))
    test(`${name}: stages its source and none of its secret data`, () => {
      const out = join(root, name.replaceAll(/\W+/g, '-'))
      stage(out)
      for (const p of source) assert.equal(existsSync(join(out, p)), true, p)
      for (const p of withheld) assert.equal(existsSync(join(out, p)), false, p)
    })
})
