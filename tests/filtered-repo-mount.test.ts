/**
 * Filtered `:ro` repo mount primitives: the canonical `isSensitiveRepoPath` filter and the container `/repos`
 * stager (`stageReadableReposTree`) staging only the secret-free file list.
 */
import assert from 'node:assert/strict'
import { type Dirent, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, sep } from 'node:path'
import { after, describe, test } from 'node:test'
import { isSensitiveRepoPath } from '../src/server/core/repo-sensitive-filter.ts'
import { stageReadableReposTree } from '../src/server/runtime/sandbox/worker-backend.ts'

const tmpRoots: string[] = []
function tmp(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tmpRoots.push(dir)
  return dir
}
after(() => {
  for (const dir of tmpRoots) rmSync(dir, { recursive: true, force: true })
})

describe('isSensitiveRepoPath', () => {
  test('excludes env files, private keys, netrc, credential files and .git/config; keeps source', () => {
    for (const p of [
      '.env',
      'app/.env.production',
      'certs/root.pem',
      'certs/server.key',
      'id_rsa',
      'keys/id_ed25519.old',
      '.netrc',
      'config/credentials.json',
      '.git/config',
      'sub/.git/hooks/pre-commit',
      '.ssh/known_hosts',
      'vault.kdbx',
      '..',
      'src/../.env',
      'src/a\0b.ts',
    ]) {
      assert.equal(isSensitiveRepoPath(p), true, p)
    }
    for (const p of [
      '',
      'src/app.ts',
      'app/.env.example',
      'src/routes/credentials.ts',
      'README.md',
    ]) {
      assert.equal(isSensitiveRepoPath(p), false, p)
    }
    assert.equal(isSensitiveRepoPath('certs\\server.pem'), true, 'either separator')
  })
})

/** Every regular file under `root`, as sorted root-relative posix paths. */
function stagedFileList(root: string): string[] {
  return (readdirSync(root, { recursive: true, withFileTypes: true }) as Dirent[])
    .filter(e => e.isFile())
    .map(e => relative(root, join(e.parentPath, e.name)).split(sep).join('/'))
    .sort()
}

describe('container /repos stager', () => {
  test('stages exactly the secret-free file list', () => {
    const repo = tmp('kovo-stager-parity-')
    const secrets = [
      '.envrc',
      '.pgpass',
      'secrets.yaml',
      '.secrets/api.txt',
      '.my.cnf',
      'deploy/putty.ppk',
      'keys/id_rsa.old',
      'config/app.secret',
      '.azure/config',
      '.gcloud/credentials.db',
      '.terraform/terraform.tfstate',
      '.env.local',
      'certs/server.pem',
      'config/github-app.json',
      'config/service-account.json',
      'config/vault.json',
      'token.txt',
      '.git/config',
    ]
    const kept = ['src/app.ts', 'src/routes/credentials.ts', '.env.example', 'README.md']
    for (const rel of [...secrets, ...kept]) {
      mkdirSync(join(repo, dirname(rel)), { recursive: true })
      writeFileSync(join(repo, rel), `needle ${rel}\n`)
    }
    for (const rel of secrets) assert.equal(isSensitiveRepoPath(rel), true, rel)

    const container = stageReadableReposTree(repo, join(tmp('kovo-stager-container-'), 'repos'))
    const containerFiles = stagedFileList(container.mountDir)
    assert.deepEqual(containerFiles, [...kept].sort())
    assert.deepEqual(containerFiles.filter(isSensitiveRepoPath), [])
  })
})
