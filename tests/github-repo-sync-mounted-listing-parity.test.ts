/**
 * Mounted-repo listing parity: `listProjectMountedRepos` measures a synced checkout under the same
 * operator caps (`KOVO_MAX_REPO_FILES` / `KOVO_MAX_REPO_DEPTH`) and retained-`.git` allowance clone
 * admission accepted it with, so a synced repo never fails listing — while over-cap trees still fail closed.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import {
  RepoDepthLimitExceededError,
  RepoFileLimitExceededError,
  cloneGithubRepos,
  listProjectMountedRepos,
  projectReposDir,
} from '../src/server/remediation/github-repo-sync.ts'

function makeTempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-listing-parity-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function withEnv(t: TestContext, name: string, value: string): void {
  const previous = process.env[name]
  process.env[name] = value
  t.after(() => {
    if (previous === undefined) delete process.env[name]
    else process.env[name] = previous
  })
}

function nestedPath(levels: number, fileName: string): string {
  return [...Array.from({ length: levels }, (_, i) => `d${i + 1}`), fileName].join('/')
}

function writeTree(root: string, files: Record<string, string>): void {
  for (const [relPath, content] of Object.entries(files)) {
    const fullPath = join(root, relPath)
    mkdirSync(join(fullPath, '..'), { recursive: true })
    writeFileSync(fullPath, content)
  }
}

/** Clone a local bare origin through the real hardened clone path into `<work>/repos/<projectId>`. */
async function syncLocalRepo(
  work: string,
  projectId: string,
  files: Record<string, string>,
): Promise<void> {
  const source = join(work, 'src-app')
  const originRoot = join(work, 'git-origin')
  mkdirSync(join(originRoot, 'acme'), { recursive: true })
  execFileSync('git', ['init', '-q', '-b', 'main', source])
  writeTree(source, files)
  const git = (args: string[]) => execFileSync('git', ['-C', source, ...args], { stdio: 'ignore' })
  git(['add', '-A'])
  git(['-c', 'user.email=qa@example.test', '-c', 'user.name=QA', 'commit', '-q', '-m', 'init'])
  execFileSync('git', ['clone', '-q', '--bare', source, join(originRoot, 'acme', 'app.git')])
  const patPath = join(work, 'test.pat')
  writeFileSync(patPath, 'github_pat_11TEST_LISTING_PARITY_0123456789\n', { mode: 0o600 })
  chmodSync(patPath, 0o600)
  await cloneGithubRepos(['acme/app'], projectReposDir(work, projectId), undefined, {
    patPath,
    gitBaseUrl: `file://${originRoot}`,
    allowLocalFileProtocol: true,
  })
}

test('a repo synced at the KOVO_MAX_REPO_FILES cap lists cleanly via the retained-.git allowance', async t => {
  // Working tree near the cap: the retained `.git` files push the total past it, so listing needs the allowance.
  withEnv(t, 'KOVO_MAX_REPO_FILES', '20')
  const work = makeTempDir(t)
  const files = Object.fromEntries(Array.from({ length: 18 }, (_, i) => [`f${i}.txt`, `${i}\n`]))
  await syncLocalRepo(work, 'proj-files', files)

  const listed = await listProjectMountedRepos(work, 'proj-files')
  assert.equal(listed.length, 1)
  assert.equal(listed[0]!.fullName, 'acme/app')
  assert.equal(listed[0]!.branch, 'main')
  assert.ok(listed[0]!.commitSha, 'commit SHA is read from the retained .git store')
  assert.ok(listed[0]!.sizeBytes > 50, 'size includes working tree + .git bytes')
})

test('a repo synced under a raised KOVO_MAX_REPO_DEPTH override lists cleanly past the default depth', async t => {
  withEnv(t, 'KOVO_MAX_REPO_DEPTH', '40')
  const work = makeTempDir(t)
  await syncLocalRepo(work, 'proj-depth', { [nestedPath(35, 'leaf.txt')]: 'deep\n' })

  const listed = await listProjectMountedRepos(work, 'proj-depth')
  assert.equal(listed.length, 1)
  assert.ok(listed[0]!.sizeBytes >= 5)
})

test('listing still fails closed when a mounted tree exceeds the operator caps', async t => {
  withEnv(t, 'KOVO_MAX_REPO_FILES', '3')
  withEnv(t, 'KOVO_MAX_REPO_DEPTH', '4')
  const work = makeTempDir(t)
  const reposDir = projectReposDir(work, 'proj-over')
  writeTree(join(reposDir, 'acme', 'wide'), { '1': 'x', '2': 'x', '3': 'x', '4': 'x' })
  await assert.rejects(
    () => listProjectMountedRepos(work, 'proj-over'),
    err => err instanceof RepoFileLimitExceededError && err.maxFiles === 3,
  )

  rmSync(join(reposDir, 'acme', 'wide'), { recursive: true, force: true })
  writeTree(join(reposDir, 'acme', 'deep'), { [nestedPath(6, 'leaf.txt')]: 'x' })
  await assert.rejects(
    () => listProjectMountedRepos(work, 'proj-over'),
    err => err instanceof RepoDepthLimitExceededError && err.maxDepth === 4,
  )
})
