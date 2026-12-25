/**
 * Bulk Discover & sync (`githubRpc.syncGithubRepositories`) must drop repo-derived specs that upstream deleted, like
 * the per-repo Re-sync does. Real git clones from a local bare origin and a real SQLite store.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { newProject } from '../src/domain.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { githubRpc } from '../src/server/app/rpc/github.ts'
import { GITHUB_VCS_PROVIDER } from '../src/server/remediation/index.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const spec = (title: string) =>
  `openapi: 3.1.0\ninfo:\n  title: ${title}\n  version: 1.0.0\npaths: {}\n`

test('bulk sync removes specs deleted upstream and keeps every spec it has no fresh checkout for', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-bulk-sync-'))
  const store = openPrimedStore(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Bulk sync',
      seeds: ['https://app.example.test'],
    }),
  )
  const originRoot = join(dir, 'origin')
  const work = join(dir, 'work')
  const bare = join(originRoot, 'acme', 'app-a.git')
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', work, '-c', 'user.name=QA', '-c', 'user.email=qa@example.test', ...args],
      {
        stdio: 'pipe',
      },
    )
  const commit = (path: string, content: string) => {
    mkdirSync(dirname(join(work, path)), { recursive: true })
    writeFileSync(join(work, path), content)
    git('add', '-A')
    git('commit', '-m', path)
    git('push', bare, 'HEAD:main')
  }
  mkdirSync(work, { recursive: true })
  execFileSync('git', ['init', '--bare', '-b', 'main', bare], { stdio: 'pipe' })
  git('init', '-b', 'main')
  commit('old/openapi.yaml', spec('Old'))

  const patPath = join(dir, 'test-github.pat')
  writeFileSync(patPath, 'github_pat_11TEST_BULK_SYNC_0123456789\n', { mode: 0o600 })
  const ctx = createActionContext({
    store: () => store,
    vcs: {
      ...GITHUB_VCS_PROVIDER,
      syncRepos: (repos, signal, options) =>
        GITHUB_VCS_PROVIDER.syncRepos(repos, signal, {
          ...options,
          patPath,
          gitBaseUrl: `file://${originRoot}`,
          allowLocalFileProtocol: true,
        }),
    },
  })
  const names = () =>
    store
      .listProjectSpecs(project.id)
      .map(s => s.name)
      .sort()

  const first = await githubRpc.syncGithubRepositories(ctx, {
    projectId: project.id,
    repos: ['acme/app-a'],
  })
  assert.deepEqual(first.warnings, [])
  assert.deepEqual(names(), ['acme/app-a:old/openapi.yaml'])

  // Must survive: a manual upload, a repo sharing the name prefix, and a repo whose own sync fails in this batch.
  const kept = ['acme/app-a-admin:openapi.yaml', 'acme/missing:openapi.yaml', 'manual.yaml']
  for (const name of kept)
    store.upsertProjectSpecRaw(project.id, { name, kind: 'openapi', content: spec(name) })

  git('rm', 'old/openapi.yaml')
  commit('new/openapi.yaml', spec('New'))
  const second = await githubRpc.syncGithubRepositories(ctx, {
    projectId: project.id,
    repos: ['acme/app-a', 'acme/missing'],
  })
  assert.deepEqual(names(), [
    'acme/app-a-admin:openapi.yaml',
    'acme/app-a:new/openapi.yaml',
    ...kept.slice(1),
  ])
  assert.equal(second.specsImported, 1)
  assert.equal(second.staleSpecsRemoved, 1)
  assert.match(second.warnings.join('\n'), /acme\/missing: sync failed/)
})
