/**
 * Bulk Discover & sync (`githubRpc.syncGithubRepositories`) and the per-repo Re-sync drop repo-derived specs that
 * upstream deleted, and only those: a file still in the repo that could not be read keeps its stored spec.
 * Real git clones from a local bare origin and a real SQLite store.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { newProject } from '../src/domain.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { githubRpc } from '../src/server/app/rpc/github.ts'
import {
  resyncProjectRepoInStore,
  updateProjectSpecInStore,
} from '../src/server/app/rpc/sources.ts'
import {
  type GithubSyncOptions,
  RepoFileLimitExceededError,
} from '../src/server/remediation/github-repo-sync.ts'
import { GITHUB_VCS_PROVIDER } from '../src/server/remediation/index.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const spec = (title: string) =>
  `openapi: 3.1.0\ninfo:\n  title: ${title}\n  version: 1.0.0\npaths: {}\n`

/** A project store plus a local bare origin for `acme/app-a`; `limits` tightens the real sync ceilings. */
function syncFixture(t: TestContext) {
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

  const patPath = join(dir, 'test-github.pat')
  writeFileSync(patPath, 'github_pat_11TEST_BULK_SYNC_0123456789\n', { mode: 0o600 })
  const limits: Pick<GithubSyncOptions, 'maxFileBytes' | 'maxRepoFiles'> = {}
  const local = {
    patPath,
    gitBaseUrl: `file://${originRoot}`,
    allowLocalFileProtocol: true,
  }
  const ctx = createActionContext({
    store: () => store,
    vcs: {
      ...GITHUB_VCS_PROVIDER,
      syncRepos: (repos, signal, options) =>
        GITHUB_VCS_PROVIDER.syncRepos(repos, signal, {
          ...options,
          ...local,
          ...limits,
        }),
    },
  })
  const names = () =>
    store
      .listProjectSpecs(project.id)
      .map(s => s.name)
      .sort()
  const bulk = async () =>
    githubRpc.syncGithubRepositories(ctx, { projectId: project.id, repos: ['acme/app-a'] })
  const single = async () =>
    resyncProjectRepoInStore(store, project.id, 'acme/app-a', { ...local, ...limits })
  return { store, project, ctx, git, commit, names, limits, bulk, single }
}

test('bulk sync removes specs deleted upstream and keeps every spec it has no fresh checkout for', async t => {
  const { store, project, ctx, git, commit, names } = syncFixture(t)
  commit('old/openapi.yaml', spec('Old'))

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

for (const mode of ['bulk', 'single'] as const) {
  test(`${mode} sync keeps stored specs whose upstream file is unreadable and removes only the deleted one`, async t => {
    const fx = syncFixture(t)
    const paths = ['big.yaml', 'broken.yaml', 'gone.yaml', 'huge.graphql', 'ok.yaml']
    for (const path of paths)
      fx.commit(path, path.endsWith('.graphql') ? 'type Query { a: Int }\n' : spec(path))
    await fx[mode]()
    assert.deepEqual(
      fx.names(),
      paths.map(path => `acme/app-a:${path}`),
    )
    const contents = () =>
      new Map(
        fx.store
          .listProjectSpecs(fx.project.id)
          .map(s => [s.name, fx.store.getProjectSpec(fx.project.id, s.id).content] as const),
      )
    const before = contents()

    fx.limits.maxFileBytes = 1024
    fx.git('rm', 'gone.yaml')
    fx.commit('big.yaml', `${spec('Big')}# ${'x'.repeat(4096)}\n`)
    fx.commit('huge.graphql', `type Query { a: Int }\n# ${'x'.repeat(4096)}\n`)
    fx.commit('broken.yaml', 'openapi: [unterminated\n')
    fx.commit('never-imported.yaml', 'openapi: [unterminated\n')
    const result = await fx[mode]()

    const kept = ['big.yaml', 'broken.yaml', 'huge.graphql']
    assert.deepEqual(
      fx.names(),
      [...kept, 'ok.yaml'].map(path => `acme/app-a:${path}`),
    )
    for (const [name, content] of contents())
      assert.equal(content, before.get(name), `${name} keeps its last good content`)
    assert.deepEqual(
      result.warnings.filter(warning => warning.startsWith('Kept stored spec')),
      [
        'Kept stored spec acme/app-a:big.yaml: the file is still in the repo but is too large to read.',
        'Kept stored spec acme/app-a:broken.yaml: the file is still in the repo but is not valid JSON or YAML.',
        'Kept stored spec acme/app-a:huge.graphql: the file is still in the repo but is too large to read.',
      ],
    )
    assert.equal(result.specsImported, 1)
    if ('staleSpecsRemoved' in result) assert.equal(result.staleSpecsRemoved, 1)
  })
}

for (const mode of ['bulk', 'single'] as const) {
  test(`${mode} sync refreshes spec content but keeps the operator-set Target origin`, async t => {
    const fx = syncFixture(t)
    fx.commit('openapi.yaml', spec('Before'))
    await fx[mode]()
    const stored = () => {
      const [summary] = fx.store.listProjectSpecs(fx.project.id)
      assert.ok(summary)
      return fx.store.getProjectSpec(fx.project.id, summary.id)
    }
    const imported = stored()
    assert.equal(imported.origin, null)
    const edit = (origin: string | null) =>
      updateProjectSpecInStore(fx.store, {
        requestId: randomUUID(),
        projectId: fx.project.id,
        specId: imported.id,
        name: imported.name,
        kind: imported.kind,
        origin,
        content: stored().content,
      })

    edit('https://app.example.test')
    fx.commit('openapi.yaml', spec('After'))
    await fx[mode]()
    assert.equal(stored().id, imported.id)
    assert.match(stored().content, /title: After/)
    assert.equal(stored().origin, 'https://app.example.test')

    // An origin the operator cleared stays cleared.
    edit(null)
    fx.commit('openapi.yaml', spec('Later'))
    await fx[mode]()
    assert.match(stored().content, /title: Later/)
    assert.equal(stored().origin, null)
  })
}

test('importing a spec again without an origin clears the stored one', t => {
  const { store, project } = syncFixture(t)
  const upload = (origin?: string) =>
    store.importProjectSpec({
      requestId: randomUUID(),
      projectId: project.id,
      name: 'manual.yaml',
      kind: 'openapi',
      content: spec('Manual'),
      ...(origin ? { origin } : {}),
    })
  const { id } = upload('https://app.example.test')
  assert.equal(store.getProjectSpec(project.id, id).origin, 'https://app.example.test')
  upload()
  assert.equal(store.getProjectSpec(project.id, id).origin, null)
})

test('a sync that stops before the walk completes deletes nothing', async t => {
  const fx = syncFixture(t)
  fx.commit('gone.yaml', spec('Gone'))
  await fx.bulk()
  fx.git('rm', 'gone.yaml')
  fx.commit('a.yaml', spec('A'))
  fx.commit('b.yaml', spec('B'))
  fx.limits.maxRepoFiles = 1
  await assert.rejects(fx.bulk(), RepoFileLimitExceededError)
  await assert.rejects(fx.single(), RepoFileLimitExceededError)
  assert.deepEqual(fx.names(), ['acme/app-a:gone.yaml'])
})

for (const mode of ['bulk', 'single'] as const) {
  test(`${mode} sync keeps the last good spec when openapi.json grows past the default size limit`, async t => {
    const fx = syncFixture(t)
    const openapi = (kib: number) =>
      JSON.stringify({
        openapi: '3.1.0',
        info: { title: 'x'.repeat(kib * 1024), version: '1.0.0' },
        paths: { '/items': { get: { responses: { 200: { description: 'ok' } } } } },
      })
    const stored = () => {
      const specs = fx.store.listProjectSpecs(fx.project.id)
      assert.deepEqual(
        specs.map(s => s.name),
        ['acme/app-a:openapi.json'],
      )
      return fx.store.getProjectSpec(fx.project.id, specs[0]!.id).content
    }
    fx.commit('openapi.json', openapi(400))
    await fx[mode]()
    const before = stored()
    assert.ok(JSON.parse(before).paths['/items'])

    // Between the 512 KiB default and the 1 MiB read guard.
    fx.commit('openapi.json', openapi(700))
    const result = await fx[mode]()
    const after = stored()
    assert.doesNotThrow(() => JSON.parse(after), `stored spec (${after.length} chars) still parses`)
    assert.ok(after === before, 'the last good spec is kept')
    assert.equal(result.specsImported, 0)
    assert.ok(
      result.warnings.includes(
        'Kept stored spec acme/app-a:openapi.json: the file is still in the repo but is too large to read.',
      ),
    )
  })
}
