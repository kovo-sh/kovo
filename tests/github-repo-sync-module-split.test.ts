/**
 * Clone / workspace stage split of `github-repo-sync.ts`: the facade re-exports the moved stages by
 * identity, binds its repo-content policy (SCA-parser dependency dispatch, spec windows, env and
 * raw-`fetch` fallbacks) into the host port at load, the moved clone pipeline still composes that
 * policy end to end, and `syncGithubRepos` is clone-only (no REST sampling fallback).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import * as facade from '../src/server/remediation/github-repo-sync.ts'
import * as clone from '../src/server/remediation/github-repo-sync-clone.ts'
import { githubRepoSyncHost } from '../src/server/remediation/github-repo-sync-host.ts'
import * as workspace from '../src/server/remediation/github-repo-sync-workspace.ts'

function makeTempDir(t: test.TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeTestPat(dir: string): string {
  const patPath = join(dir, 'test-github.pat')
  writeFileSync(patPath, 'github_pat_11TEST_MODULE_SPLIT_0123456789\n', { mode: 0o600 })
  chmodSync(patPath, 0o600)
  return patPath
}

function createBareOrigin(work: string, owner: string, repo: string): string {
  const originRoot = join(work, 'git-origin')
  const source = join(work, `src-${repo}`)
  mkdirSync(source, { recursive: true })
  mkdirSync(join(originRoot, owner), { recursive: true })
  const git = (args: string[]) => execFileSync('git', ['-C', source, ...args], { stdio: 'ignore' })
  execFileSync('git', ['init', '-b', 'main', source], { stdio: 'ignore' })
  git(['config', 'user.email', 'qa@example.test'])
  git(['config', 'user.name', 'QA Bot'])
  writeFileSync(
    join(source, 'package.json'),
    JSON.stringify({ dependencies: { left: '1.2.3', loose: '^2.0.0' } }),
  )
  writeFileSync(join(source, 'openapi.json'), '{"openapi":"3.0.0","paths":{}}')
  mkdirSync(join(source, 'node_modules', 'left'), { recursive: true })
  writeFileSync(
    join(source, 'node_modules', 'left', 'package.json'),
    '{"dependencies":{"x":"1.0.0"}}',
  )
  symlinkSync('../../outside.txt', join(source, 'linked.json'))
  git(['add', '-A'])
  git(['commit', '-m', 'init'])
  execFileSync('git', ['clone', '--bare', source, join(originRoot, owner, `${repo}.git`)], {
    stdio: 'ignore',
  })
  return originRoot
}

test('facade re-exports the moved clone and workspace stages by identity', () => {
  assert.strictEqual(facade.cloneGithubRepos, clone.cloneGithubRepos)
  assert.strictEqual(facade.syncGithubRepos, workspace.syncGithubRepos)
  assert.equal(
    'RepoWorkspaceManager' in facade,
    false,
    'unwired RepoWorkspaceManager stays deleted',
  )
  assert.equal('getSharedRepoWorkspaceManager' in facade, false)
})

test('loading the facade binds its repo-content policy into the host port', () => {
  const host = githubRepoSyncHost()
  assert.strictEqual(host.parseDependenciesFromFile, facade.parseDependenciesFromFile)
  assert.equal('classifyRepoPath' in host, false, 'REST path classifier is gone from the host port')
  assert.equal('buildRepoSpecs' in host, false, 'REST spec builder is gone from the host port')
  assert.equal(host.skippedDirNames.has('node_modules'), true)
  assert.deepEqual(
    [...host.lockfileNames].sort(),
    [
      'go.mod',
      'package-lock.json',
      'pnpm-lock.yaml',
      'poetry.lock',
      'pyproject.toml',
      'requirements.txt',
      'uv.lock',
      'yarn.lock',
    ],
    'the walk indexes exactly the lockfiles with an authoritative SCA parser',
  )
  assert.deepEqual(Object.keys(host.gitProcessEnv()), ['PATH', 'HOME'])
  assert.strictEqual(host.resolveFetch(undefined), globalThis.fetch)
  const injected = (async () => new Response('{}')) as typeof fetch
  assert.strictEqual(host.resolveFetch(injected), injected)
  assert.equal(host.isTestRuntime(), true)
})

test('moved clone pipeline still composes walk, dependency, spec, and history policy', async t => {
  const work = makeTempDir(t, 'kovo-repo-sync-module-split-')
  const originRoot = createBareOrigin(work, 'acme', 'shop')
  const reposDir = join(work, 'repos')
  const [synced] = await facade.cloneGithubRepos(['acme/shop'], reposDir, undefined, {
    patPath: writeTestPat(work),
    gitBaseUrl: `file://${originRoot}`,
    allowLocalFileProtocol: true,
    historyDepth: 2,
  })

  assert.ok(synced)
  assert.equal(synced.defaultBranch, 'main')
  assert.equal(synced.mountPath, '/repos/acme/shop')
  assert.deepEqual(
    synced.dependencies.map(d => `${d.ecosystem}:${d.package}@${d.version}`),
    ['npm:left@1.2.3'],
    'node_modules stays unscanned and dependencies dedupe through the host port',
  )
  assert.deepEqual(
    synced.specs.map(s => s.kind),
    ['notes', 'openapi', 'notes'],
  )
  assert.ok(synced.warnings.some(w => w.includes('symlink') && w.includes('linked.json')))
  assert.equal(existsSync(join(synced.localPath!, 'linked.json')), false)
  assert.equal(synced.gitHistory?.depth, 2)
  assert.equal(synced.gitHistory?.metadataPreserved, true)
  assert.deepEqual(
    readdirSync(join(reposDir, 'acme')).filter(n => n.startsWith('.')),
    [],
    'staging and backup directories are swept after the swap',
  )
})

test('moved clone pipeline keeps continue-on-error and fail-closed protocol checks', async t => {
  const work = makeTempDir(t, 'kovo-repo-sync-module-split-err-')
  const originRoot = createBareOrigin(work, 'acme', 'shop')
  const errors: string[] = []
  const synced = await facade.cloneGithubRepos(
    ['acme/missing', 'acme/shop'],
    join(work, 'repos'),
    undefined,
    {
      patPath: writeTestPat(work),
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
      continueOnError: true,
      onRepoError: name => errors.push(name),
    },
  )
  assert.deepEqual(
    synced.map(r => r.fullName),
    ['acme/shop'],
  )
  assert.deepEqual(errors, ['acme/missing'])

  await assert.rejects(
    facade.cloneGithubRepos(['acme/shop'], join(work, 'repos'), undefined, {
      gitBaseUrl: 'ftp://example.test',
    }),
    /Unsupported Git base protocol/,
  )
  await assert.rejects(
    facade.cloneGithubRepos(['acme/shop'], join(work, 'repos'), undefined, {
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: false,
    }),
    /file:\/\/ protocol is disabled/,
  )
})

test('syncGithubRepos is clone-only and fails closed without cloneDir', async t => {
  const work = makeTempDir(t, 'kovo-repo-sync-module-split-noclone-')
  let fetched = 0
  const fetchImpl = (async () => {
    fetched += 1
    return new Response('{}', { status: 200 })
  }) as typeof fetch
  await assert.rejects(
    facade.syncGithubRepos(['acme/shop'], undefined, { patPath: writeTestPat(work), fetchImpl }),
    /requires options\.cloneDir/,
  )
  assert.equal(fetched, 0, 'no GitHub REST sampling happens before the fail-closed check')

  const originRoot = createBareOrigin(work, 'acme', 'shop')
  const [synced] = await facade.syncGithubRepos(['acme/shop'], undefined, {
    patPath: writeTestPat(work),
    cloneDir: join(work, 'repos'),
    gitBaseUrl: `file://${originRoot}`,
    allowLocalFileProtocol: true,
  })
  assert.equal(synced?.localPath !== undefined && existsSync(synced.localPath), true)
})

test('parseDependenciesFromFile delegates to the authoritative SCA lockfile parsers', () => {
  const lockV3 = JSON.stringify({
    name: 'app',
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', version: '0.0.0' },
      'node_modules/left-pad': { version: '1.3.0' },
      'node_modules/@scope/pkg': { version: '2.1.0', dev: true },
      'node_modules/linked': { link: true },
    },
  })
  assert.deepEqual(facade.parseDependenciesFromFile('web/package-lock.json', lockV3), [
    {
      ecosystem: 'npm',
      package: 'left-pad',
      version: '1.3.0',
      sourceFile: 'web/package-lock.json',
    },
    {
      ecosystem: 'npm',
      package: '@scope/pkg',
      version: '2.1.0',
      sourceFile: 'web/package-lock.json',
    },
  ])

  const goMod = [
    'module example.com/app',
    '',
    'go 1.22',
    '',
    'require (',
    '\tgithub.com/gin-gonic/gin v1.9.1',
    '\tgolang.org/x/net v0.17.0 // indirect',
    ')',
    'require github.com/google/uuid v1.6.0',
  ].join('\n')
  assert.deepEqual(
    facade
      .parseDependenciesFromFile('svc/GO.MOD', goMod)
      .map(d => `${d.ecosystem}:${d.package}@${d.version}`),
    [
      'Go:github.com/gin-gonic/gin@v1.9.1',
      'Go:golang.org/x/net@v0.17.0',
      'Go:github.com/google/uuid@v1.6.0',
    ],
  )

  const warnings: string[] = []
  assert.deepEqual(facade.parseDependenciesFromFile('package-lock.json', '{not json', warnings), [])
  assert.equal(warnings.length, 1, 'parser diagnostics reach the caller-supplied warnings sink')
  assert.match(warnings[0]!, /package-lock\.json: invalid JSON/)

  for (const unsupported of ['Cargo.lock', 'go.sum', 'bun.lock', 'README.md']) {
    assert.deepEqual(facade.parseDependenciesFromFile(unsupported, 'anything'), [], unsupported)
  }
})

test('SCA lockfile parsers keep version-shaped pins only and read every poetry dependency group', () => {
  const deps = (file: string, text: string): string[] =>
    facade.parseDependenciesFromFile(file, text).map(d => `${d.package}@${d.version}`)
  // Non-version specifiers (workspace / link / git) never reach advisory matching; `=` and `v` prefixes are pins.
  assert.deepEqual(
    deps(
      'pnpm-lock.yaml',
      [
        "lockfileVersion: '9.0'",
        'packages:',
        '  left-pad@1.3.0:',
        '    resolution: {integrity: sha512-x}',
        '  local@link:../local:',
        '    resolution: {directory: ../local}',
        'snapshots:',
        '  left-pad@1.3.0:',
        '    dependencies: {}',
        '  react@18.2.0(scheduler@0.23.0):',
        '    dependencies:',
        '      scheduler: 0.23.0',
      ].join('\n'),
    ),
    ['left-pad@1.3.0', 'react@18.2.0'],
  )
  assert.deepEqual(
    deps(
      'requirements.txt',
      'flask==2.3.0\nrequests==*\nDjango_REST==v3.14 # pinned\n-e git+https://x/y\n',
    ),
    ['flask@2.3.0', 'django-rest@v3.14'],
  )
  // Group names never decide: a non-`dev` group's pins are extracted like the main table.
  assert.deepEqual(
    deps(
      'pyproject.toml',
      [
        '[tool.poetry.dependencies]',
        'python = "^3.11"',
        'fastapi = "0.110.0"',
        '[tool.poetry.group.worker.dependencies]',
        'celery = { version = "5.3.6" }',
        'kombu = "^5.3"',
      ].join('\n'),
    ),
    ['fastapi@0.110.0', 'celery@5.3.6'],
  )
  assert.deepEqual(
    deps(
      'package.json',
      JSON.stringify({
        dependencies: { a: '1.2.3', b: '^1.0.0' },
        devDependencies: { c: '=4.5.6' },
      }),
    ),
    ['a@1.2.3', 'c@4.5.6'],
  )
})
