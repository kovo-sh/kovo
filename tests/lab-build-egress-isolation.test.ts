/**
 * Lab image builds are air-gapped (`--network none`): `planLabImageBuild` (the one owner of every `LabRunner` build)
 * reads only a sanitized staging tree, pulls base images anonymously, and refuses private registries statically
 * (literals) and after DNS (every answer must be public).
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { labBootSpecSchema } from '../src/shared/agent-contract/lab-boot.ts'
import {
  buildLabImageBuildArgs,
  planLabImageBuild,
  validateLabDockerfileForAirgappedBuild,
} from '../src/server/runtime/lab/lab-build-executor.ts'
import { stageSanitizedRepo } from '../src/server/runtime/lab/lab-runner-repo-sandbox.ts'

const publicDns = async (_host: string): Promise<string[]> => ['93.184.216.34']
/** Engine fake for the local `.Config.OnBuild` inspect: every base is present locally and declares no triggers. */
const noOnBuildEngine = async (argv: string[]): Promise<string> =>
  argv.includes('inspect') ? 'null\n' : ''

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A repo whose context holds secrets the build must never see (a `.dockerignore` even re-includes `.env`). */
function repoWithSecrets(t: TestContext, dockerfile: string): string {
  const repo = scratch(t, 'kovo-c58-build-repo-')
  writeFileSync(join(repo, 'Dockerfile'), dockerfile)
  writeFileSync(join(repo, '.dockerignore'), '!.env\n')
  writeFileSync(join(repo, '.env'), 'DB_PASSWORD=canary-env\n')
  writeFileSync(join(repo, '.env.production'), 'TOKEN=canary-prod\n')
  writeFileSync(join(repo, 'id_rsa'), '-----BEGIN OPENSSH PRIVATE KEY-----\n')
  mkdirSync(join(repo, '.git'))
  writeFileSync(join(repo, '.git', 'config'), '[remote "origin"]\n')
  mkdirSync(join(repo, 'app'))
  writeFileSync(join(repo, 'app', 'index.js'), 'console.log(1)\n')
  return repo
}

function staged(t: TestContext, repo: string): string {
  const stage = stageSanitizedRepo(
    repo,
    'kovo-c58-build-ctx-',
    () => {},
    scratch(t, 'kovo-c58-build-scratch-'),
  )
  return stage.dir
}

function flagValues(argv: readonly string[], flag: string): string[] {
  return argv.flatMap((word, i) => (argv[i - 1] === flag ? [word] : []))
}

async function plan(
  t: TestContext,
  dockerfile: string,
  resolveHost = publicDns,
): Promise<string[]> {
  const contextDir = staged(t, repoWithSecrets(t, dockerfile))
  return planLabImageBuild({
    build: {
      dockerfile: join(contextDir, 'Dockerfile'),
      imageName: 'kovo-lab-img-c58:local',
      contextDir,
      runId: 'run-c58-build',
    },
    resolveHost,
    docker: noOnBuildEngine,
    signal: AbortSignal.timeout(3_000),
  })
}

test('builds are air-gapped: the spec default is buildEgress none and the build argv is --network none', async t => {
  const spec = labBootSpecSchema.parse({
    schemaVersion: 'kovo.lab-boot/v1',
    mode: 'managed',
    build: { context: '.' },
    appPort: 3000,
    ready: { path: '/' },
  })
  assert.equal(spec.mode === 'managed' && spec.buildEgress, 'none')
  const argv = await plan(t, 'FROM node:24-slim\n')
  assert.deepEqual(flagValues(argv, '--network'), ['none'])
  // Remote fetches are host-network daemon fetches: refused before any argv is minted.
  await assert.rejects(
    plan(t, 'FROM node:24-slim\nADD https://example.com/a.tgz /a\n'),
    /remote_add_source/,
  )
})

test('builds read only a sanitized staging tree, never the raw repo or .dockerignore', t => {
  const repo = repoWithSecrets(t, 'FROM node:24-slim\nCOPY . /app\n')
  symlinkSync('/etc/passwd', join(repo, 'app', 'passwd'))
  const build = (contextDir: string) =>
    buildLabImageBuildArgs({
      dockerfile: join(contextDir, 'Dockerfile'),
      imageName: 'kovo-lab-img-c58:local',
      contextDir,
      runId: 'run-c58-build',
    })
  assert.throws(() => build(repo), /not a sanitized staging tree/)

  const contextDir = staged(t, repo)
  for (const secret of ['.env', '.env.production', 'id_rsa', '.git', 'app/passwd']) {
    assert.equal(existsSync(join(contextDir, secret)), false, `${secret} is stripped`)
  }
  assert.equal(readFileSync(join(contextDir, 'app', 'index.js'), 'utf8'), 'console.log(1)\n')
  const argv = build(contextDir)
  assert.equal(argv.at(-1), contextDir)
  // Dockerfiles outside the sanitized context are refused too.
  const outside = join(scratch(t, 'kovo-c58-outside-'), 'Dockerfile')
  writeFileSync(outside, 'FROM node:24-slim\n')
  assert.throws(
    () =>
      buildLabImageBuildArgs({
        dockerfile: outside,
        imageName: 'x:local',
        contextDir,
        runId: 'run-c58-build',
      }),
    /inside the sanitized build context/,
  )
})

test('builds run under an anonymous Docker CLI config', async t => {
  const [configFlag, configDir = ''] = await plan(t, 'FROM node:24-slim\n')
  assert.equal(configFlag, '--config')
  assert.equal(readFileSync(join(configDir, 'config.json'), 'utf8'), '{"auths":{}}\n')
})

test('private registries are refused: literals statically, DNS names after resolution', async t => {
  const rules = (text: string) => validateLabDockerfileForAirgappedBuild(text).map(v => v.rule)
  for (const from of [
    'FROM 10.0.0.5:5000/base:1',
    'FROM localhost:5000/base',
    'FROM [fd00::1]:5000/base',
    'FROM 169.254.169.254/base',
    'FROM $UNSET/base',
    'ARG REG=192.168.1.10:5000\nFROM ${REG}/base',
  ]) {
    assert.deepEqual(rules(`${from}\n`), ['non_public_registry'], from)
  }
  for (const from of [
    'FROM node:24-slim',
    'FROM ghcr.io/acme/base:1',
    'ARG VERSION=24\nFROM node:${VERSION}-slim',
    'FROM node:24-slim AS builder\nFROM builder',
  ]) {
    assert.deepEqual(rules(`${from}\n`), [], from)
  }

  const dns: Record<string, string[]> = {
    'registry.internal.test': ['10.1.2.3'],
    'mixed.test': ['93.184.216.34', '192.168.0.9'],
    'empty.test': [],
  }
  const resolveHost = async (host: string) => dns[host] ?? ['93.184.216.34']
  for (const [host, message] of [
    ['registry.internal.test', /non-public address 10\.1\.2\.3/],
    ['mixed.test', /non-public address 192\.168\.0\.9/],
    ['empty.test', /did not resolve/],
  ] as const) {
    await assert.rejects(plan(t, `FROM ${host}/base\n`, resolveHost), message)
  }
  const asked: string[] = []
  const ok = await plan(t, 'FROM ghcr.io/acme/base:1\n', async host => {
    asked.push(host)
    return ['140.82.112.33']
  })
  assert.deepEqual(flagValues(ok, '--network'), ['none'])
  assert.deepEqual(asked, ['ghcr.io'])
})
