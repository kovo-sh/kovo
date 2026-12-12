/**
 * Lab image builds: `--network none` only isolates `RUN`, so the Dockerfile boundary must reject every daemon-side
 * host-network fetch (frontend `# syntax=`, remote `ADD`, non-local `--from`, credential mounts), and the build argv
 * must run under an anonymous Docker CLI config.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  buildLabImageBuildArgs,
  createAnonymousDockerConfig,
  validateLabDockerfileForAirgappedBuild,
} from '../src/server/runtime/lab/oss-onboarder.ts'

const rules = (dockerfile: string) =>
  validateLabDockerfileForAirgappedBuild(dockerfile).map(v => v.rule)

test('rejects # syntax= frontend directives (case and whitespace variants)', () => {
  for (const directive of [
    '# syntax=docker/dockerfile:1',
    '#syntax=docker/dockerfile:1',
    '   # SYNTAX = registry.example/frontend:latest',
    '﻿# Syntax=docker/dockerfile:1.7',
  ]) {
    assert.deepEqual(rules(`${directive}\nFROM node:24-slim\n`), ['syntax_directive'], directive)
  }
  // After the first instruction it is a plain comment (the daemon ignores it).
  assert.deepEqual(rules('FROM node:24-slim\n# syntax=docker/dockerfile:1\n'), [])
})

test('rejects a non-backslash escape directive (continuation parsing would desync)', () => {
  assert.deepEqual(rules('# escape=`\nFROM node:24-slim\nADD `\n  https://example.com/x /x\n'), [
    'escape_directive',
  ])
  assert.deepEqual(rules('# escape=\\\nFROM node:24-slim\n'), [])
})

test('rejects remote ADD sources, flag-prefixed and line-continued', () => {
  for (const add of [
    'ADD https://example.com/file.tar.gz /tmp/',
    'ADD --chown=1000:1000 https://example.com/file.tar.gz /tmp/',
    'ADD --checksum=sha256:abc https://example.com/file.tar.gz /tmp/',
    'ADD \\\n  https://example.com/file.tar.gz /tmp/',
    'ADD --chown=1000:1000 \\\n  # comment inside the continuation\n\n  https://example.com/file.tar.gz /tmp/',
    'ADD ftp://example.com/x /x',
    'ADD git://example.com/repo /src',
    'ADD ssh://git@example.com/repo /src',
    'ADD git@example.com:org/repo /src',
    'ADD https://example.com/org/repo.git#main /src',
    'ADD github.com/org/repo /src',
    'ADD h"ttps"://example.com/x /x',
    'ADD ["https\\u003a//example.com/x", "/x"]',
    'add HTTPS://example.com/x /x',
    'ONBUILD ADD https://example.com/x /x',
  ]) {
    assert.deepEqual(rules(`FROM node:24-slim\n${add}\n`), ['remote_add_source'], add)
  }
  assert.deepEqual(rules('ARG SRC=https://example.com/x\nFROM node:24-slim\nADD ${SRC} /x\n'), [
    'variable_add_source',
  ])
  assert.deepEqual(
    rules('FROM node:24-slim\nADD ./vendor.tar.gz /opt/\nADD [ "local dir", "/x" ]\n'),
    [],
  )
})

test('COPY --from must name an earlier local stage alias or index', () => {
  const multiStage = [
    'FROM node:24-slim AS builder',
    'RUN npm run build',
    'FROM node:24-slim AS Runtime',
    'COPY --from=builder /app/dist /app/dist',
    'COPY --from=0 /app/dist /app/dist',
    'COPY --from=BUILDER /app/x /app/x',
    'COPY --from="builder" /app/y /app/y',
    'RUN --mount=type=bind,from=builder,target=/b true',
    'RUN --mount=type=cache,target=/root/.npm npm ci',
  ].join('\n')
  assert.deepEqual(rules(multiStage), [])
  for (const copy of [
    'COPY --from=registry.example/other:latest /bin/x /bin/x',
    'COPY --chown=1:1 --from=alpine /bin/x /bin/x',
    'ADD --from=registry.example/other:latest /bin/x /bin/x',
    'COPY --from=5 /bin/x /bin/x',
    'COPY --from=later /bin/x /bin/x',
    'COPY --from=${STAGE} /bin/x /bin/x',
    'COPY \\\n  --from=registry.example/other:latest /bin/x /bin/x',
    'RUN --mount=type=bind,from=registry.example/other:latest,target=/o true',
  ]) {
    assert.deepEqual(
      rules(`FROM node:24-slim AS builder\n${copy}\nFROM node:24-slim AS later\n`),
      ['non_local_from_ref'],
      copy,
    )
  }
})

test('rejects ssh / secret mounts and a non-isolated RUN network', () => {
  for (const run of [
    'RUN --mount=type=secret,id=npm,target=/root/.npmrc npm ci',
    'RUN --mount=type=ssh git clone git@example.com:org/repo',
    'RUN --mount=id=x,TYPE=SECRET true',
    'RUN --mount="id=x, type=secret" true',
    'RUN --mount=type=cache,target=/c \\\n    --mount=type=ssh true',
  ]) {
    assert.deepEqual(rules(`FROM node:24-slim\n${run}\n`), ['credential_mount'], run)
  }
  assert.deepEqual(rules('FROM node:24-slim\nRUN --network=host curl https://example.com\n'), [
    'non_isolated_run_network',
  ])
  assert.deepEqual(
    rules('FROM node:24-slim\nRUN --network=none true\nRUN curl https://example.com || true\n'),
    [],
  )
})

test('buildLabImageBuildArgs fails closed on a rejected Dockerfile and runs clean builds anonymously', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-onboarder-host-fetch-'))
  try {
    const dockerfile = join(dir, 'Dockerfile')
    writeFileSync(dockerfile, 'FROM node:24-slim\nADD https://example.com/x.tgz /x\n')
    assert.throws(
      () =>
        buildLabImageBuildArgs({
          dockerfile,
          imageName: 'kovo-lab-img-x:local',
          contextDir: dir,
          runId: 'run-build-1',
        }),
      /line 2: remote_add_source/,
    )
    writeFileSync(
      dockerfile,
      'FROM node:24-slim AS builder\nFROM node:24-slim\nCOPY --from=builder /a /a\n',
    )
    const args = buildLabImageBuildArgs({
      dockerfile,
      imageName: 'kovo-lab-img-x:local',
      contextDir: dir,
      runId: 'run-build-1',
    })
    assert.equal(args[0], '--config')
    const configDir = args[1] ?? ''
    assert.equal(args[2], 'build')
    assert.deepEqual(args.slice(3, 6), ['--pull=false', '--network', 'none'])
    assert.equal(readFileSync(join(configDir, 'config.json'), 'utf8'), '{"auths":{}}\n')
    // Crash recovery discovers a built image only by its run label; the cache label is pinned off.
    const labels = args.flatMap((a, i) => (args[i - 1] === '--label' ? [a] : []))
    assert.deepEqual(labels, ['dev.kovo.lab=1', 'dev.kovo.run=run-build-1', 'dev.kovo.cache=0'])
    assert.ok(
      args.indexOf('--label') < args.indexOf('--'),
      'labels are build flags, not context args',
    )
    assert.throws(
      () =>
        buildLabImageBuildArgs({
          dockerfile,
          imageName: 'kovo-lab-img-x:local',
          contextDir: dir,
          runId: 'run=x --label y',
        }),
      /Invalid lab run id/,
    )
    // Re-used while pristine; re-minted once tampered with (e.g. a `docker login` against it).
    const again = buildLabImageBuildArgs({
      dockerfile,
      imageName: 'kovo-lab-img-x:local',
      contextDir: dir,
      runId: 'run-build-1',
    })
    assert.equal(again[1], configDir)
    writeFileSync(
      join(configDir, 'config.json'),
      '{"auths":{"registry.example":{"auth":"eDp5"}}}\n',
    )
    const reminted = buildLabImageBuildArgs({
      dockerfile,
      imageName: 'kovo-lab-img-x:local',
      contextDir: dir,
      runId: 'run-build-1',
    })
    assert.notEqual(reminted[1], configDir)
    assert.equal(existsSync(configDir), false)
    assert.equal(readFileSync(join(reminted[1] ?? '', 'config.json'), 'utf8'), '{"auths":{}}\n')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('createAnonymousDockerConfig mints a mode-0700 {"auths":{}} dir and disposes it', () => {
  const config = createAnonymousDockerConfig()
  assert.equal(statSync(config.dir).mode & 0o777, 0o700)
  assert.deepEqual(JSON.parse(readFileSync(join(config.dir, 'config.json'), 'utf8')), { auths: {} })
  config.dispose()
  assert.equal(existsSync(config.dir), false)
  config.dispose()
})
