/**
 * C57 Rung-3 multi-service lab boot fixes (hermetic, < 5s):
 *  - primary selection is structural (dependency sinks, repo build, HTTP healthcheck, `internalPort` pin), declared
 *    order breaking a tie no structural fact separates;
 *  - boot diagnostics carry the container's stdout AND stderr (the engine runner merges them for `logs`, proven against
 *    a real spawned PATH `docker` shim) plus every crashed / OOM-killed sidecar;
 *  - the primary gets the registered all-in-one memory default; compose `mem_limit` / `deploy.resources.limits` are
 *    honoured up to the registered ceiling.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { resolveLabStackServices } from '../src/server/lab-proxy.ts'
import {
  DEFAULT_LAB_MEMORY_LIMIT,
  resolveLabServiceResourceLimits,
} from '../src/server/lab-runner.ts'
import {
  LAB_PRIMARY_DEFAULT_MEMORY_BYTES,
  LAB_SERVICE_MEMORY_DEFAULT_CEILING_BYTES,
} from '../src/server/run-safety-budgets.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import { labServiceMemoryRequest } from '../src/server/runtime/lab/lab-runner-base.ts'
import {
  withLabContainerExitDiagnostics,
  withLabSidecarExitDiagnostics,
} from '../src/server/runtime/lab/lab-container-exit-diagnostics.ts'

const stack = (composeYaml: string) =>
  resolveLabStackServices({ labConfig: { enabled: true }, composeYaml })

describe('multi-service primary selection is structural (no image / port / name tables)', () => {
  it('a depended-on DB listed before the app never becomes the primary', () => {
    const { primaryService, sidecarServices } = stack(
      [
        'services:',
        '  db:',
        '    image: postgres:16',
        '    expose: ["5432"]',
        '  cache:',
        '    image: docker.io/library/redis:7',
        '  server:',
        '    image: example/forge:1.22',
        '    expose: ["3000"]',
        '    depends_on: [db, cache]',
        '',
      ].join('\n'),
    )
    assert.equal(primaryService.name, 'server')
    assert.deepEqual(sidecarServices.map(s => s.name).sort(), ['cache', 'db'])
  })

  it('the service built from the repo wins over pulled images without depends_on', () => {
    const { primaryService } = stack(
      [
        'services:',
        '  broker:',
        '    image: rabbitmq:3-management',
        '  store:',
        '    image: ghcr.io/acme/custom-sql:2',
        '    expose: ["3306"]',
        '  web:',
        '    build: .',
        '',
      ].join('\n'),
    )
    assert.equal(primaryService.name, 'web')
  })

  it('a service whose compose healthcheck probes an HTTP URL wins a port tie', () => {
    const { primaryService } = stack(
      [
        'services:',
        '  db:',
        '    image: postgres:16',
        '    expose: ["5432"]',
        '  app:',
        '    image: example/app:1',
        '    expose: ["3000"]',
        '    healthcheck:',
        '      test: ["CMD", "curl", "-f", "http://localhost:3000/healthz"]',
        '',
      ].join('\n'),
    )
    assert.equal(primaryService.name, 'app')
  })

  it('among app sinks, the one depending on another service wins a port-less tie', () => {
    const { primaryService } = stack(
      [
        'services:',
        '  postgres:',
        '    image: postgres:16',
        '  helper:',
        '    image: example/helper:1',
        '  app:',
        '    image: example/app:1',
        '    depends_on: [postgres]',
        '',
      ].join('\n'),
    )
    assert.equal(primaryService.name, 'app')
  })

  it('a stack no structural fact separates keeps declared order; the internalPort pin overrides it (clean twin)', () => {
    const yaml = [
      'services:',
      '  db:',
      '    image: postgres:16',
      '    expose: ["5432"]',
      '  cache:',
      '    image: redis:7',
      '    expose: ["6379"]',
      '',
    ].join('\n')
    assert.equal(stack(yaml).primaryService.name, 'db')
    const pinned = resolveLabStackServices({
      labConfig: { enabled: true, internalPort: 6379 },
      composeYaml: yaml,
    })
    assert.equal(pinned.primaryService.name, 'cache')
  })
})

type Docker = (args: string[]) => Promise<string>

const stateJson = (state: Record<string, unknown>) =>
  JSON.stringify({ ExitCode: 0, OOMKilled: false, ...state })

describe('boot diagnostics carry stdout + stderr of the primary and crashed sidecars', () => {
  it('the engine runner merges container stderr into `docker logs` output (real spawned PATH shim)', async t => {
    const shimDir = mkdtempSync(join(tmpdir(), 'kovo-rung3-logs-shim-'))
    t.after(() => rmSync(shimDir, { recursive: true, force: true }))
    writeFileSync(
      join(shimDir, 'docker'),
      [
        '#!/bin/sh',
        'if [ "$1" = "logs" ]; then echo "listening soon"; echo "FATAL: migration failed" >&2; exit 0; fi',
        'echo "{}"; echo "cli warning" >&2',
        '',
      ].join('\n'),
    )
    chmodSync(join(shimDir, 'docker'), 0o755)
    const env = { PATH: shimDir, DOCKER_HOST: 'unix:///run/kovo-test/docker.sock' }
    const logs = await runEngineArgv(
      ['logs', '--tail', '40', 'kovo-lab-web-1'],
      undefined,
      'lab',
      env,
    )
    assert.match(logs, /listening soon/)
    assert.match(logs, /FATAL: migration failed/)
    // Other verbs keep stdout as the answer: CLI stderr is diagnostics, not payload.
    const inspected = await runEngineArgv(['inspect', 'kovo-lab-web-1'], undefined, 'lab', env)
    assert.equal(inspected.trim(), '{}')
  })

  it('the primary diagnostic folds the merged log tail in after its state', async () => {
    const docker: Docker = async args =>
      args[0] === 'logs' ? 'booting\nError: listen EADDRINUSE\n' : stateJson({ Status: 'running' })
    const err = await withLabContainerExitDiagnostics(docker, 'kovo-lab-web-1', new Error('probe'))
    assert.match(err.message, /^probe \(lab container kovo-lab-web-1: status=running exitCode=0/)
    assert.match(err.message, /logs\(tail 40\):\nbooting\nError: listen EADDRINUSE\)$/)
  })

  it('appends only non-running / OOM-killed sidecars, and reports an unreadable one', async () => {
    const logReads: string[] = []
    const docker: Docker = async args => {
      const name = args.at(-1) ?? ''
      if (args[0] === 'logs') {
        logReads.push(name)
        return `${name} tail\n`
      }
      if (name === 'kovo-lab-db-1') return stateJson({ Status: 'running' })
      if (name === 'kovo-lab-worker-1')
        return stateJson({ Status: 'exited', ExitCode: 137, OOMKilled: true })
      throw new Error('Docker command failed (inspect): No such object')
    }
    const primary = new Error('discovery exhausted (lab container kovo-lab-web-1: status=running)')
    const err = await withLabSidecarExitDiagnostics(
      docker,
      ['kovo-lab-db-1', 'kovo-lab-worker-1', 'kovo-lab-gone-1'],
      primary,
    )
    assert.ok(err.message.startsWith(primary.message))
    assert.match(
      err.message,
      /lab sidecar kovo-lab-worker-1: status=exited exitCode=137 oomKilled=true; logs\(tail 40\):\nkovo-lab-worker-1 tail\)/,
    )
    assert.match(err.message, /lab sidecar kovo-lab-gone-1: state unavailable: .*No such object/)
    assert.doesNotMatch(err.message, /kovo-lab-db-1/)
    assert.deepEqual(logReads, ['kovo-lab-worker-1', 'kovo-lab-gone-1'])
    assert.equal(err.cause, primary)
  })

  it('all sidecars running leaves the primary error untouched (clean twin)', async () => {
    const primary = new Error('discovery exhausted')
    const err = await withLabSidecarExitDiagnostics(
      async () => stateJson({ Status: 'running' }),
      ['kovo-lab-db-1'],
      primary,
    )
    assert.equal(err, primary)
  })
})

describe('lab container memory: all-in-one primary default + compose limits', () => {
  const MIB = 1024 ** 2
  it('an undeclared primary gets the registered default; a sidecar keeps the 512m default', () => {
    assert.equal(LAB_PRIMARY_DEFAULT_MEMORY_BYTES, 2 * 1024 * MIB)
    const primary = resolveLabServiceResourceLimits(
      { memoryLimit: labServiceMemoryRequest({}, {}, true) },
      {},
      {},
    )
    assert.equal(primary.memoryLimit, `${LAB_PRIMARY_DEFAULT_MEMORY_BYTES / MIB}m`)
    const sidecar = resolveLabServiceResourceLimits(
      { memoryLimit: labServiceMemoryRequest({}, {}, false) },
      {},
      {},
    )
    assert.equal(sidecar.memoryLimit, DEFAULT_LAB_MEMORY_LIMIT)
    // A declaration always wins over the primary default.
    assert.equal(labServiceMemoryRequest({}, { memoryLimit: '768m' }, true), '768m')
  })

  it('compose mem_limit / deploy.resources.limits lower onto the service and clamp to the registered ceiling', () => {
    const { services } = stack(
      [
        'services:',
        '  app:',
        '    image: example/allinone:1',
        '    expose: ["8080"]',
        '    mem_limit: 3g',
        '  big:',
        '    image: example/big:1',
        '    deploy:',
        '      resources:',
        '        limits:',
        '          memory: 16G',
        '          cpus: "1.5"',
        '          pids: 300',
        '',
      ].join('\n'),
    )
    const byName = new Map(services.map(s => [s.name, s]))
    assert.equal(byName.get('app')?.memoryLimit, '3072m')
    assert.equal(byName.get('big')?.memoryLimit, '16384m')
    assert.equal(byName.get('big')?.cpus, '1.5')
    assert.equal(byName.get('big')?.pidsLimit, 300)
    const resolve = (name: string) =>
      resolveLabServiceResourceLimits(byName.get(name) ?? {}, {}, {}).memoryLimit
    assert.equal(resolve('app'), '3072m')
    assert.equal(resolve('big'), `${LAB_SERVICE_MEMORY_DEFAULT_CEILING_BYTES / MIB}m`)
  })

  it('non-limit deploy keys and a mem_limit that disagrees with deploy memory fail closed', () => {
    assert.throws(
      () => stack('services:\n  app:\n    image: a:1\n    deploy:\n      replicas: 2\n'),
      /directive "deploy\.replicas" rejected/,
    )
    assert.throws(
      () =>
        stack(
          'services:\n  app:\n    image: a:1\n    mem_limit: 1g\n    deploy:\n      resources:\n' +
            '        limits:\n          memory: 2g\n',
        ),
      /deploy\.resources\.limits\.memory" rejected.*conflicts with mem_limit 1024m/,
    )
  })
})
