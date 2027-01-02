/**
 * Red-team lens 4 hardening:
 *   - Egress denies Docker control endpoints (`docker-proxy:2375`, configured `DOCKER_HOST`)
 *     unconditionally, even with `allowLocalLab: true`, while ordinary local-lab ports still pass.
 *   - Lab crash-recovery state dirs/records that are world-writable are refused fail-closed.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  dockerControlEndpoints,
  resolveAndValidateHost,
} from '../src/server/boundary/egress/gateway-address.ts'
import { isErr, isOk } from '../src/server/core/fx/result.ts'
import * as facade from '../src/server/runtime/sandbox/container-supervisor.ts'
import { scanTrustedLabRunRecords } from '../src/server/runtime/sandbox/container-supervisor-records.ts'

function withEnv(key: string, value: string | undefined, fn: () => Promise<void>): Promise<void> {
  const prev = process.env[key]
  if (value === undefined) delete process.env[key]
  else process.env[key] = value
  return fn().finally(() => {
    if (prev === undefined) delete process.env[key]
    else process.env[key] = prev
  })
}

function withTmp(fn: (dir: string) => Promise<void> | void): () => Promise<void> {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dh-harden-'))
    try {
      await fn(dir)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

const labPolicy = (addr: string) => ({
  allowLocalLab: true,
  allowHttp: true as const,
  resolveHost: async () => [addr],
})

async function assertDockerDenied(url: string, addr: string): Promise<void> {
  const checked = await resolveAndValidateHost(url, labPolicy(addr))
  assert.ok(isErr(checked))
  assert.equal(checked.error.code, 'host_denied')
  assert.match(checked.error.reason, /Docker control endpoint/)
}

describe('egress Docker control-endpoint denylist', () => {
  test('default docker-proxy:2375 is denied even with allowLocalLab', () =>
    withEnv('DOCKER_HOST', undefined, async () => {
      await assertDockerDenied('http://docker-proxy:2375/containers/json', '172.18.0.3')
      // Same proxy reached by its resolved IP literal.
      const byAddress = await resolveAndValidateHost('http://172.18.0.3:2375/', {
        allowLocalLab: true,
        allowHttp: true,
        resolveHost: async host => (host === 'docker-proxy' ? ['172.18.0.3'] : [host]),
      })
      assert.ok(isErr(byAddress))
      assert.match(byAddress.error.reason, /Docker control endpoint/)
    }))

  test('custom DOCKER_HOST=tcp://127.0.0.1:2375 is denied by literal and loopback alias', () =>
    withEnv('DOCKER_HOST', 'tcp://127.0.0.1:2375', async () => {
      assert.deepEqual(
        dockerControlEndpoints().map(e => `${e.host}:${e.port}`),
        ['docker-proxy:2375', '127.0.0.1:2375'],
      )
      await assertDockerDenied('http://127.0.0.1:2375/version', '127.0.0.1')
      await assertDockerDenied('http://localhost:2375/version', '127.0.0.1')
    }))

  test('ordinary local-lab target ports keep working', () =>
    withEnv('DOCKER_HOST', 'tcp://127.0.0.1:2375', async () => {
      const ok = await resolveAndValidateHost('http://127.0.0.1:3000/', labPolicy('127.0.0.1'))
      assert.ok(isOk(ok))
      assert.equal(ok.value.hostname, '127.0.0.1')
      // B5: a lab DNS name reaches a private address only as an explicitly granted origin.
      const proxyOtherPort = await resolveAndValidateHost('http://lab-app:8080/', {
        ...labPolicy('172.18.0.4'),
        allowLocalLabOrigin: (origin: string) => origin === 'http://lab-app:8080',
      })
      assert.ok(isOk(proxyOtherPort))
      assert.equal(proxyOtherPort.value.addresses[0]?.address, '172.18.0.4')
    }))

  test('unix socket DOCKER_HOST adds no extra endpoint', () =>
    withEnv('DOCKER_HOST', 'unix:///var/run/docker.sock', async () => {
      assert.deepEqual(dockerControlEndpoints(), [{ host: 'docker-proxy', port: 2375 }])
    }))
})

describe('lab state dir trust', () => {
  const record = (runId: string) => ({
    version: 1 as const,
    runId,
    networkName: 'kovo-net-x',
    containerNames: ['kovo-app-x'],
    containerIds: [],
    volumes: [],
    startedAt: 1,
    updatedAt: 1,
    pid: 999_999,
  })

  test(
    'world-writable state dir is refused and recoverAll reaps nothing from it',
    withTmp(async dir => {
      const stateDir = join(dir, 'state')
      facade.writeLabRunRecord(stateDir, record('run-ww-1'))
      chmodSync(stateDir, 0o777)
      const scan = scanTrustedLabRunRecords(stateDir)
      assert.deepEqual(scan.records, [])
      assert.deepEqual(scan.refused, [{ entry: '.', reason: 'world_writable' }])

      const calls: string[][] = []
      const supervisor = new facade.ContainerSupervisor({
        docker: async (args: string[]) => {
          calls.push(args)
          return ''
        },
        stateDir,
        env: {},
        isPidAlive: () => false,
      })
      const results = await supervisor.recoverAll()
      assert.equal(
        results.some(r => r.runId === 'run-ww-1'),
        false,
      )
      assert.equal(
        calls.some(args => args.join(' ').includes('kovo-app-x')),
        false,
      )
    }),
  )

  test(
    'world-writable or symlinked record files are refused; trusted ones are read',
    withTmp(dir => {
      const stateDir = join(dir, 'state')
      facade.writeLabRunRecord(stateDir, record('run-ok-1'))
      const planted = join(stateDir, 'planted.json')
      writeFileSync(planted, JSON.stringify(record('run-planted')))
      chmodSync(planted, 0o666)
      const outside = join(dir, 'outside.json')
      writeFileSync(outside, JSON.stringify(record('run-linked')))
      symlinkSync(outside, join(stateDir, 'linked.json'))

      const scan = scanTrustedLabRunRecords(stateDir)
      assert.equal(scan.records.length, 1)
      assert.match(scan.records[0]!.text, /run-ok-1/)
      assert.deepEqual(scan.refused.map(r => `${r.entry}:${r.reason}`).sort(), [
        'linked.json:symlink',
        'planted.json:world_writable',
      ])
      const kept = facade.readLabRunRecord(stateDir, 'run-ok-1')
      assert.equal(kept.ok && kept.value.runId, 'run-ok-1')
    }),
  )
})
