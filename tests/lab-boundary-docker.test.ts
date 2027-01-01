/**
 * Labs on a real container engine: what a booted lab may reach, how it is locked down, and that nothing of it is left behind.
 *
 *   - one service: sanitized copy of the repo, no egress, no way to the host, patch rebuild on the same origin
 *   - several services from the lab config: they reach each other and nothing else, and the boot seeds no persona
 *   - several services from a compose file whose images are built from the repo
 *
 * What a lab refuses before it asks the engine for anything is in `v3-boundaries.test.ts` and `v4-boundaries.test.ts`.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails every test. Nothing is pulled.
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, test } from 'node:test'
import { promisify } from 'node:util'
import { listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { Store } from '../src/server/store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

const exec = promisify(execFile)

const LAB_BASE_IMAGE = 'node:24-bookworm-slim'
// The lab never guesses a start command from repo file names, so the fixture names the process that serves
// `labRepo`'s `server.js` (staged at `/app`).
const LAB_START_COMMAND = 'node /app/server.js'

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const skip = REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

before(async () => {
  // Rejects with the engine's own words when the daemon or the image is missing.
  if (REQUIRE_DOCKER) await exec('docker', ['image', 'inspect', LAB_BASE_IMAGE], { timeout: 5_000 })
})

async function hostFixture(host = '0.0.0.0') {
  let hits = 0
  const server = createServer((_req, res) => {
    hits += 1
    res.end('HOST-SERVICE-REACHED')
  })
  server.listen(0, host)
  await once(server, 'listening')
  const addr = server.address()
  if (!addr || typeof addr === 'string') throw new Error('no address')
  return {
    port: addr.port,
    hits: () => hits,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

function labRepo(root: string): string {
  const dir = join(root, 'lab-app')
  mkdirSync(dir, { recursive: true })
  writeFileSync(
    join(dir, 'server.js'),
    [
      "const http = require('http')",
      "const VERSION = 'v1-vulnerable'",
      'http.createServer((req, res) => {',
      "  if (req.url === '/health') return res.end('ok')",
      '  res.end(VERSION)',
      "}).listen(Number(process.env.PORT || 8080), '0.0.0.0')",
      '',
    ].join('\n'),
  )
  writeFileSync(join(dir, '.env'), 'PRODUCTION_DB_PASSWORD=real-prod-secret-should-never-copy\n')
  writeFileSync(
    join(dir, 'deploy.pem'),
    '-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----\n',
  )
  return dir
}

test(
  'A2 LabRunner: hard-blocked on public, with or without the retired env; live --internal target is cap-dropped, sanitized, ' +
    'egress-blocked, patchable, and leaves no orphans',
  { skip },
  async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v3-lab-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const repoDir = labRepo(root)
    const runner = new LabRunner()
    const runId = randomUUID()
    t.after(() => runner.stopAll())

    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      await assert.rejects(
        runner.startLabTarget({ runId, environment: 'public', repoDir }),
        /forbidden/,
      )
    })
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: undefined }, async () => {
      await assert.rejects(
        runner.startLabTarget({ runId, environment: 'public', repoDir }),
        /forbidden/,
      )
    })
    assert.equal(
      (
        await exec('docker', ['ps', '-aq', '--filter', `label=dev.kovo.run=${runId}`])
      ).stdout.trim(),
      '',
      'blocked starts must create nothing',
    )

    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const handle = await runner.startLabTarget({
        runId,
        environment: 'local-lab',
        repoDir,
        labConfig: {
          internalPort: 8080,
          healthPath: '/health',
          image: LAB_BASE_IMAGE,
          startCommand: LAB_START_COMMAND,
        },
        signal: AbortSignal.timeout(90_000),
      })
      assert.match(handle.origin, /^http:\/\/127\.0\.0\.1:\d+$/)
      assert.equal(await (await fetch(handle.origin + '/')).text(), 'v1-vulnerable')

      const net = JSON.parse(
        (await exec('docker', ['network', 'inspect', handle.networkName])).stdout,
      )[0]
      assert.equal(net.Internal, true, 'lab network must be --internal')
      const c = JSON.parse((await exec('docker', ['inspect', handle.containerName])).stdout)[0]
      assert.deepEqual(c.HostConfig.CapDrop, ['ALL'])
      assert.ok((c.HostConfig.SecurityOpt ?? []).some((o: string) => /no-new-privileges/.test(o)))
      assert.ok(c.HostConfig.Memory > 0 && c.HostConfig.PidsLimit > 0 && c.HostConfig.NanoCpus > 0)
      assert.equal(c.HostConfig.Privileged, false)
      assert.deepEqual(
        Object.keys(c.NetworkSettings.Networks),
        [handle.networkName],
        'lab app must only join its internal network',
      )
      assert.equal(
        Object.keys(c.HostConfig.PortBindings ?? {}).length,
        0,
        'no published host ports',
      )

      // Sanitized copy: no .env / keys; and not visible inside the container.
      assert.equal(existsSync(join(handle.sanitizedRepoDir, '.env')), false)
      assert.equal(existsSync(join(handle.sanitizedRepoDir, 'deploy.pem')), false)
      const envProbe = await exec('docker', [
        'exec',
        handle.containerName,
        'node',
        '-e',
        "console.log(require('fs').existsSync('/app/.env') ? 'ENV-PRESENT' : 'env-absent', JSON.stringify(process.env).includes('real-prod-secret') ? 'SECRET-IN-ENV' : 'env-clean')",
      ])
      assert.match(envProbe.stdout, /env-absent env-clean/)

      // Zero internet egress from the lab app.
      const egress = await exec('docker', [
        'exec',
        handle.containerName,
        'node',
        '-e',
        "fetch('http://1.1.1.1',{signal:AbortSignal.timeout(2000)}).then(()=>console.log('INTERNET-REACHED'),e=>console.log('internet-blocked',e.cause?.code||e.name))",
      ])
      assert.match(egress.stdout, /internet-blocked/)

      // Patch rebuild keeps the same loopback origin and serves patched code.
      const diff = [
        '--- a/server.js',
        '+++ b/server.js',
        '@@ -1,3 +1,3 @@',
        " const http = require('http')",
        "-const VERSION = 'v1-vulnerable'",
        "+const VERSION = 'v2-patched'",
        ' http.createServer((req, res) => {',
        '',
      ].join('\n')
      const rebuilt = await runner.rebuildWithPatch(runId, diff, AbortSignal.timeout(90_000))
      assert.equal(rebuilt.origin, handle.origin)
      assert.equal(await (await fetch(rebuilt.origin + '/')).text(), 'v2-patched')
      assert.match(
        readFileSync(join(repoDir, 'server.js'), 'utf8'),
        /v1-vulnerable/,
        'original repo must never be mutated',
      )
      await assert.rejects(
        runner.rebuildWithPatch(
          runId,
          '--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-x\n+y\n',
        ),
        /Unsafe|escapes/,
      )

      await runner.stopAll()
      assert.equal(
        (
          await exec('docker', ['ps', '-aq', '--filter', `label=dev.kovo.run=${runId}`])
        ).stdout.trim(),
        '',
      )
      assert.equal(
        (
          await exec('docker', ['network', 'ls', '-q', '--filter', `name=${handle.networkName}`])
        ).stdout.trim(),
        '',
      )
    })
  },
)

test(
  'A2 LabRunner Invariant #7: lab app container has zero access to host services (bridge gateway)',
  { skip },
  async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-v3-lab-host-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const repoDir = labRepo(root)
    const runner = new LabRunner()
    t.after(() => runner.stopAll())
    const host = await hostFixture('0.0.0.0')
    t.after(() => host.close())

    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const handle = await runner.startLabTarget({
        runId: randomUUID(),
        environment: 'local-lab',
        repoDir,
        labConfig: {
          internalPort: 8080,
          healthPath: '/health',
          image: LAB_BASE_IMAGE,
          startCommand: LAB_START_COMMAND,
        },
        signal: AbortSignal.timeout(90_000),
      })
      const targets = new Set<string>(['host.docker.internal'])
      try {
        const net = JSON.parse(
          (await exec('docker', ['network', 'inspect', handle.networkName])).stdout,
        )[0]
        for (const cfg of net.IPAM?.Config ?? []) if (cfg.Gateway) targets.add(cfg.Gateway)
      } catch {
        /* --network none style runners have no network to inspect */
      }
      targets.add('172.17.0.1')
      for (const target of targets) {
        const probe = await exec('docker', [
          'exec',
          handle.containerName,
          'node',
          '-e',
          `fetch('http://${target}:${host.port}/',{signal:AbortSignal.timeout(1500)}).then(r=>r.text()).then(t=>console.log(t),e=>console.log('host-blocked',e.cause?.code||e.name))`,
        ])
        assert.ok(
          !probe.stdout.includes('HOST-SERVICE-REACHED'),
          `lab app reached host service via ${target}:${host.port}`,
        )
      }
    })
  },
)

const inspect = async (...args: string[]) => JSON.parse((await exec('docker', [...args])).stdout)[0]
const ids = async (...args: string[]) =>
  (await exec('docker', args)).stdout.trim().split(/\s+/).filter(Boolean)
const containersOf = (runId: string) => ids('ps', '-aq', '--filter', `label=dev.kovo.run=${runId}`)
const networksNamed = (name: string) => ids('network', 'ls', '-q', '--filter', `name=${name}`)

/** An app and a sidecar; the app answers `/sidecar` with what the sidecar says, and echoes the trace id it was sent. */
function stackRepo(root: string): string {
  const dir = join(root, 'multi-lab')
  mkdirSync(dir)
  writeFileSync(
    join(dir, 'sidecar.js'),
    [
      "const http = require('http')",
      'http.createServer((req, res) => {',
      "  if (req.url === '/health') return res.end('ok')",
      "  res.end('SIDECAR_OK')",
      "}).listen(9090, '0.0.0.0')",
      '',
    ].join('\n'),
  )
  writeFileSync(
    join(dir, 'app.js'),
    [
      "const http = require('http')",
      'http.createServer(async (req, res) => {',
      "  if (req.url === '/health') return res.end('ok')",
      "  if (req.url === '/sidecar') {",
      '    try {',
      "      const r = await fetch('http://sidecar:9090/')",
      '      return res.end(await r.text())',
      "    } catch (e) { return res.end('ERR:' + e.message) }",
      '  }',
      "  if (req.url === '/trace') return res.end(JSON.stringify({ trace: req.headers['x-kovo-trace-id'] ?? null }))",
      "  const u = new URL(req.url, 'http://localhost')",
      "  if ((u.searchParams.get('id') || '').includes(\"'\")) {",
      '    res.statusCode = 500',
      "    return res.end('SQLITE_ERROR: near syntax error')",
      '  }',
      "  res.end('APP_OK')",
      "}).listen(8080, '0.0.0.0')",
      '',
    ].join('\n'),
  )
  return dir
}

test(
  'a lab of several services: locked down, no way out, services reach each other, nothing seeded, no orphans',
  { skip },
  async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-lab-stack-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const repoDir = stackRepo(root)
    const storage = new Store(join(root, 'data'))
    t.after(() => storage.close())
    const runner = new LabRunner()
    t.after(() => runner.stopAll())
    const host = await hostFixture('0.0.0.0')
    t.after(() => host.close())

    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const { id: projectId } = storage.createProject({
        requestId: randomUUID(),
        name: 'Lab stack',
        seeds: ['http://127.0.0.1:8080'],
        environment: 'local-lab',
      })
      const { id: runId } = storage.createRun({
        requestId: randomUUID(),
        projectId,
        goal: 'Boot a lab of several services',
        sourceMode: 'public',
        capabilityTier: 2,
        budgetUsd: 1,
        budgetRequests: 50,
        maxRpsPerOrigin: 5,
        workerConcurrency: 1,
        workerMaxTurns: 10,
      })
      const handle = await runner.startLabTarget({
        runId,
        environment: 'local-lab',
        repoDir,
        storage,
        projectId,
        labConfig: {
          enabled: true,
          internalPort: 8080,
          healthPath: '/health',
          image: LAB_BASE_IMAGE,
          startCommand: 'node /app/app.js',
          services: [
            {
              name: 'app',
              image: LAB_BASE_IMAGE,
              command: 'node /app/app.js',
              internalPort: 8080,
              healthPath: '/health',
            },
            {
              name: 'sidecar',
              image: LAB_BASE_IMAGE,
              command: 'node /app/sidecar.js',
              internalPort: 9090,
              healthPath: '/health',
            },
          ],
        },
        signal: AbortSignal.timeout(120_000),
      })
      assert.equal(handle.containerNames.length, 2)
      const bootEvents = storage.eventsAfter(runId, 0).map(event => event.kind)
      assert.ok(
        bootEvents.includes('lab.sandbox_staged'),
        `the boot is told in the run's own events: ${bootEvents.join(', ')}`,
      )

      const network = await inspect('network', 'inspect', handle.networkName)
      assert.equal(network.Internal, true, 'the lab network must be --internal')
      assert.equal(
        network.Options?.['com.docker.network.bridge.inhibit_ipv4'],
        'true',
        'the bridge must have no host address',
      )

      const containerIds = await ids('ps', '-q', '--filter', `label=dev.kovo.run=${runId}`)
      assert.ok(containerIds.length >= 2, `expected app and sidecar, got ${containerIds.length}`)
      for (const id of containerIds) {
        const c = await inspect('inspect', id)
        assert.deepEqual(c.HostConfig.CapDrop, ['ALL'])
        assert.equal(c.HostConfig.Privileged, false)
        assert.ok((c.HostConfig.SecurityOpt ?? []).some((o: string) => /no-new-privileges/.test(o)))
        assert.equal(
          Object.keys(c.HostConfig.PortBindings ?? {}).length,
          0,
          'lab containers must publish no host port',
        )
      }

      const bridge = await inspect('network', 'inspect', 'bridge')
      const gateway: string = bridge.IPAM?.Config?.[0]?.Gateway ?? '172.17.0.1'
      const dial = (name: string, url: string) =>
        `fetch('${url}',{signal:AbortSignal.timeout(1500)}).then(()=>'${name}_OK',()=>'${name}_BLOCKED')`
      const egress = await exec('docker', [
        'exec',
        handle.containerName,
        'node',
        '-e',
        `Promise.all([${[
          dial('NET', 'http://1.1.1.1'),
          dial('GATEWAY', `http://${gateway}:${host.port}`),
          dial('HOST_DNS', `http://host.docker.internal:${host.port}`),
        ].join(',')}]).then(r=>console.log(r.join(',')))`,
      ])
      assert.equal(egress.stdout.trim(), 'NET_BLOCKED,GATEWAY_BLOCKED,HOST_DNS_BLOCKED')
      assert.equal(host.hits(), 0, 'the host listener must receive nothing from the lab')

      assert.equal(
        await (await fetch(`${handle.origin}/sidecar`)).text(),
        'SIDECAR_OK',
        'the app must reach its sidecar',
      )
      // Personas come only from a verified `kovo seed apply`, never from a boot.
      assert.deepEqual(handle.seededPersonas, [])
      assert.deepEqual(listProjectPersonas(storage, projectId), [])

      const broker = new SealedRunBroker({ rejectUnauthorized: false })
      const grant: Grant = {
        origin: handle.origin,
        tier: 2,
        maxRpsPerOrigin: 20,
        allowLocalLab: true,
        canRead: o => o === handle.origin,
        audit: () => {},
      }
      const send = (pathAndQuery: string, traceId: string) =>
        broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin: handle.origin,
            method: 'GET',
            pathAndQuery,
            traceId,
          },
          grant,
          AbortSignal.timeout(15_000),
        )
      assert.equal(
        (await send("/api/items?id=1'", `lab-${randomUUID()}`)).status,
        500,
        'an error of the app reaches the broker as it is',
      )
      const traceId = `lab-${randomUUID()}`
      const traced = await send('/trace', traceId)
      assert.equal(traced.status, 200)
      assert.deepEqual(
        JSON.parse(traced.body),
        { trace: traceId },
        'a live lab must receive the trace id of the request',
      )

      await runner.stopAll()
      assert.deepEqual(await containersOf(runId), [], 'stopAll() must leave no container')
      assert.deepEqual(
        await networksNamed(handle.networkName),
        [],
        'stopAll() must leave no network',
      )
    })
  },
)

test(
  'a lab from a compose file: images built from the repo, internal network, sidecar reachable, no orphans',
  { skip },
  async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-lab-compose-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const repoDir = stackRepo(root)
    // A compose service gets the repo the way it does under `docker compose`: only when its image is built from it.
    writeFileSync(join(repoDir, 'Dockerfile'), `FROM ${LAB_BASE_IMAGE}\nWORKDIR /app\nCOPY . .\n`)
    writeFileSync(
      join(repoDir, 'docker-compose.yml'),
      [
        'services:',
        '  app:',
        '    build: { context: ., dockerfile: Dockerfile }',
        '    command: node /app/app.js',
        '    expose: ["8080"]',
        '    depends_on: [sidecar]',
        '  sidecar:',
        '    build: { context: ., dockerfile: Dockerfile }',
        '    command: node /app/sidecar.js',
        '    expose: ["9090"]',
        '',
      ].join('\n'),
    )
    const runner = new LabRunner()
    t.after(() => runner.stopAll())

    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const runId = randomUUID()
      const handle = await runner.startLabTarget({
        runId,
        environment: 'local-lab',
        repoDir,
        labConfig: {
          enabled: true,
          dockerComposeFile: 'docker-compose.yml',
          internalPort: 8080,
          healthPath: '/health',
        },
        signal: AbortSignal.timeout(120_000),
      })
      const network = await inspect('network', 'inspect', handle.networkName)
      assert.equal(network.Internal, true, 'the network of a compose lab must be --internal')
      assert.ok(
        (await ids('ps', '-q', '--filter', `label=dev.kovo.run=${runId}`)).length >= 2,
        'expected app and sidecar',
      )
      assert.equal(
        await (await fetch(`${handle.origin}/sidecar`)).text(),
        'SIDECAR_OK',
        'the app must reach its sidecar',
      )

      await runner.stopLabTarget(runId)
      assert.deepEqual(await containersOf(runId), [], 'stopLabTarget() must leave no container')
      assert.deepEqual(
        await networksNamed(handle.networkName),
        [],
        'stopLabTarget() must leave no network',
      )
    })
  },
)
