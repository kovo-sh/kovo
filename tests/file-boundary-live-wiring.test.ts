/**
 * Live wiring of the lab's out-of-root FS sentinels into `ctx.prove.fileBoundary`: host-only 0600 descriptor
 * hand-off (secret never in env or descriptor JSON), cross-process adoption into the proof seam's run lookup,
 * sentinel mounts on every compose service, and refusal on an origin mismatch.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { test, type TestContext } from 'node:test'
import { type DockerRunner, LabRunner } from '../src/server/lab-runner.ts'
import {
  acquireScanFsSentinel,
  emitLabFsSentinelAvailability,
  LAB_FS_SENTINEL_FILE_ENV,
  loadLabFsSentinelFromEnv,
  readLabFsSentinelDescriptor,
} from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { mintLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { writeLabFsSentinelDescriptor } from './helpers/fs-sentinel-descriptor.ts'
import { withEnv } from './helpers/with-env.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const ORIGIN = 'http://127.0.0.1:41873'
const HANDOFF_MODULE = pathToFileURL(
  join(import.meta.dirname, '..', 'src/server/runtime/lab/lab-fs-sentinel-handoff.ts'),
).href
const LAB_RUNNER_MODULE = pathToFileURL(
  join(import.meta.dirname, '..', 'src/server/lab-runner.ts'),
).href

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fsb-wiring-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('descriptor round-trip: 0600, secret kept out of env + JSON, env entry consumed', t => {
  const work = scratch(t)
  const mount = mintLabFsSentinel({ baseDir: work })
  const path = join(mount.hostDir, 'handoff.json')
  writeLabFsSentinelDescriptor(path, mount, `${ORIGIN}/`)
  assert.equal(statSync(path).mode & 0o777, 0o600)
  assert.equal(
    readFileSync(path, 'utf8').includes(mount.readSecret),
    false,
    'secret never in descriptor JSON',
  )
  assert.deepEqual(readLabFsSentinelDescriptor(path), {
    origin: ORIGIN,
    hostDir: mount.hostDir,
    readPath: mount.readPath,
    writeDir: mount.writeDir,
  })

  const env: NodeJS.ProcessEnv = { [LAB_FS_SENTINEL_FILE_ENV]: path }
  assert.equal(
    Object.values(env).some(v => v?.includes(mount.readSecret)),
    false,
    'secret never in env',
  )
  const loaded = loadLabFsSentinelFromEnv([ORIGIN], env)
  assert.deepEqual(loaded.mount, mount)
  assert.equal(
    LAB_FS_SENTINEL_FILE_ENV in env,
    false,
    'descriptor env stripped before any worker spawn',
  )

  chmodSync(path, 0o644)
  assert.throws(() => readLabFsSentinelDescriptor(path), /mode 0600/)
})

function fakeComposeDocker(): {
  docker: DockerRunner
  runs: string[][]
  close: () => Promise<void>
} {
  const runs: string[][] = []
  const live = new Set<string>()
  const servers: Server[] = []
  const docker: DockerRunner = async args => {
    if (args[0] === 'run') {
      const name = args[args.indexOf('--name') + 1] ?? ''
      runs.push(args)
      live.add(name)
      if (name.includes('-proxy-')) {
        const bind = args.find(a => a.startsWith('type=bind,source=')) ?? ''
        const dir = bind.slice('type=bind,source='.length, bind.indexOf(',target='))
        for (const file of ['proxy.sock', 'fork.sock']) {
          const server = createServer(socket => {
            socket.once('data', () =>
              socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'),
            )
            socket.on('error', () => undefined)
          })
          await new Promise<void>(done => server.listen(join(dir, file), done))
          servers.push(server)
        }
      }
      return ''
    }
    if (args[0] === 'inspect') {
      const name = args[args.length - 1] ?? ''
      if (!live.has(name)) throw new Error(`No such container: ${name}`)
      if (args[2] === '{{.Id}}') return 'c0123456789ab'
      return (args[2] ?? '').includes('NetworkSettings') ? '172.18.0.10' : ''
    }
    if (args[0] === 'container' && args[1] === 'rm') for (const n of args.slice(3)) live.delete(n)
    return ''
  }
  return {
    docker,
    runs,
    close: async () => void (await Promise.all(servers.map(s => new Promise(r => s.close(r))))),
  }
}

test('compose stack: every service container receives the run sentinel mounts', async t => {
  const work = scratch(t)
  const repoDir = join(work, 'repo')
  mkdirSync(repoDir)
  writeFileSync(
    join(repoDir, 'docker-compose.yml'),
    [
      'services:',
      '  app:',
      '    image: node:24-bookworm-slim',
      '    command: ["node", "/app/server.js"]',
      '    expose: ["8080"]',
      '  files:',
      '    image: nginx:1.27',
      '    expose: ["80"]',
    ].join('\n') + '\n',
  )
  const mount = mintLabFsSentinel({ baseDir: work })
  const fake = fakeComposeDocker()
  t.after(async () => {
    await fake.close()
    await closeSharedUntrustedComputePool()
  })
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const runner = new LabRunner({
    listSqliteFiles: noSqliteSearch,
    docker: fake.docker,
    stateDir: join(work, 'state'),
    env: {},
  })
  await runner.startLabTarget({
    runId: 'run-fsb-compose',
    environment: 'local-lab',
    repoDir,
    labConfig: {
      enabled: true,
      dockerComposeFile: 'docker-compose.yml',
      internalPort: 8080,
      healthTimeoutMs: 5_000,
    },
    fsSentinelMount: mount,
    signal: AbortSignal.timeout(15_000),
  })
  try {
    const services = fake.runs.filter(
      a => !a.includes('dev.kovo.role=proxy') && !a.includes('dev.kovo.role=net-sinkhole'),
    )
    assert.equal(services.length, 2, 'primary + sidecar launched')
    for (const args of services) {
      assert.ok(
        args.some(a => a.endsWith(`target=${mount.readPath},readonly`)),
        'read sentinel on every service',
      )
      assert.ok(
        args.some(a => a.endsWith(`target=${mount.writeDir}`)),
        'write sentinel on every service',
      )
    }
    assert.equal(runner.fsSentinelFor('run-fsb-compose')?.readSecret, mount.readSecret)
  } finally {
    await runner.stopLabTarget('run-fsb-compose')
  }
})

test('origin mismatch: the descriptor hand-off is refused and nothing attaches', t => {
  const work = scratch(t)
  const mount = mintLabFsSentinel({ baseDir: work })
  const path = join(mount.hostDir, 'handoff.json')
  writeLabFsSentinelDescriptor(path, mount, ORIGIN)
  const env: NodeJS.ProcessEnv = { [LAB_FS_SENTINEL_FILE_ENV]: path }
  const runner = new LabRunner({
    listSqliteFiles: noSqliteSearch,
    docker: async () => '',
    stateDir: join(work, 'state'),
    env: {},
  })
  const origins = ['http://127.0.0.1:41874']
  const scan = acquireScanFsSentinel({ bootLab: false, origins, baseDir: work, env, runner })
  assert.equal(scan.refused, 'origin_mismatch')
  assert.equal(scan.mount, undefined)
  assert.equal(LAB_FS_SENTINEL_FILE_ENV in env, false, 'refused descriptor env is still stripped')
  scan.attach('run-mismatch')
  assert.equal(runner.fsSentinelFor('run-mismatch'), undefined)
  const events: Array<Record<string, unknown>> = []
  emitLabFsSentinelAvailability(
    (_k, _m, detail) => events.push(detail),
    runner.fsSentinelFor('run-mismatch'),
  )
  assert.deepEqual(events, [{ available: false, writeEntriesAtStart: 0 }])
})
