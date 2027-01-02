/**
 * A server image may ship no data mount of its own, or one root owns: a volume mounted there has a `0:0 0755` root, where
 * the server's own user can unpack nothing. A guest then holds the server's `S_0`, and the clone served from it, under
 * `volume-subpath=kovo-clone`, in a directory that user makes itself, so no container needs `CAP_CHOWN`.
 *
 *   (1) `$0`, no engine: how each kind of root is unpacked in the guest, cloned and mounted at the data mount;
 *   (2) the same clone on a real Docker engine (`KOVO_REQUIRE_DOCKER_TESTS=1`: a missing one fails).
 *
 * @landing-docker-images alpine:3.24.0
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import {
  hostForkIo,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type {
  ClonedServerAdapter,
  ClonedServerS0,
  ForkLedger,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import {
  importServers,
  seededRootProbeArgv,
} from '../src/server/runtime/lab/lab-fork-snapshot-pod.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { sha256OfParts } from '../src/server/runtime/lab/lab-s0-universe.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { flagValues } from './helpers/pg-fork-server-engine.ts'
import { kovoOwned } from './helpers/owner-labels.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'

const exec = promisify(execFile)
const USER = '70:70'
const MOUNT = '/srv/db'
const PGDATA = `${MOUNT}/pgdata`
const BASE = 'alpine:3.24.0'

/** A server that adds a row to its own data directory, then stays up. */
const ADAPTER: ClonedServerAdapter = {
  engine: 'postgres',
  packagedSocketDirs: [],
  names: {
    ...{ s0Volume: 'kovo-lab-pgs0-', s0Init: 'kovo-lab-pgs0init-', s0Staging: 'pg-fork-s0-' },
    ...{ s0Role: 'pg-s0', cloneRole: 'fork-pg' },
    ...{ cloneVolume: 'kovo-lab-forkpgdata-', clone: 'kovo-lab-forkpg-' },
  },
  liveOf: live => live,
  inspectEngine: () => assert.fail('the live server is never read'),
  stageS0: () => assert.fail('S_0 is already frozen'),
  serverCommand: ({ dataDirectory }) => ({
    entrypoint: 'sh',
    args: ['-c', `echo clone >> ${dataDirectory}/rows && exec sleep 300`],
  }),
  readinessProbe: (container, { dataDirectory }) => [
    ...['exec', container, 'grep', '-q', 'clone', `${dataDirectory}/rows`],
  ],
  statementJournal: (container, { dataDirectory }) => ({
    ...{ kind: 'postgres', container, dataDirectory, superuserRoles: ['postgres'] },
  }),
}

const frozen = (volume: string, image: string): ClonedServerS0 => ({
  ...{ volume, layout: 'volume_root', digest: sha256OfParts([volume]), adapter: ADAPTER },
  spec: {
    live: {
      ...{ engine: 'postgres', container: 'app-a-db', user: 'app', database: 'app' },
      auth: { kind: 'password_env', password: 'pw' },
    },
    ...{ liveId: 'a'.repeat(64), image, port: 5432, user: USER },
    ...{ dataDirectory: PGDATA, dataMount: MOUNT, socketDirs: [], mounts: [] },
    networks: [{ networkName: 'app-a_default', aliases: ['db'] }],
  },
})

type Transfer = Parameters<typeof importServers>[0]

/** What `importServers` copies for one server whose image seeds `root`, and the server as the guest then holds it. */
async function importedServer(
  s0: ClonedServerS0,
  root: Awaited<ReturnType<Transfer['seededRoot']>>,
) {
  const copies: Parameters<Transfer['volume']>[0][] = []
  const probed: Parameters<Transfer['seededRoot']>[0][] = []
  const transfer: Transfer = {
    volume: async copy => void copies.push(copy),
    seededRoot: async asked => {
      probed.push(asked)
      return root
    },
  }
  const servers = await importServers(transfer, [s0], 'relay:1')
  assert.deepEqual(probed, [{ user: USER, seed: { image: s0.spec.image, dir: MOUNT } }])
  const [server] = servers
  assert.ok(server && servers.length === 1)
  return { copies, server }
}

/** One fork's isolation of `server` on `docker`, reaped when the test ends; every argv the engine was given. */
async function isolated(
  t: TestContext,
  docker: DockerRunner,
  server: ClonedServerS0,
  helperImage: string,
) {
  const calls: string[][] = []
  const recorded: DockerRunner = (argv, signal, role) => {
    calls.push([...argv])
    return docker(argv, signal, role)
  }
  const stateDir = mkdtempSync(join(tmpdir(), 'kdbsub-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const io = hostForkIo({
    docker: recorded,
    exec: {
      run: argv => recorded([...argv]),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    supervisor: new ContainerSupervisor({ docker: recorded, stateDir, ownerPid: process.pid }),
  })
  const runId = `dbsub-${process.pid}`
  const ledger: ForkLedger = { runId, created: [] }
  t.after(() => stopForkIsolation(io, ledger))
  const resolver = { kind: 'engine_internal' } as const
  const { clones } = clonedOrThrow(
    await startForkIsolation(
      io,
      {
        ...{
          runId,
          servers: [server],
          peers: [],
          resolver,
          ...noSiblings('app-a_default'),
          helperImage,
        },
        ...{ readyTimeoutMs: 20_000, signal: t.signal },
      },
      ledger,
    ),
  )
  const [clone] = clones
  assert.ok(clone && clones.length === 1)
  const runs = calls.filter(argv => argv[0] === 'run')
  for (const argv of runs) {
    assert.equal(assertSandboxRuleArgv(argv, 'lab'), 'run')
    assert.deepEqual(flagValues(argv, '--user'), [USER])
    assert.deepEqual(flagValues(argv, '--cap-drop'), ['ALL'])
    assert.equal(argv.includes('--cap-add'), false, 'nothing is ever chowned')
  }
  const [copy, serve] = runs
  assert.ok(copy && serve && runs.length === 2)
  const volume = flagValues(serve, '--mount')[0]?.split(',')[1]
  return { copy, serve, volume, container: clone.container }
}

const answersAll: DockerRunner = async () => ''
const imageOf = (argv: readonly string[]) => argv[argv.indexOf('--') + 1]

test('a server image with a root-owned data mount is unpacked and served under the clone subpath', async t => {
  const { copies, server } = await importedServer(frozen('app-a-s0', 'db-a:1'), 'foreign')
  assert.deepEqual(copies, [
    {
      ...{ volume: 'app-a-s0', user: USER, seed: { image: 'relay:1', dir: '/tmp' } },
      ...{ entry: 'kovo-clone', mountedAt: '/kovo-from/kovo-clone' },
    },
  ])
  const { copy, serve, volume } = await isolated(t, answersAll, server, 'relay:1')
  assert.equal(imageOf(copy), 'relay:1')
  assert.deepEqual(flagValues(copy, '--mount'), [
    'type=volume,source=app-a-s0,volume-subpath=kovo-clone,target=/kovo-baseline,readonly',
    `type=volume,${volume},target=/tmp`,
  ])
  assert.deepEqual(copy.slice(-2), ['/kovo-baseline', '/tmp/kovo-clone'])
  assert.equal(imageOf(serve), 'db-a:1')
  assert.deepEqual(flagValues(serve, '--mount'), [
    `type=volume,${volume},target=${MOUNT},volume-subpath=kovo-clone`,
  ])
})

test('a server image that chowned its data mount keeps its volume root', async t => {
  const { copies, server } = await importedServer(frozen('app-a-s0', 'db-a:1'), 'own')
  assert.deepEqual(copies, [
    {
      ...{ volume: 'app-a-s0', user: USER, seed: { image: 'db-a:1', dir: MOUNT } },
      ...{ entry: '.', mountedAt: '/kovo-from' },
    },
  ])
  const { copy, serve, volume } = await isolated(t, answersAll, server, 'relay:1')
  assert.equal(imageOf(copy), 'db-a:1')
  assert.deepEqual(flagValues(copy, '--mount'), [
    'type=volume,source=app-a-s0,target=/kovo-baseline,readonly',
    `type=volume,${volume},target=${MOUNT}`,
  ])
  assert.deepEqual(copy.slice(-2), ['/kovo-baseline/.', `${MOUNT}/`])
  assert.deepEqual(flagValues(serve, '--mount'), [`type=volume,${volume},target=${MOUNT}`])
})

test('on a real engine, the server owns and writes a data mount its image never made', async t => {
  try {
    await exec('docker', ['image', 'inspect', BASE])
  } catch (err) {
    if (process.env.KOVO_REQUIRE_DOCKER_TESTS === '1') throw err
    return t.skip(`no Docker engine with ${BASE}`)
  }
  const docker: DockerRunner = (argv, signal, role) =>
    runEngineArgv(argv, signal, role ?? 'lab', process.env)
  const seed = { image: BASE, dir: MOUNT }
  assert.equal((await docker(seededRootProbeArgv({ user: USER, seed }))).trim(), 'foreign')

  const s0 = `kovo-dbsub-${process.pid}-${Date.now().toString(36)}`
  t.after(() => exec('docker', ['volume', 'rm', '--force', s0]))
  await exec('docker', ['volume', 'create', ...kovoOwned, s0])
  // As the guest's writer leaves it.
  const unpacked =
    'umask 077; mkdir -p /tmp/kovo-clone/pgdata && echo frozen > /tmp/kovo-clone/pgdata/rows'
  await docker([
    ...['run', '--rm', '--pull=never', '--network', 'none', '--user', USER, '--cap-drop', 'ALL'],
    ...['--security-opt', 'no-new-privileges', '--read-only', '--log-driver', 'none'],
    ...['--mount', `type=volume,source=${s0},target=/tmp`],
    ...['--entrypoint', 'sh', '--', BASE, '-c', unpacked],
  ])
  const server = { ...frozen(s0, BASE), layout: 'clone_subpath' } as const
  const { container } = await isolated(t, docker, server, BASE)
  const owners = ['stat', '-c', '%u:%g %a %n', MOUNT, PGDATA, `${PGDATA}/rows`]
  assert.deepEqual((await docker(['exec', container, ...owners])).trim().split('\n'), [
    `${USER} 700 ${MOUNT}`,
    `${USER} 700 ${PGDATA}`,
    `${USER} 600 ${PGDATA}/rows`,
  ])
  assert.equal(await docker(['exec', container, 'cat', `${PGDATA}/rows`]), 'frozen\nclone\n')
})
