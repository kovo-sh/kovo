/**
 * An attached one-container stack over a real SQLite file, forked by the production attach router (no Docker): its data
 * volume and every copy of it are host directories (`host-volumes.ts`), forks answer from a real loopback app, and every
 * other container verb is a scripted CLI edge.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import type { RequestListener } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../../src/server/lab-runner.ts'
import type { ForkSnapshots } from '../../src/server/runtime/lab/lab-fork-snapshot.ts'
import { S0Ledger } from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest, listenDisposable } from './disposable.ts'
import { COLD_DOCKER_ONLY, hostAttachForks } from './fork-db-ports.ts'
import { loopbackApp, withForkIngress } from './fork-ingress-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './hermetic-db-reads.ts'
import { hostVolumes } from './host-volumes.ts'
import { pgForkEngine } from './pg-fork-server-engine.ts'
import { readLabRunRecord } from './lab-run-record.ts'
import { unwatchedForks } from './fork-sensor-watch.ts'

const NETWORK = 'app-a_default'
const VOLUME = 'app-a_data'
const PRIMARY = { name: 'app-a-web-1', id: 'a'.repeat(64) }
/** An open handle on `file`, closed with the test. */
export function openSqlite(t: TestContext, file: string): DatabaseSync {
  const db = new DatabaseSync(file)
  t.after(() => db.isOpen && db.close())
  return db
}

/** The stack's SQLite file sits on the primary's data volume, its rows still in the WAL; `app` answers for it and its forks. */
export async function attachedSqliteLab(
  t: TestContext,
  runId: string,
  app: RequestListener = (_req, res) => void res.end('ok'),
  snapshots: ForkSnapshots = COLD_DOCKER_ONLY,
  /** `database_free`: discovery finds no database and the app names none. */
  stack: 'sqlite' | 'database_free' = 'sqlite',
) {
  const dir = mkdtempSync(join(tmpdir(), 'kffr-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const stateDir = mkdtempSync(join(tmpdir(), 'kffrs-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const file = join(dir, 'app.db')
  const live = openSqlite(t, file)
  live.exec(
    'PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;' +
      'CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, body TEXT);' +
      "INSERT INTO notes (owner, body) VALUES ('tenant-a', 'a1'), ('tenant-b', 'b1');",
  )
  const served = await listenDisposable(t, app)
  const engine = pgForkEngine({ network: NETWORK, servers: [] })
  const volumes = hostVolumes(t, stateDir, { [VOLUME]: dir })
  let pauses = 0
  const containers = new Map<string, readonly string[]>()
  const nameOf = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''
  const ports = { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: String(served.port) }] }
  const cli: DockerRunner = async argv => {
    const [verb] = argv
    assertSandboxRuleArgv(argv, 'lab')
    if (verb === 'run' && !argv.includes('--rm')) containers.set(nameOf(argv), [...argv])
    if (verb === 'container' && argv[1] === 'rm') containers.delete(argv.at(-1) ?? '')
    const answered = volumes.answer(argv) ?? engine.answer(argv)
    if (answered !== undefined) return answered
    if (verb === 'ps') return `${PRIMARY.id}\n`
    if (verb === 'inspect' && argv[4]?.startsWith('[{{json .ID}}'))
      return JSON.stringify([PRIMARY.id, ports, { 'com.docker.compose.project': 'app-a' }])
    if (verb === 'inspect' && argv[4] === '{{json .}}')
      return JSON.stringify({
        ...{ Id: PRIMARY.id, Name: `/${PRIMARY.name}`, Image: `sha256:${'c'.repeat(64)}` },
        Config: {
          ...{
            Env: stack === 'sqlite' ? [`DATABASE_URL=file:${file}`] : [],
            Cmd: ['node', 'server.js'],
          },
          User: '1000:1000',
        },
        Mounts:
          stack === 'sqlite' ? [{ Type: 'volume', Name: VOLUME, Destination: dir, RW: true }] : [],
        NetworkSettings: { Ports: ports, Networks: { [NETWORK]: {} } },
      })
    if (verb === 'inspect' && argv[4] === '{{json .NetworkSettings.Networks}}')
      return JSON.stringify({ [NETWORK]: {} })
    return ''
  }
  const ingress = withForkIngress(fromTest(t), cli, loopbackApp(served.port))
  const docker: DockerRunner = (argv, s, role) => {
    if (argv[0] === 'pause') pauses += 1
    return ingress.docker(argv, s, role)
  }
  const router = hostAttachForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker,
    exec: {
      run: (argv, s) => docker([...argv], s),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    discover: async () => ({
      kind: 'discovered',
      conns: stack === 'sqlite' ? [{ engine: 'sqlite', container: PRIMARY.id, file }] : [],
    }),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    healthTimeoutMs: 3_000,
    fsSentinelFor: () => undefined,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
    snapshots,
  })
  t.after(() => router.disposeAll())
  /** Everything of the run that is still there. */
  const leaks = () => ({
    containers: [...containers.keys()],
    volumes: engine.volumes.filter(name => !engine.removedVolumes.includes(name)),
    networks: [
      ...engine.networks.filter(name => !engine.removedNetworks.includes(name)),
      ...ingress.holders,
    ],
    stored: volumes.left(),
    besideLive: readdirSync(dir).filter(name => !name.startsWith('app.db')),
    record: readLabRunRecord(stateDir, runId),
  })
  const origin = `http://127.0.0.1:${served.port}`
  const port = router.portFor(runId, origin)
  /** The copy of the live file that the app of a fork opens. */
  const fileOf = (container: string): string =>
    volumes.pathIn(containers.get(container) ?? assert.fail(`${container} does not run`), file)
  /** How often the live stack was paused, and its volume copied. */
  const reads = () => ({ pauses, copies: volumes.copied.filter(from => from === VOLUME).length })
  return { router, origin, port, live, reads, fileOf, leaks }
}

/** {@link attachedSqliteLab}'s `leaks()` once a run is disposed. */
export const NOTHING = {
  ...{ containers: [], volumes: [], networks: [], stored: [], besideLive: [] },
  record: null,
}
