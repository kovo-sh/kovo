/**
 * An attached one-container stack over a real SQLite file, forked by the production attach router (no Docker): the
 * `sqlite3` / `base64` / `rm` execs run on host temp paths, forks answer from a real loopback app, and every other
 * container verb is a scripted CLI edge.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import type { RequestListener } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { ContainerSupervisor, readLabRunRecord } from '../../src/server/lab-runner.ts'
import type { ForkSnapshots } from '../../src/server/runtime/lab/lab-fork-snapshot.ts'
import { S0Ledger } from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest, listenDisposable } from './disposable.ts'
import { COLD_DOCKER_ONLY, hostAttachForks } from './fork-db-ports.ts'
import { loopbackApp, withForkIngress } from './fork-ingress-engine.ts'
import { HERMETIC_READS } from './hermetic-db-reads.ts'
import { pgForkEngine } from './pg-fork-server-engine.ts'

const NETWORK = 'app-a_default'
const PRIMARY = { name: 'app-a-web-1', id: 'a'.repeat(64) }
/** An open handle on `file`, closed with the test. */
export function openSqlite(t: TestContext, file: string): DatabaseSync {
  const db = new DatabaseSync(file)
  t.after(() => db.isOpen && db.close())
  return db
}

/** The stack's SQLite file sits on the primary's own rootfs, its rows still in the WAL; `app` answers for it and its forks. */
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
  const execs = { vacuum: 0, base64: 0 }
  const containers = new Set<string>()
  const nameOf = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''
  const ports = { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: String(served.port) }] }
  const inPrimary = (argv: readonly string[]): string => {
    assertSandboxRuleArgv(argv, 'lab')
    const [client, ...rest] = argv.slice(2)
    if (client === 'rm') {
      for (const path of rest.slice(2)) rmSync(path, { force: true })
      return ''
    }
    if (client === 'base64') {
      execs.base64 += 1
      return readFileSync(rest[1]!).toString('base64')
    }
    assert.equal(client, 'sqlite3')
    const [source, sql] = rest.slice(-2) as [string, string]
    execs.vacuum += 1
    const db = new DatabaseSync(source, { readOnly: true })
    db.exec(sql)
    db.close()
    return ''
  }
  const cli: DockerRunner = async argv => {
    const [verb] = argv
    if (verb === 'exec') return inPrimary(argv)
    if (verb === 'run') containers.add(nameOf(argv))
    if (verb === 'container' && argv[1] === 'rm') containers.delete(argv.at(-1) ?? '')
    const answered = engine.answer(argv)
    if (answered !== undefined) return answered
    if (verb === 'ps') return `${PRIMARY.id}\n`
    if (verb === 'inspect' && argv[4]?.startsWith('[{{json .Id}}'))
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
        Mounts: [],
        NetworkSettings: { Ports: ports, Networks: { [NETWORK]: {} } },
      })
    if (verb === 'inspect' && argv[4] === '{{json .NetworkSettings.Networks}}')
      return JSON.stringify({ [NETWORK]: {} })
    return ''
  }
  const ingress = withForkIngress(fromTest(t), cli, loopbackApp(served.port))
  const { docker } = ingress
  const router = hostAttachForks({
    watchForkSensors: async () => async () => undefined,
    s0: new S0Ledger(),
    docker,
    exec: { run: (argv, s) => docker([...argv], s), readSession: HERMETIC_READS },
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
  const staging = join(stateDir, 'attach-sqlite-forks')
  /** Everything of the run that is still there. */
  const leaks = () => ({
    containers: [...containers],
    volumes: engine.volumes.filter(name => !engine.removedVolumes.includes(name)),
    networks: [
      ...engine.networks.filter(name => !engine.removedNetworks.includes(name)),
      ...ingress.holders,
    ],
    staged: existsSync(staging) ? readdirSync(staging) : [],
    besideLive: readdirSync(dir).filter(name => !name.startsWith('app.db')),
    record: readLabRunRecord(stateDir, runId),
  })
  const origin = `http://127.0.0.1:${served.port}`
  const port = router.portFor(runId, origin)
  return { router, origin, port, live, execs, staging, leaks }
}

/** {@link attachedSqliteLab}'s `leaks()` once a run is disposed. */
export const NOTHING = {
  ...{ containers: [], volumes: [], networks: [], staged: [], besideLive: [] },
  record: null,
}
