/**
 * Statement journals a proof can read before the live target prepared anything, and what the lab no longer keeps.
 * - A scan finds the tap logs of the lab it adopted (`boot-1` -> `scan-1`).
 * - An attached SQLite prepare uprobe plus a SQLite database found by lab DB discovery hands out the log with zero live
 *   statements; a runtime that merely links SQLite in gets none.
 * - A tap's frames reach its statement log alone: unreadable ones cut the bracket, and none becomes a run event.
 *
 * Real here: `LabRunner`, `LabRunWireSensors`, the tap host and its decoders, the collector, the DB discovery and the
 * engine runner. Stood in: the `kovo-sensor-bpf` daemon, the container engine, and the tee (its framing, by hand).
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'

import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { runStatementJournalPort } from '../src/server/orchestration/run-session.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import { attachLabEbpfSensors } from '../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import { LabRunWireSensors } from '../src/server/runtime/lab/lab-run-wire-sensors.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import type { Run } from '../src/server/store.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'
import { shimListings } from './helpers/sqlite-archives.ts'
import { withEnv } from './helpers/with-env.ts'

const optIn = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
after(() => optIn[Symbol.dispose]())

function scratch(t: Pick<TestContext, 'after'>): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w201-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function untilTrue(t: TestContext, read: () => boolean): Promise<void> {
  const deadline = AbortSignal.any([t.signal, AbortSignal.timeout(10_000)])
  while (!read()) {
    deadline.throwIfAborted()
    await new Promise(resolve => setTimeout(resolve, 2))
  }
}

describe('a scan that adopted a lab', () => {
  it('reads the tap logs of boot-1 as scan-1, and none as another scan', async t => {
    const dir = scratch(t)
    const repoDir = join(dir, 'repo')
    mkdirSync(repoDir)
    writeFileSync(join(repoDir, 'server.js'), '')
    const services = {
      web: { image: 'node:24-bookworm-slim', command: 'node /app/server.js', expose: ['8080'] },
      pg: { image: 'postgres:16', environment: { POSTGRES_PASSWORD: 'pw' } },
      my: { image: 'mysql:8', environment: { MYSQL_ROOT_PASSWORD: 'pw' } },
    }
    writeFileSync(join(repoDir, 'compose.yml'), JSON.stringify({ services }))
    const { docker, listSqliteFiles } = bootedLabEngine(t)
    const runner = new LabRunner({ docker, listSqliteFiles, stateDir: join(dir, 'state') })
    t.after(() => runner.stopAll())
    await runner.startLabTarget({
      ...{ runId: 'boot-1', environment: 'local-lab', repoDir },
      labConfig: {
        ...{ enabled: true, healthPath: '/health', internalPort: 8080 },
        dockerComposeFile: 'compose.yml',
      },
    })
    assert.deepEqual(runner.statementLogsFor('scan-1'), [], 'nothing is adopted yet')
    runner.adoptLabTarget('scan-1', labRunIds.of('boot-1'))
    const logs = runner.statementLogsFor('scan-1')
    assert.deepEqual(logs.map(log => log.engine).sort(), ['mysql', 'postgres'])
    assert.deepEqual(logs, runner.statementLogsFor('boot-1'), 'the very logs the taps feed')
    assert.deepEqual(runner.statementLogsFor('scan-2'), [])
  })
})

/** A `docker` on `PATH` whose container shows the SQLite `files`, for what the product lists through the CLI itself. */
function engineOnPath(t: TestContext, files: readonly string[]): void {
  const bin = scratch(t)
  const program = join(bin, 'docker')
  const missing = `if (argv[0] === 'cp' && ${files.length === 0}) {
  console.error('Error response from daemon: Could not find the file in container app-a')
  process.exit(1)
}`
  const body = `const argv = process.argv.slice(2)\n${missing}\n${shimListings(files)}\nprocess.exit(1)\n`
  writeFileSync(program, `#!${process.execPath}\n${body}`)
  chmodSync(program, 0o755)
  const path = `${bin}:${process.env.PATH ?? ''}`
  const env = withEnv({ PATH: path, DOCKER_HOST: 'unix:///kovo-no-engine.sock' })
  t.after(() => env[Symbol.dispose]())
}

/** A collector over this process (it links SQLite in) as container `app-a`, whose engine describes it by `env`. */
async function collectorOver(t: TestContext, env: readonly string[]) {
  const inspected: string[] = []
  const docker: DockerRunner = async args => {
    if (args.includes('{{.State.Pid}}')) return `${process.pid}\n`
    inspected.push(args.at(-1) ?? '')
    return JSON.stringify(['/app-a', env, '/srv', [], {}, null, 'private'])
  }
  const daemon = await loopbackSensorDaemon(t)
  const attachment = await attachLabEbpfSensors(
    new LabPhysicalSensorJournal(1 << 20, () => 1, processHostOrderClock()),
    {
      ...{ containers: ['app-a'], docker, socketPath: daemon.socketPath, fsSentinelRoots: [] },
      ...{ frameBudgetBytes: 1 << 20, signal: AbortSignal.timeout(10_000) },
    },
  )
  assert.ok(attachment.kind === 'attached', JSON.stringify(attachment))
  const { collector } = attachment
  t.after(() => collector.close())
  const { socket, watchAdd } = await daemon.client
  const attached = (): boolean => {
    const status = collector.status()
    return status.kind === 'streaming' && status.sqliteUprobe.kind === 'attached'
  }
  await untilTrue(t, attached)
  const prepare = (sql: string): void => {
    const text = Buffer.from(sql).toString('base64')
    const own = { cgroupId: watchAdd.cgroupIds[0], sql: text, truncated: false }
    socket.write(sensorFrame({ type: 'sqlite_prepare', ...own }))
  }
  return { collector, inspected, prepare }
}

describe(
  'the SQLite statement log of a target that prepared nothing yet',
  { skip: process.platform !== 'linux' },
  () => {
    it('is there once discovery found a SQLite database, and brackets the first statement', async t => {
      engineOnPath(t, ['/srv/app.db'])
      const { collector, prepare } = await collectorOver(t, [])
      await untilTrue(t, () => collector.sqliteStatementLog() !== null)
      const log = collector.sqliteStatementLog()
      assert.ok(log !== null && !log.inUse, 'no live statement was witnessed')
      // The port a proof asks: a journal here is what keeps its round on the live target.
      const port = runStatementJournalPort(
        {
          statementLogsFor: () => [],
          sqliteStatementLogFor: () => collector.sqliteStatementLog(),
        },
        'run-a',
      )
      assert.deepEqual(port.kind === 'bound' && port.journals(), [{ kind: 'host_sensor', log }])
      const bracket = await log.open(t.signal)
      prepare('SELECT 1')
      const read = await bracket.close(t.signal)
      assert.equal(read.kind, 'complete', JSON.stringify(read))
      assert.deepEqual(
        read.statements.map(s => s.sql),
        ['SELECT 1'],
      )
    })

    it('stays null on a Postgres-only runtime that links SQLite in, until it prepares one', async t => {
      engineOnPath(t, [])
      const url = 'DATABASE_URL=postgres://app@db:5432/app'
      const { collector, inspected, prepare } = await collectorOver(t, [url])
      await untilTrue(t, () => inspected.length > 0)
      for (let asked = 0; asked < 50; asked++) {
        assert.equal(collector.sqliteStatementLog(), null)
        await new Promise(resolve => setTimeout(resolve, 4))
      }
      assert.deepEqual(inspected, ['app-a'], 'an answered discovery is not asked again')
      prepare('SELECT 1')
      await collector.fence(t.signal)
      assert.notEqual(collector.sqliteStatementLog(), null)
    })

    it('stays null while a database a setting names is not there, and asks again', async t => {
      engineOnPath(t, [])
      const { collector, inspected } = await collectorOver(t, ['DATABASE_URL=sqlite:////data/a.db'])
      await untilTrue(t, () => {
        assert.equal(collector.sqliteStatementLog(), null)
        return inspected.length >= 2
      })
    })
  },
)

const RUN = 'run-w201'
const teeFrame = (dir: 0 | 1 | 2, body: Buffer): Buffer => {
  const head = Buffer.from([dir, 0, 0, 0, 0])
  head.writeUInt32BE(body.length, 1)
  return Buffer.concat([head, body])
}
const PREAMBLE = Buffer.from([127, 0, 0, 1, 0, 80])
const END = teeFrame(2, Buffer.alloc(0))

const pg = (tag: string, body: string): Buffer => {
  const head = Buffer.alloc(4)
  head.writeInt32BE(body.length + 4)
  return Buffer.concat([Buffer.from(tag), head, Buffer.from(body)])
}
const PG_STARTUP = pg('', '\0\x03\0\0user\0app\0\0')
const PG_SSL_REQUEST = Buffer.from([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])

const my = (seq: number, body: Buffer): Buffer =>
  Buffer.concat([Buffer.from([body.length & 0xff, body.length >> 8, 0, seq]), body])
const MY_GREETING = my(0, Buffer.from('\x0a8.0.0\0', 'latin1'))
const MY_LOGIN = (() => {
  const fixed = Buffer.alloc(32)
  fixed.writeUInt32LE(0x0200 | 0x8000, 0) // CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION
  return my(1, Buffer.concat([fixed, Buffer.from('app\0\0')]))
})()
const MY_OK = my(2, Buffer.from([0, 0, 0, 2, 0, 0, 0]))

/** A started tap of `kind`; `send` is one client connection whose tee wrote `frames`. */
async function tapped(t: TestContext, kind: 'postgres' | 'mysql', peerRun = RUN) {
  const sensorDir = scratch(t)
  const docker: DockerRunner = async args => {
    if (args[0] === 'network')
      return JSON.stringify({ cid1234: { Name: 'app-a', IPv4Address: '127.0.0.1/8' } })
    return args[0] === 'inspect'
      ? JSON.stringify({ 'dev.kovo.lab': '1', 'dev.kovo.run': peerRun })
      : ''
  }
  const events: { readonly kind: string; readonly detail: unknown }[] = []
  const runId = labRunIds.of(RUN)
  const common = {
    ...{ runId, ownerLabels: { 'dev.kovo.owner-pid': '4242' } },
    ...{ signal: undefined, onContainerNamed: () => undefined },
  }
  const sensors = new LabRunWireSensors(async () => undefined)
  t.after(() => sensors.releaseAll())
  await sensors.arm(docker, {
    ...common,
    ...{ networkName: 'kovo-lab-w201', subnet: '10.220.4.0/28', sensorDir },
    ...{ image: 'node:24-bookworm-slim', user: '10001:10001', portability: ROOTFUL_DOCKER_PLAN },
    emit: (eventKind, _message, detail) => void events.push({ kind: eventKind, detail }),
  })
  const { tap: plan } = sensors.launchPlanFor(runId, { kind, isPrimary: false })
  if (plan.kind !== 'tapped') return assert.fail(plan.reason)
  await sensors.startTap(docker, {
    ...{ ...common, plan, service: 'db', aliases: ['db'], port: 5432 },
    upstreamContainer: 'kovo-lab-db-w201',
  })
  const socketName = readdirSync(sensorDir).find(name => /^t.*\.sock$/.test(name))
  const path = join(sensorDir, socketName ?? assert.fail('the tap listens on no socket'))
  const [log, ...others] = sensors.statementLogsFor(runId)
  assert.ok(log !== undefined && others.length === 0)
  /** What a bracket reads of one connection; the host has taken all of it once it ended its own side. */
  const bracketOf = async (...frames: readonly Buffer[]) => {
    const bracket = log.open()
    await new Promise<void>((resolve, reject) => {
      const socket = connect({ path }, () => socket.end(Buffer.concat([PREAMBLE, ...frames, END])))
      socket.resume().on('error', reject)
      socket.on('close', () => resolve())
    })
    return bracket.close(t.signal)
  }
  return { bracketOf, events }
}

describe('the frames of a database tap', () => {
  const CANARY = 'canary-w201-5d1f7c'
  const SQL = `SELECT a FROM t WHERE b = '${CANARY}'`

  it('Postgres: Query and Parse fill the bracket, and no frame is a run event', async t => {
    const { bracketOf, events } = await tapped(t, 'postgres')
    const parse = pg('P', '\0SELECT a FROM t WHERE b = $1\0\0\0')
    const read = await bracketOf(
      ...[PG_STARTUP, pg('Q', `${SQL}\0`), parse].map(message => teeFrame(0, message)),
    )
    assert.equal(read.kind, 'complete', JSON.stringify(read))
    assert.deepEqual(
      read.statements.map(s => [s.kind, s.sql]),
      [
        ['simple', SQL],
        ['prepare', 'SELECT a FROM t WHERE b = $1'],
      ],
    )
    const tapEvents = events.map(e => e.kind).filter(kind => kind.startsWith('lab.db_tap.'))
    assert.deepEqual(tapEvents, ['lab.db_tap.bound'])
    assert.equal(JSON.stringify(events).includes(CANARY), false)
  })

  it('MySQL: COM_QUERY and COM_STMT_PREPARE fill the bracket, and no frame is a run event', async t => {
    const { bracketOf, events } = await tapped(t, 'mysql')
    const prepared = 'SELECT a FROM t WHERE b = ?'
    const read = await bracketOf(
      teeFrame(1, MY_GREETING),
      teeFrame(0, MY_LOGIN),
      teeFrame(1, MY_OK),
      teeFrame(0, my(0, Buffer.from(`\x03${SQL}`))),
      teeFrame(1, my(1, Buffer.from([0, 0, 0, 2, 0, 0, 0]))),
      teeFrame(0, my(0, Buffer.from(`\x16${prepared}`))),
    )
    assert.equal(read.kind, 'complete', JSON.stringify(read))
    assert.deepEqual(
      read.statements.map(s => [s.kind, s.sql]),
      [
        ['simple', SQL],
        ['prepare', prepared],
      ],
    )
    assert.equal(events.filter(e => e.kind === 'lab.db_tap.witness').length, 0)
  })

  it('a stream the host cannot read cuts the bracket: TLS, a bad frame, a foreign peer', async t => {
    const { bracketOf } = await tapped(t, 'postgres')
    const tls = await bracketOf(teeFrame(0, PG_SSL_REQUEST), teeFrame(1, Buffer.from('S')))
    assert.equal(tls.kind === 'truncated' && tls.cause, 'db_tap_opaque')
    const bad = await bracketOf(teeFrame(0, PG_STARTUP), teeFrame(9 as 0, PG_STARTUP))
    assert.equal(bad.kind === 'truncated' && bad.cause, 'db_tap_decode_failed')
    const query = [PG_STARTUP, pg('Q', `${SQL}\0`)].map(message => teeFrame(0, message))
    const foreign = await (await tapped(t, 'postgres', 'run-other')).bracketOf(...query)
    assert.equal(foreign.kind === 'truncated' && foreign.cause, 'db_tap_peer_unattested')
  })
})

describe('the session static surface', () => {
  it('holds the route IR alone: no SDL list and no lab provisioning', t => {
    const repoDir = scratch(t)
    writeFileSync(join(repoDir, 'app.graphql'), 'type Query { me: ID }\n')
    const { store, events } = realRunStore(after, { runs: ['run-surface'] })
    const surface = buildSessionStaticSurface({
      graph: { signal: t.signal, storage: store } as unknown as LiveRunGraph,
      run: { id: 'run-surface' } as Run,
      ...{ assignmentId: 'asg', repoDir, mountedRepos: [], deadlineMs: Number.POSITIVE_INFINITY },
    })
    assert.deepEqual(surface, { routeIr: [] })
    const built = events('session.static_surface.built')[0]?.detail ?? {}
    assert.equal(built.sdlOperations, 1, 'the SDL is still counted')
    assert.deepEqual(
      Object.keys(built).filter(key => key.startsWith('lab')),
      [],
    )
    assert.deepEqual(events('lab.provisioning.attested_tenants'), [])
  })
})
