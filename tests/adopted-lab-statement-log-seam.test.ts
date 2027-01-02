/**
 * The command line boots a lab under its own id and the scan adopts it. The scan's proof host must still read the
 * statements the database tap of that lab saw.
 *
 * Real here: `LabRunner`, the tap's own relay script (a child process), its decoder, `runStatementJournalPort` and the
 * proof host. Scripted: the container engine, the app and the database server behind the tap.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { runStatementJournalPort } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { LAB_DB_TAP_SCRIPT } from '../src/server/runtime/lab/lab-db-tap-sidecar.ts'
import { LabRunWireSensors } from '../src/server/runtime/lab/lab-run-wire-sensors.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { claimPort } from './helpers/claimed-port.ts'
import { fromTest, listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'
import { withEnv } from './helpers/with-env.ts'

const optIn = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
after(() => optIn[Symbol.dispose]())

const SCAN = 'scan-a'
const ALICE = { handle: 'alice', tenant: 't-a', role: 'member', token: 'sess-alice-adopted-lab' }

const i32 = (n: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeInt32BE(n)
  return b
}
const pgMessage = (tag: string, body: Buffer): Buffer =>
  Buffer.concat([Buffer.from(tag), i32(body.length + 4), body])
const pgStartup = (): Buffer => {
  const body = Buffer.concat([i32(196_608), Buffer.from('user\0app\0database\0appdb\0\0')])
  return Buffer.concat([i32(body.length + 4), body])
}
const READY = pgMessage('Z', Buffer.from('I'))

/** The client bytes the app writes for one `q`. */
type PgClient = (q: string) => Buffer
const interpolated: PgClient = q =>
  pgMessage('Q', Buffer.from(`SELECT id FROM notes WHERE title = '${q}'\0`))
/** An unnamed `Parse`: the bound value never rides it. */
const bound: PgClient = () =>
  pgMessage('P', Buffer.from('\0SELECT id FROM notes WHERE title = $1\0\0\0'))

/** Log in, send `message`, and close once the database answered it. */
function query(port: number, message: Buffer): Promise<void> {
  return new Promise((resolve, reject) => {
    const steps = [pgStartup(), message]
    const socket = connect(port, '127.0.0.1')
    const next = (): void => {
      const step = steps.shift()
      if (step === undefined) socket.end()
      else socket.write(step)
    }
    socket.on('connect', next).on('data', next).on('error', reject)
    socket.on('close', () => resolve())
  })
}

async function untilListening(port: number): Promise<void> {
  for (;;) {
    const up = await new Promise<boolean>(resolve => {
      const socket = connect(port, '127.0.0.1', () => resolve(true))
      socket.on('error', () => resolve(false)).on('connect', () => socket.destroy())
    })
    if (up) return
    await new Promise(r => setTimeout(r, 20))
  }
}

/** A lab with a tapped Postgres, booted under the command line's own id and adopted by {@link SCAN}. */
async function adoptedLab(t: TestContext) {
  const db = await listenDisposableStream(
    fromTest(t),
    socket => {
      let loggedIn = false
      socket.on('data', () => {
        socket.write(loggedIn ? READY : Buffer.concat([pgMessage('R', i32(0)), READY]))
        loggedIn = true
      })
      socket.on('error', () => socket.destroy())
    },
    { port: 0 },
  )
  const dbPort = db.kind === 'tcp' ? db.port : assert.fail('expected TCP')
  const tapPort = await claimPort(t)
  const engine = bootedLabEngine(t)
  const docker: DockerRunner = async (args, signal, role) => {
    const out = await engine.docker(args, signal, role)
    const script = args.indexOf(LAB_DB_TAP_SCRIPT)
    if (args[0] === 'run' && script >= 0) {
      // Run the tap's own program on loopback ports, its container path mapped back to the host folder.
      const mount = args.find(arg => arg.includes(',target=/kovo-proxy')) ?? ''
      const sensorDir =
        /source=([^,]+)/.exec(mount)?.[1] ?? assert.fail(`no sensor mount: ${mount}`)
      const sock = (args[script + 4] ?? '').replace('/kovo-proxy', sensorDir)
      const argv = [String(tapPort), '127.0.0.1', String(dbPort), sock]
      spawnDisposable(t, process.execPath, ['-e', LAB_DB_TAP_SCRIPT, ...argv], {
        stdio: ['ignore', 'ignore', 'inherit'],
      })
      await untilListening(tapPort)
    }
    // The app is the lab container that dials the tap, here from loopback.
    if (args[0] === 'network' && args.includes('{{json .Containers}}')) {
      const web = engine.containerOf('web')
      return JSON.stringify({ [web.id]: { Name: web.name, IPv4Address: '127.0.0.1/8' } })
    }
    return out
  }

  const dir = mkdtempSync(join(tmpdir(), 'kovo-adopt-'))
  const [repoDir, bootRunId] = [join(dir, 'repo'), randomUUID()]
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), '')
  const services = {
    web: { image: 'node:24-bookworm-slim', command: 'node /app/server.js', expose: ['8080'] },
    db: { image: 'postgres:16', environment: { POSTGRES_PASSWORD: 'pw' } },
  }
  writeFileSync(join(repoDir, 'compose.yml'), JSON.stringify({ services }))
  const runner = new LabRunner({
    docker,
    listSqliteFiles: engine.listSqliteFiles,
    stateDir: join(dir, 'state'),
  })
  t.after(async () => {
    await runner.stopAll()
    await disposeRunScope(bootRunId)
    rmSync(dir, { recursive: true, force: true })
  })
  await runner.startLabTarget({
    ...{ runId: bootRunId, environment: 'local-lab', repoDir },
    labConfig: {
      ...{ enabled: true, healthPath: '/health', internalPort: 8080 },
      dockerComposeFile: 'compose.yml',
    },
  })
  runner.adoptLabTarget(SCAN, labRunIds.of(bootRunId))
  return { runner, bootRunId, tapPort }
}

const journalsOf = (runner: LabRunner, runId: string) => {
  const port = runStatementJournalPort(runner, runId)
  return port.kind === 'bound' ? port.journals() : assert.fail(port.reason)
}

test('a scan reads the statements the database tap of its adopted lab saw', async t => {
  const { runner, bootRunId, tapPort } = await adoptedLab(t)
  const [journal, ...rest] = journalsOf(runner, SCAN)
  assert.ok(journal !== undefined, 'the scan finds the database log of its adopted lab')
  assert.equal(rest.length, 0)
  assert.equal(journal.kind, 'wire_tap')

  const bracket = journal.log.open()
  await query(tapPort, interpolated('hello'))
  const read = await bracket.close(t.signal)
  assert.equal(read.kind, 'complete', JSON.stringify(read))
  assert.deepEqual(
    read.statements.map(s => s.sql),
    ["SELECT id FROM notes WHERE title = 'hello'"],
  )

  assert.deepEqual(journalsOf(runner, 'scan-b'), [], 'a scan that adopted nothing sees nothing')
  // The scan's own stop lets go of the lab and leaves it, and its tap, running.
  await runner.stopLabTarget(SCAN)
  assert.deepEqual(journalsOf(runner, SCAN), [])
  assert.equal(journalsOf(runner, bootRunId).length, 1)
})

test('what is stored per lab cannot be asked with a scan id', () => {
  const sensors = new LabRunWireSensors(async () => undefined)
  // @ts-expect-error a scan id is not a lab id: only the function that knows the adoptions turns one into the other
  assert.deepEqual(sensors.statementLogsFor(SCAN), [])
})

/** One proof of the adopting scan against an app that sends `client(q)` through the tap. */
async function prove(t: TestContext, client: PgClient) {
  const { runner, tapPort } = await adoptedLab(t)
  // The reply never shows what the query did, so only the database log can tell the twins apart.
  const app = await listenDisposable(t, (req, res) => {
    const q = new URL(req.url ?? '/', 'http://localhost').searchParams.get('q') ?? ''
    query(tapPort, client(q)).then(
      () => res.writeHead(200, { 'content-type': 'application/json' }).end('{"items":[]}'),
      () => req.socket.destroy(),
    )
  })
  const statementJournal = runStatementJournalPort(runner, SCAN)
  const { host, counters } = loopbackProveHost(t, app.origin, [ALICE], { statementJournal })
  const out = await host.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: `const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
      for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
        await kovo.control(role, () => kovo.user('alice').fetch('/notes', { query: { q: v } }))`,
  })
  const sent = counters.get('coding_prove.query_diff.statement_probe_sent') ?? 0
  assert.ok(sent >= 1, `the host sent its statement probe: ${JSON.stringify(out)}`)
  return out
}

test('adopted lab: an app that puts the input into the statement is confirmed', async t => {
  const out = await prove(t, interpolated)
  assert.equal(out.confirmed, true, JSON.stringify(out))
})

test('adopted lab: the clean twin that binds the input is refused', async t => {
  const out = await prove(t, bound)
  assert.equal(out.confirmed, false, JSON.stringify(out))
})
