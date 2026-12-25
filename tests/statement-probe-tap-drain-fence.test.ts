/**
 * The statement probe's `wire_tap` bracket closes only after the tap's drain fence: the real `kovo-db-tap` tee script
 * (a separate process) over TCP loopback, the real host decoder and a real `LabTapStatementLog`. The client closes
 * the bracket the instant the DB reply lands (the probe's HTTP response would land no earlier), so without the fence
 * the statement still in flight on the host AF_UNIX stream is lost while the bracket reads `complete`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import type { TestContext } from 'node:test'
import { LAB_DB_TAP_SCRIPT, startLabDbTap } from '../src/server/runtime/lab/lab-db-tap-sidecar.ts'
import type { LabDbTap } from '../src/server/runtime/lab/lab-db-tap-sidecar.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { LabTapStatementLog } from '../src/server/runtime/lab/lab-tap-statement-log.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest, spawnDisposable } from './helpers/disposable.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-drain-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const RUN_ID = 'run-drain-fence'
const USER = `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`
const ROUNDS = 25

const cstr = (s: string): Buffer => Buffer.from(`${s}\0`)
function pgMessage(tag: string, body: Buffer): Buffer {
  const head = Buffer.alloc(5)
  head.write(tag, 0, 'latin1')
  head.writeInt32BE(4 + body.length, 1)
  return Buffer.concat([head, body])
}
function pgStartup(): Buffer {
  const body = Buffer.from('user\0app\0database\0appdb\0\0')
  const head = Buffer.alloc(8)
  head.writeInt32BE(8 + body.length)
  head.writeInt32BE(196_608, 4)
  return Buffer.concat([head, body])
}

async function freePort(t: TestContext): Promise<number> {
  const probe = await listenDisposableStream(fromTest(t), s => s.destroy(), { port: 0 })
  await probe.close()
  return probe.kind === 'tcp' ? probe.port : assert.fail('expected a TCP listener')
}

async function waitForPort(port: number): Promise<void> {
  for (;;) {
    const ok = await new Promise<boolean>(resolve => {
      const s = connect(port, '127.0.0.1', () => (s.destroy(), resolve(true)))
      s.on('error', () => resolve(false))
    })
    if (ok) return
    await new Promise(r => setTimeout(r, 20))
  }
}

/** The real tee + host tap in front of a stand-in Postgres that answers every chunk with `ReadyForQuery`. */
async function tappedPostgres(
  t: TestContext,
  attestDelayMs = 0,
): Promise<{ port: number; tap: LabDbTap; log: LabTapStatementLog }> {
  const upstream = await listenDisposableStream(
    fromTest(t),
    (socket: Socket) => {
      // One `ReadyForQuery` per whole message (the untagged startup first), never per TCP chunk.
      let buf = Buffer.alloc(0)
      let started = false
      socket.on('data', (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk])
        for (;;) {
          const at = started ? 1 : 0
          if (buf.length < at + 4) return
          const size = at + buf.readInt32BE(at)
          if (buf.length < size) return
          buf = buf.subarray(size)
          started = true
          socket.write(pgMessage('Z', Buffer.from('I')))
        }
      })
      socket.on('error', () => socket.destroy())
    },
    { port: 0 },
  )
  const upstreamPort = upstream.kind === 'tcp' ? upstream.port : assert.fail('expected TCP')
  const sensorDir = mkdtempSync(join(scratch, 's-'))
  const listenPort = await freePort(t)
  const docker: DockerRunner = async (args, _signal, role) => {
    assertSandboxRuleArgv(args, role ?? 'lab')
    if (args[0] === 'run') {
      const at = args.indexOf(LAB_DB_TAP_SCRIPT)
      const sock = (args[at + 4] ?? '').replace('/kovo-proxy', sensorDir)
      spawnDisposable(
        t,
        process.execPath,
        ['-e', LAB_DB_TAP_SCRIPT, String(listenPort), '127.0.0.1', String(upstreamPort), sock],
        { stdio: ['ignore', 'ignore', 'inherit'] },
      )
      await waitForPort(listenPort)
      return ''
    }
    if (args[0] === 'network' && args[1] === 'inspect')
      return JSON.stringify({ cid1234: { Name: 'kovo-lab-app-1', IPv4Address: '127.0.0.1/8' } })
    if (args[0] === 'inspect') {
      await new Promise(r => setTimeout(r, attestDelayMs))
      return JSON.stringify({ 'dev.kovo.lab': '1', 'dev.kovo.run': RUN_ID })
    }
    return ''
  }
  let log: LabTapStatementLog | null = null
  const tap = await startLabDbTap(docker, {
    portability: ROOTFUL_DOCKER_PLAN,
    runId: RUN_ID,
    networkName: 'kovo-lab-drain',
    service: 'db',
    aliases: ['db'],
    protocol: 'postgres',
    port: listenPort,
    upstreamContainer: 'kovo-lab-db-drain',
    sensorDir,
    image: 'node:24-bookworm-slim',
    user: USER,
    ownerLabels: { 'dev.kovo.owner-pid': '4242' },
    signal: undefined,
    onContainerNamed: () => undefined,
    emit: () => undefined,
    onObservation: observation => log?.observe(observation),
  })
  t.after(() => tap.close())
  log = new LabTapStatementLog('postgres', signal => tap.drained(signal))
  return { port: listenPort, tap, log }
}

/** Send `steps` one by one, each after the DB's reply to the previous one; resolve on the last reply. */
function exchange(socket: Socket, steps: readonly Buffer[]): Promise<void> {
  return new Promise((resolve, reject) => {
    let i = 0
    const onData = (): void => {
      const step = steps[i++]
      if (step === undefined) {
        socket.off('data', onData).off('error', reject)
        return resolve()
      }
      socket.write(step)
    }
    socket.on('data', onData).on('error', reject)
    onData()
  })
}

test('a tap bracket closed the instant the DB reply lands still holds the statement the request caused', async t => {
  const { port, log } = await tappedPostgres(t)
  const socket = connect(port, '127.0.0.1')
  t.after(() => socket.destroy())
  await new Promise<void>(resolve => socket.once('connect', resolve))
  // Warm the connection (peer attestation) outside the bracket, like a pooled app connection.
  await exchange(socket, [pgStartup()])
  for (let round = 0; round < ROUNDS; round += 1) {
    // Large enough to span many host stream reads: its tail can still be in flight when the reply lands.
    const sql = `SELECT ${round} -- ${'x'.repeat(256 * 1024)}`
    const bracket = log.open()
    await exchange(socket, [pgMessage('Q', cstr(sql))])
    const read = await bracket.close(new AbortController().signal)
    assert.equal(read.kind, 'complete', `round ${round}: ${JSON.stringify(read)}`)
    assert.deepEqual(
      read.statements.map(s => s.sql.length),
      [sql.length],
      `round ${round}: the statement on the host stream is decoded before the bracket seals`,
    )
  }
})

test('a statement on a connection whose peer is still being attested is waited for, never dropped', async t => {
  // The DB answers before the host has attested the new connection's peer, so its frames still wait on the host.
  const { port, log } = await tappedPostgres(t, 150)
  const bracket = log.open()
  const socket = connect(port, '127.0.0.1')
  t.after(() => socket.destroy())
  await new Promise<void>(resolve => socket.once('connect', resolve))
  await exchange(socket, [pgStartup(), pgMessage('Q', cstr('SELECT 42'))])
  const read = await bracket.close(new AbortController().signal)
  assert.equal(read.kind, 'complete')
  assert.deepEqual(
    read.statements.map(s => s.sql),
    ['SELECT 42'],
  )
})

test('an aborted drain fence fails the bracket closed (`truncated`), never `complete`', async t => {
  const { log } = await tappedPostgres(t)
  const bracket = log.open()
  const read = await bracket.close(AbortSignal.abort())
  assert.deepEqual(read, {
    kind: 'truncated',
    statements: [],
    cursor: 0,
    cause: 'db_tap_drain_aborted',
  })
})
