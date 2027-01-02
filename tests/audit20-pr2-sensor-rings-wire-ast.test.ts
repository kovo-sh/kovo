/**
 * AUDIT20 PR 2: per-kind sensor ring isolation, and the SQL commands the production `LabRunWireSensors` -> `kovo-db-tap`
 * path hands the run's statement log. Only the container engine is stood in: it runs the real tee script as a local child
 * process between a TCP client and a TCP upstream.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { signSensorFactEnvelope } from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { LAB_DB_TAP_SCRIPT } from '../src/server/runtime/lab/lab-db-tap-sidecar.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type { LabRunId } from '../src/server/runtime/lab/lab-run-id.ts'
import { LabRunWireSensors } from '../src/server/runtime/lab/lab-run-wire-sensors.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { claimPort } from './helpers/claimed-port.ts'
import { fromTest, spawnDisposable } from './helpers/disposable.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const KEY = 'audit20-host-signing-key'
const newJournal = (budget = 1 << 20): LabPhysicalSensorJournal =>
  new LabPhysicalSensorJournal(budget, Date.now, processHostOrderClock())
const text = (value: string) => ({ kind: 'bytes', bytes: Buffer.from(value) }) as const

const mail = (journal: LabPhysicalSensorJournal, mailSeq: number) =>
  journal.record(
    {
      kind: 'smtp_delivery',
      peer: { kind: 'unix_socket_relay' },
      mailSeq,
      mailFrom: 'a@app.test',
      rcptTo: ['b@app.test'],
    },
    text(`mail ${mailSeq}`),
  )

const dbCommand = (journal: LabPhysicalSensorJournal, sql: string) =>
  journal.record(
    {
      kind: 'db_wire_ast',
      peer: { kind: 'host_observer' },
      requestCorrelationId: 'tap#1',
      rawCommandCanaryDigests: [],
      normalizedAstSkeletonHash: '0'.repeat(64),
      boundParamCount: 0,
    },
    text(sql),
  )

test('a flood of one sensor kind evicts only its own ring and truncates only its own status', () => {
  const journal = newJournal(2_000)
  const secret = journal.watchSecret('s'.repeat(32))
  const first = mail(journal, 1)
  for (let i = 0; i < 200; i++)
    dbCommand(journal, `SELECT ${i}`)
  const last = mail(journal, 2)
  assert.ok(journal.telemetry().evictedEntries > 0, 'the flood overflowed its ring')
  assert.deepEqual(journal.envelopeFor('smtp_delivery').records, [first, last])
  assert.equal(journal.status('smtp_delivery'), 'complete')
  assert.equal(journal.status('db_wire_ast'), 'truncated')
  assert.equal(journal.silenceControl('smtp_delivery', secret).kind, 'silent')
  assert.equal(journal.silenceControl('db_wire_ast', secret).kind, 'inconclusive')
  // Each kind's envelope carries only its own status: the flooded ring fails closed, the mail ring stays complete.
  assert.equal(journal.envelopeFor('db_wire_ast').status, 'truncated')
  assert.equal(journal.envelopeFor('smtp_delivery').status, 'complete')
  const log = new HostFactLog({ signingKey: KEY, orderClock: processHostOrderClock() })
  assert.equal(
    log.admitSensorEnvelope(signSensorFactEnvelope(journal.envelopeFor('smtp_delivery'), KEY)).kind,
    'admitted',
  )
  assert.equal(
    log.admitSensorEnvelope(signSensorFactEnvelope(journal.envelopeFor('db_wire_ast'), KEY)).kind,
    'admitted',
  )
})

test('a sensor gap truncates only the kinds that sensor feeds', () => {
  const journal = newJournal()
  journal.recordSensorGap(3, ['vfs_access'])
  assert.equal(journal.status('vfs_access'), 'truncated')
  assert.equal(journal.status('webhook_delivery'), 'complete')
  assert.equal(journal.envelopeFor('host_exec_observer').status, 'complete')
})

const cstr = (value: string): Buffer => Buffer.from(`${value}\0`)
const i16 = (n: number): Buffer => Buffer.from([n >> 8, n & 0xff])
const i32 = (n: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeInt32BE(n)
  return b
}
const pgMessage = (tag: string, body: Buffer): Buffer =>
  Buffer.concat([Buffer.from(tag), i32(body.length + 4), body])
const pgStartup = (): Buffer => {
  const body = Buffer.concat([i32(196_608), cstr('user'), cstr('app'), Buffer.from([0])])
  return Buffer.concat([i32(body.length + 4), body])
}

/** Send each step after the upstream answered the previous one, then end the connection. */
function talk(port: number, steps: readonly Buffer[]): Promise<void> {
  return new Promise((resolve, reject) => {
    const socket = connect(port, '127.0.0.1')
    let i = 0
    const next = (): void => {
      const step = steps[i++]
      if (step === undefined) socket.end()
      else socket.write(step)
    }
    socket.on('connect', next)
    socket.on('data', next)
    socket.on('close', () => resolve())
    socket.on('error', reject)
  })
}

test('a tapped lab run brackets its SQL commands and reports none of them as a run event', async t => {
  const sensorDir = mkdtempSync(join(tmpdir(), 'kovo-a20-'))
  t.after(() => rmSync(sensorDir, { recursive: true, force: true }))
  const upstream = await listenDisposableStream(
    fromTest(t),
    socket => {
      socket.on('data', () => socket.write(pgMessage('Z', Buffer.from('I'))))
      socket.on('error', () => socket.destroy())
    },
    { port: 0 },
  )
  const upstreamPort = upstream.kind === 'tcp' ? upstream.port : assert.fail('expected TCP')
  const tapPort = await claimPort(t)
  const docker: DockerRunner = async args => {
    const script = args.indexOf(LAB_DB_TAP_SCRIPT)
    if (args[0] === 'run' && script >= 0) {
      const sock = (args[script + 4] ?? '').replace('/kovo-proxy', sensorDir)
      const argv = [String(tapPort), '127.0.0.1', String(upstreamPort), sock]
      spawnDisposable(t, process.execPath, ['-e', LAB_DB_TAP_SCRIPT, ...argv], {
        stdio: ['ignore', 'ignore', 'inherit'],
      })
      await untilListening(tapPort)
    }
    if (args[0] === 'network')
      return JSON.stringify({ cid1234: { Name: 'app-a', IPv4Address: '127.0.0.1/8' } })
    if (args[0] === 'inspect')
      return JSON.stringify({ 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-a20' })
    return ''
  }
  const lab = 'run-a20' as LabRunId
  const sensors = new LabRunWireSensors(async () => undefined)
  t.after(() => sensors.releaseAll())
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  const common = {
    runId: lab,
    ownerLabels: { 'dev.kovo.owner-pid': '4242' },
    signal: undefined,
    onContainerNamed: () => undefined,
  }
  await sensors.arm(docker, {
    portability: ROOTFUL_DOCKER_PLAN,
    ...common,
    networkName: 'kovo-lab-a20',
    subnet: '10.220.4.0/28',
    sensorDir,
    image: 'node:24-bookworm-slim',
    user: '10001:10001',
    emit: (kind, _message, detail) => void events.push({ kind, detail }),
  })
  const { tap } = sensors.launchPlanFor(lab, { kind: 'postgres', isPrimary: false })
  if (tap.kind !== 'tapped') return assert.fail(tap.reason)
  await sensors.startTap(docker, {
    ...common,
    plan: tap,
    service: 'db',
    aliases: ['db'],
    port: tapPort,
    upstreamContainer: 'kovo-lab-db-a20',
  })

  const canary = 'canary-a20-5d1f7c'
  const raw = `SELECT a FROM t WHERE b = '${canary}'`
  const bind = Buffer.concat([
    ...[cstr(''), cstr(''), i16(0), i16(1), i32(canary.length), Buffer.from(canary), i16(0)],
  ])
  const [log, ...rest] = sensors.statementLogsFor(lab)
  assert.ok(log !== undefined && rest.length === 0)
  const bracket = log.open()
  await talk(tapPort, [
    pgStartup(),
    pgMessage('Q', cstr(raw)),
    pgMessage('P', Buffer.concat([cstr(''), cstr('SELECT a FROM t WHERE b = $1'), i16(0)])),
    pgMessage('B', bind),
    pgMessage('X', Buffer.alloc(0)),
  ])
  const read = await bracket.close(t.signal)
  assert.equal(read.kind, 'complete', JSON.stringify(read))
  assert.deepEqual(
    read.statements.map(s => [s.kind, s.sql]),
    [
      ['simple', raw],
      ['prepare', 'SELECT a FROM t WHERE b = $1'],
    ],
    'a bound value is not in the statement',
  )
  assert.equal(new Set(read.statements.map(s => s.session)).size, 1, 'one client connection')
  assert.equal(JSON.stringify(events).includes(canary), false)
  assert.deepEqual(
    events.map(e => e.kind).filter(kind => kind.startsWith('lab.db_tap.')),
    ['lab.db_tap.bound'],
  )

  await talk(tapPort, [pgStartup(), pgMessage('Q', cstr('SELECT 2'))])
  const later = await log.open().close(t.signal)
  assert.ok(later.kind === 'complete' && later.statements.length === 0, 'none kept unbracketed')
})

async function untilListening(port: number): Promise<void> {
  for (;;) {
    const up = await new Promise<boolean>(resolve => {
      const socket = connect(port, '127.0.0.1', () => {
        socket.destroy()
        resolve(true)
      })
      socket.on('error', () => resolve(false))
    })
    if (up) return
    await new Promise(r => setTimeout(r, 20))
  }
}
