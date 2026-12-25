/**
 * AUDIT20 PR 2: per-kind sensor ring isolation, and live `db_wire_ast` facts recorded by the production
 * `LabRunWireSensors` -> `kovo-db-tap` path on the ONE process host order clock. Only the container engine is stood in:
 * it runs the real tee script as a local child process between a TCP client and a TCP upstream.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  readSensorFactEnvelope,
  signSensorFactEnvelope,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { LAB_DB_TAP_SCRIPT } from '../src/server/runtime/lab/lab-db-tap-sidecar.ts'
import { recordDbWireAst } from '../src/server/runtime/lab/lab-db-wire-ast.ts'
import type { DbWireEvent } from '../src/server/runtime/lab/lab-db-wire-codecs.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { LabRunWireSensors } from '../src/server/runtime/lab/lab-run-wire-sensors.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { fromTest, spawnDisposable } from './helpers/disposable.ts'

const KEY = 'audit20-host-signing-key'
const PEER = { kind: 'attested', containerId: 'cid1', containerName: 'app-a' } as const
const sha = (text: string): string => createHash('sha256').update(text).digest('hex')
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

const observe = (journal: LabPhysicalSensorJournal, event: DbWireEvent): void =>
  recordDbWireAst(journal, { event, connectionId: 'tap#1', peer: PEER })

/** The one fact a single command journals. */
function factOf(protocol: 'postgres' | 'mysql', sql: string) {
  const journal = newJournal()
  observe(
    journal,
    protocol === 'postgres'
      ? { protocol, message: 'query', sql }
      : { protocol, command: 'query', sql },
  )
  const [fact, ...rest] = journal.envelopeFor('db_wire_ast').records
  assert.ok(fact !== undefined && rest.length === 0)
  return fact
}

test('a flood of one sensor kind evicts only its own ring and truncates only its own status', () => {
  const journal = newJournal(2_000)
  const secret = journal.watchSecret('s'.repeat(32))
  const first = mail(journal, 1)
  for (let i = 0; i < 200; i++)
    observe(journal, { protocol: 'postgres', message: 'query', sql: `SELECT ${i}` })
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

test('the skeleton ignores values and moves with structure', () => {
  const same = (protocol: 'postgres' | 'mysql', a: string, b: string): void =>
    assert.equal(
      factOf(protocol, a).normalizedAstSkeletonHash,
      factOf(protocol, b).normalizedAstSkeletonHash,
      `${a} ~ ${b}`,
    )
  const differ = (protocol: 'postgres' | 'mysql', a: string, b: string): void =>
    assert.notEqual(
      factOf(protocol, a).normalizedAstSkeletonHash,
      factOf(protocol, b).normalizedAstSkeletonHash,
      `${a} !~ ${b}`,
    )
  same('postgres', "SELECT a FROM t WHERE b = 'x'", "select a\nFROM t where b='it''s -- ok'")
  same('postgres', "SELECT a FROM t WHERE b = 'x'", "SELECT a FROM t WHERE b =  E'it\\'s'")
  same('postgres', "SELECT $q$x' OR 1=1$q$", "SELECT 'y'")
  same('postgres', 'SELECT 5 /* a /* b */ c */', 'SELECT -1.5e-3')
  same('postgres', 'SELECT a FROM t ORDER BY "a"', 'SELECT a FROM t ORDER BY "b"" , (1)"')
  same('mysql', 'SELECT a FROM t WHERE b IN (1)', "SELECT a FROM t WHERE b IN ('x', 2,-3) # tail")
  same('mysql', 'INSERT INTO t VALUES (1)', 'INSERT INTO t VALUES (1),(2),(3)')
  differ('postgres', "SELECT a FROM t WHERE b = 'x'", "SELECT a FROM t WHERE b = 'x' OR 1=1")
  differ('postgres', 'SELECT a FROM t WHERE b = 1', 'SELECT a FROM t WHERE b = 1or 1=1')
  differ('postgres', 'SELECT 5', 'SELECT 5-5')
  differ('mysql', 'SELECT 1', 'SELECT 1 /*!50000 UNION SELECT 2 */')
  assert.equal(factOf('postgres', 'SELECT $1, $2, $1').boundParamCount, 2)
  assert.equal(factOf('mysql', 'SELECT ?, ?').boundParamCount, 2)
})

test('a command with no one certain reading is unread, and NoSQL commands yield no fact', () => {
  // `\'` ends the string or not depending on a server setting the wire never shows.
  for (const sql of ["SELECT 'a\\' OR 1=1 -- '", "SELECT 'open", 'SELECT 1 /* open', 'SELECT �'])
    assert.deepEqual(factOf('postgres', sql).content, { kind: 'unread', reason: 'read_failed' })
  assert.equal(factOf('mysql', "SELECT 'a\\' OR 1=1 -- '").content.kind, 'unread')

  const journal = newJournal()
  observe(journal, { protocol: 'postgres', kind: 'opaque', reason: 'tls_upgrade' })
  recordDbWireAst(journal, {
    event: { protocol: 'postgres', message: 'query', sql: 'SELECT 1' },
    connectionId: 'tap#2',
    peer: { kind: 'rejected', reason: 'peer_foreign_run', detail: 'app-b' },
  })
  observe(journal, { protocol: 'redis', args: ['GET', 'k'] })
  assert.deepEqual(
    journal.envelopeFor('db_wire_ast').records.map(r => r.content.kind),
    ['unread', 'unread'],
  )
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

async function untilTrue(read: () => boolean): Promise<void> {
  while (!read()) await new Promise(r => setTimeout(r, 10))
}

async function freePort(t: TestContext): Promise<number> {
  const probe = await listenDisposableStream(fromTest(t), s => s.destroy(), { port: 0 })
  await probe.close()
  return probe.kind === 'tcp' ? probe.port : assert.fail('expected a TCP listener')
}

test('a tapped lab run records live db_wire_ast facts on the process host order clock', async t => {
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
  const tapPort = await freePort(t)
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
  const sensors = new LabRunWireSensors(async () => undefined)
  t.after(() => sensors.releaseAll())
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  const common = {
    runId: 'run-a20',
    ownerLabels: { 'dev.kovo.owner-pid': '4242' },
    signal: undefined,
    onContainerNamed: () => undefined,
  }
  await sensors.arm(docker, {
    ...common,
    networkName: 'kovo-lab-a20',
    subnet: '10.220.4.0/28',
    sensorDir,
    image: 'node:24-bookworm-slim',
    user: '10001:10001',
    emit: (kind, _message, detail) => void events.push({ kind, detail }),
  })
  const { tap } = sensors.launchPlanFor('run-a20', { kind: 'postgres', isPrimary: false })
  if (tap.kind !== 'tapped') return assert.fail(tap.reason)
  await sensors.startTap(docker, {
    ...common,
    plan: tap,
    service: 'db',
    aliases: ['db'],
    port: tapPort,
    upstreamContainer: 'kovo-lab-db-a20',
  })

  const clock = processHostOrderClock()
  const journal = newJournal()
  const canary = 'canary-a20-5d1f7c'
  const digest = journal.watchSecret(canary)
  const detach = sensors.attachDbWireJournal('run-a20', journal)
  const raw = `SELECT a FROM t WHERE b = '${canary}'`
  const bind = Buffer.concat([
    ...[cstr(''), cstr(''), i16(0), i16(1), i32(canary.length), Buffer.from(canary), i16(0)],
  ])
  const before = BigInt(clock.stamp().monotonicNs)
  await talk(tapPort, [
    pgStartup(),
    pgMessage('Q', cstr(raw)),
    pgMessage('P', Buffer.concat([cstr(''), cstr('SELECT a FROM t WHERE b = $1'), i16(0)])),
    pgMessage('B', bind),
    pgMessage('X', Buffer.alloc(0)),
  ])
  await untilTrue(() => journal.envelopeFor('db_wire_ast').records.length >= 2)
  const after = BigInt(clock.stamp().monotonicNs)

  const facts = journal.envelopeFor('db_wire_ast').records
  assert.equal(facts.length, 2)
  const [query, parse] = facts
  assert.ok(query !== undefined && parse !== undefined)
  assert.deepEqual(query.content, { kind: 'digest', sha256: sha(raw), bytes: raw.length })
  assert.deepEqual(query.rawCommandCanaryDigests, [digest])
  assert.deepEqual(parse.rawCommandCanaryDigests, [], 'a bound value is not in the raw command')
  assert.deepEqual([query.boundParamCount, parse.boundParamCount], [0, 1])
  assert.equal(query.requestCorrelationId, parse.requestCorrelationId, 'one client connection')
  assert.notEqual(query.normalizedAstSkeletonHash, parse.normalizedAstSkeletonHash)
  let previous = before
  for (const fact of facts) {
    assert.equal(fact.orderEpochId, clock.orderEpochId)
    assert.ok(BigInt(fact.monotonicNs) > previous)
    previous = BigInt(fact.monotonicNs)
  }
  assert.ok(after > previous)
  const witnesses = events.filter(e => e.kind === 'lab.db_tap.witness')
  assert.ok(witnesses.length >= 4)
  assert.ok(witnesses.every(w => w.detail.orderEpochId === clock.orderEpochId))

  const signed = signSensorFactEnvelope(journal.envelopeFor('db_wire_ast'), KEY)
  assert.equal(JSON.stringify(signed).includes(canary), false)
  const trust = { kind: 'host_signed', signingKey: KEY } as const
  assert.equal(readSensorFactEnvelope(signed, clock.orderEpochId, trust).kind, 'admitted')

  detach()
  const seen = events.length
  await talk(tapPort, [pgStartup(), pgMessage('Q', cstr('SELECT 2'))])
  await untilTrue(() => events.length >= seen + 2)
  assert.equal(
    journal.envelopeFor('db_wire_ast').records.length,
    2,
    'a detached journal records nothing more',
  )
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
